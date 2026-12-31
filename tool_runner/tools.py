"""Tool integrations for the Dagger-AI tool-runner sidecar.

Each wrapper invokes a best-of-breed pentest binary, captures its output, and
normalises it into a common shape:

    {tool, available, command, returncode, stdout (truncated), duration_ms,
     findings:[{title,severity,owasp,mitre,evidence,description,remediation}],
     observations:[str], error}

Wrappers degrade gracefully: if a binary is absent (`shutil.which` is None) the
result is {available: False} instead of crashing, so the platform still runs
with whatever tools are installed. This module is self-contained (stdlib only)
and runs inside the isolated tools container.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlparse

MAX_OUT = 8000


def is_internal_host(host: str, allow_private: bool = False) -> bool:
    """Deny non-public addresses unless explicitly scoped to a private lab."""
    def _bad(ip) -> bool:
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                or (not ip.is_global and not allow_private))

    try:
        return _bad(ipaddress.ip_address(host))
    except ValueError:
        pass  # not a literal IP — resolve the name below
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, ValueError):
        return True  # fail closed: unresolvable → refuse
    addrs = []
    for info in infos:
        try:
            addrs.append(ipaddress.ip_address(info[4][0]))
        except ValueError:
            continue
    if not addrs:
        return True  # fail closed
    return any(_bad(a) for a in addrs)


class _NoInternalRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but refuse any hop onto a loopback/link-local/metadata
    host. The runner's safety gate only validates the INITIAL target, so without
    this a target could 302 the stdlib fetchers onto the sidecar's own metadata
    service (169.254.169.254) or loopback. Returning None stops the chain and
    hands back the 3xx response unfollowed instead of raising."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if is_internal_host(urlparse(newurl).hostname or ""):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _which(bin_):
    return shutil.which(bin_) is not None


def _targets_file(options):
    """When options carries a `targets` list (discovered endpoints/pages), write
    it to a temp file and return the path for a tool's -l flag; else None."""
    ts = [t for t in ((options or {}).get("targets") or []) if t]
    if not ts:
        return None
    f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    f.write("\n".join(ts[:60]))
    f.close()
    return f.name


def _cookie_args(tool, options):
    """Extra argv that make `tool` send the campaign's session — cookies and/or an
    Authorization header — so scans run authenticated. Each tool has its own flag;
    tools without support for a given auth style get nothing for it."""
    opts = options or {}
    c = opts.get("cookies", "")
    az = opts.get("auth_header", "")   # e.g. "Bearer eyJ..."
    args = []
    if c:
        if tool in ("httpx", "nuclei", "ffuf", "katana", "crlfuzz"):
            args += ["-H", "Cookie: " + c]
        elif tool == "sqlmap":
            args += ["--cookie=" + c]
        elif tool == "dalfox":
            args += ["-C", c]
        elif tool == "arjun":
            args += ["--headers", "Cookie: " + c]
        elif tool == "wpscan":
            args += ["--cookie-string", c]
        elif tool == "whatweb":
            args += ["--cookie", c]
    if az:
        ah = "Authorization: " + az
        if tool in ("httpx", "nuclei", "ffuf", "katana", "sqlmap", "dalfox", "crlfuzz"):
            args += ["-H", ah]            # all accept repeatable -H
        elif tool == "arjun":
            # arjun --headers takes one block; combine with any cookie header.
            block = ah if not c else "Cookie: " + c + "\n" + ah  # real newline: arjun splits --headers on \n
            if c:
                args = [a for a in args if a not in ("--headers", "Cookie: " + c)]
            args += ["--headers", block]
        elif tool == "wpscan":
            args += ["--headers", ah]
    return args


# Known-benign stderr noise some tools emit on every run — not errors, just
# runtime chatter that otherwise pollutes the raw output and the live feed.
_STDERR_NOISE = re.compile(
    r"sonic/ast only supports|will fallback to encoding/json"      # bytedance/sonic JIT notice
    r"|^\s*\[INF\]"                                                # ProjectDiscovery INFO status
    r"|loading templates|Templates (loaded|clustered)|Executing \d+ signatures"
    r"|Current nuclei|Public nuclei templates|projectdiscovery\.io"
    r"|using (nuclei|httpx|subfinder) engine"
    r"|\.gau\.toml not found|using default config"                 # gau: no config file
    r"|java\.util\.prefs|Created user preferences|sun\.misc\.Unsafe"  # ZAP/JVM boilerplate
    r"|terminally deprecated method|has been called|WARNING: Please consider reporting"
    r"|resolves to \d+ IPs", re.I)                                 # nmap multi-IP info


def _clean_stderr(s: str) -> str:
    """Drop known-benign noise lines from a tool's stderr so only real messages
    survive into the output shown to the operator."""
    kept = [ln for ln in (s or "").splitlines() if ln.strip() and not _STDERR_NOISE.search(ln)]
    return "\n".join(kept)


def _run(cmd, timeout):
    start = time.time()
    try:
        # stdin=DEVNULL so tools don't treat the (non-tty) server stdin as input —
        # e.g. commix otherwise reads its target list from stdin and does nothing.
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        err = _clean_stderr(p.stderr)
        out = (p.stdout or "") + (("\n[stderr]\n" + err) if err else "")
        return p.returncode, out, int((time.time() - start) * 1000), None
    except subprocess.TimeoutExpired as e:
        # On timeout, TimeoutExpired.stdout stays BYTES even with text=True, so
        # decode it — otherwise downstream str parsers raise TypeError (→ 500).
        out = e.stdout or ""
        if isinstance(out, (bytes, bytearray)):
            out = bytes(out).decode("utf-8", "replace")
        return None, out, int((time.time() - start) * 1000), "timeout"
    except Exception as e:  # noqa: BLE001
        return None, "", int((time.time() - start) * 1000), str(e)


def _result(tool, cmd, rc=None, out="", ms=0, findings=None, obs=None, available=True, error=None):
    return {"tool": tool, "available": available, "command": " ".join(cmd) if isinstance(cmd, list) else cmd,
            "returncode": rc, "stdout": (out or "")[:MAX_OUT], "duration_ms": ms,
            "findings": findings or [], "observations": obs or [], "error": error}


SENSITIVE_PATHS = (".git", ".env", "backup", "admin", "config", "wp-admin", "phpinfo",
                   ".svn", "id_rsa", "dump", "db", "actuator", "swagger")


# ---------------------------------------------------------------- nmap (recon)
# Rate / stealth profile (passed per-run in options["profile"]): tune how fast
# and loud a scan is. "safe" is low-and-slow for fragile / production targets,
# "aggressive" trades noise for speed, "normal" is the balanced default.
_PROFILE_ARGS = {
    "naabu":  {"safe": ["-rate", "150"], "normal": ["-rate", "1000"], "aggressive": ["-rate", "2500"]},
    "ffuf":   {"safe": ["-t", "10", "-rate", "25"], "normal": [], "aggressive": ["-t", "80"]},
    "nuclei": {"safe": ["-c", "10", "-rl", "40"], "normal": [], "aggressive": ["-c", "50", "-rl", "300"]},
}


def _profile(options):
    p = str((options or {}).get("profile", "normal")).lower()
    return p if p in ("safe", "normal", "aggressive") else "normal"


def _profile_args(tool, options):
    return list(_PROFILE_ARGS.get(tool, {}).get(_profile(options), []))


def nmap(target, options=None, timeout=240):
    if not _which("nmap"):
        return _result("nmap", "nmap", available=False)
    # Chain from naabu: if the operator passes the open ports naabu already
    # discovered, do a precise `-sV` on exactly those (faster and more accurate
    # than guessing). Otherwise fall back to a top-200 sweep.
    ports = (options or {}).get("ports") or []
    spec = ",".join(str(int(p)) for p in ports if str(p).strip().isdigit() and 0 < int(p) < 65536)
    port_args = ["-p", spec] if spec else ["--top-ports", "200"]
    timing = "-T2" if _profile(options) == "safe" else "-T4"   # low-and-slow when safe
    cmd = ["nmap", "-sT", "-sV", "-Pn", timing] + port_args + ["-oX", "-", target]
    rc, out, ms, err = _run(cmd, timeout)
    obs, findings = [], []
    try:
        root = ET.fromstring(out)
        for host in root.findall("host"):
            for port in host.findall("./ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                pid = port.get("portid"); proto = port.get("protocol")
                svc = port.find("service")
                name = svc.get("name") if svc is not None else "?"
                ver = (svc.get("product", "") + " " + svc.get("version", "")).strip() if svc is not None else ""
                obs.append(f"{pid}/{proto} open — {name} {ver}".strip())
                if name in ("telnet", "ftp", "rlogin", "vnc", "smb", "microsoft-ds", "rpcbind"):
                    findings.append({"title": f"Exposed {name} service on port {pid}",
                                     "severity": "medium", "owasp": "A05", "mitre": "T1046",
                                     "evidence": f"{pid}/{proto} {name} {ver}".strip(),
                                     "description": f"A potentially risky service ({name}) is exposed.",
                                     "remediation": "Restrict or disable unneeded network services; firewall them."})
    except ET.ParseError:
        pass
    return _result("nmap", cmd, rc, out, ms, findings, obs, error=err)


# -------------------------------------------------------- httpx (probe/fingerprint)
def httpx(target, options=None, timeout=120):
    if not _which("httpx"):
        return _result("httpx", "httpx", available=False)
    tfile = _targets_file(options)
    src = ["-l", tfile] if tfile else ["-u", target]
    cmd = ["httpx"] + src + ["-json", "-silent", "-title", "-tech-detect",
           "-status-code", "-web-server", "-no-color"] + _cookie_args("httpx", options)
    try:
        rc, out, ms, err = _run(cmd, timeout)
    finally:
        if tfile:
            try:
                os.remove(tfile)
            except OSError:
                pass
    obs, findings = [], []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        tech = ",".join(d.get("tech", []) or d.get("technologies", []) or [])
        obs.append(f"{d.get('url','')} [{d.get('status_code','')}] "
                   f"{d.get('title','')} {('('+tech+')') if tech else ''}".strip())
        if d.get("webserver"):
            obs.append("server: " + d["webserver"])
    return _result("httpx", cmd, rc, out, ms, findings, obs, error=err)


# ------------------------------------------------------- nuclei (vuln scanning)
def nuclei(target, options=None, timeout=600):
    if not _which("nuclei"):
        return _result("nuclei", "nuclei", available=False)
    sev = (options or {}).get("severity", "low,medium,high,critical")
    tfile = _targets_file(options)
    src = ["-l", tfile] if tfile else ["-u", target]
    # -duc (disable update check): templates are baked into the image and
    # refreshed by the runner's startup git-pull, so the per-scan update check —
    # whose HTTP body read times out on slow networks — must not run here.
    cmd = (["nuclei"] + src + ["-jsonl", "-silent", "-no-color", "-duc", "-severity", sev]
           + _profile_args("nuclei", options) + _cookie_args("nuclei", options))
    try:
        rc, out, ms, err = _run(cmd, timeout)
    finally:
        if tfile:
            try:
                os.remove(tfile)
            except OSError:
                pass
    findings, obs = [], []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = d.get("info", {})
        cls = info.get("classification", {}) or {}
        cves = ",".join(cls.get("cve-id", []) or [])
        cwe = ",".join(str(c) for c in (cls.get("cwe-id", []) or []))
        findings.append({
            "title": info.get("name", d.get("template-id", "nuclei finding")),
            "severity": (info.get("severity", "info") or "info").lower(),
            "owasp": "", "mitre": "T1595.002",
            "evidence": (d.get("matched-at") or d.get("host", "")) + (f"  [{cves}]" if cves else ""),
            "description": info.get("description", "") or f"nuclei template {d.get('template-id','')} matched.",
            "remediation": info.get("remediation", "") or "Review and patch per the referenced template/CVE.",
            # Real scores shipped by the template, used verbatim when present.
            "cvss": cls.get("cvss-score"),
            "cvss_vector": cls.get("cvss-metrics", ""),
            "cwe": cwe,
        })
    return _result("nuclei", cmd, rc, out, ms, findings, obs, error=err)


# ------------------------------------------------------ ffuf (content discovery)
def _catch_all_baseline(target, options, timeout=20):
    """Request a random, certainly-nonexistent path. If the server answers it
    like a real hit (e.g. a catch-all SPA / gateway that returns 200 for every
    path), return (status, body_size) so ffuf results matching that signature
    can be dropped as soft-404 noise. Returns (None, None) on failure."""
    import random
    import string
    rnd = "zzdagger" + "".join(random.choices(string.ascii_lowercase + string.digits, k=18)) + "-nope"
    url = target.rstrip("/") + "/" + rnd
    # No -L: ffuf doesn't follow redirects, so capture the same first-hop status/size
    # (a gateway that 302-redirects every path is itself a catch-all signature).
    cmd = ["curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
           "--max-time", "15"]
    c = (options or {}).get("cookies", "")
    if c:
        cmd += ["-H", "Cookie: " + c]
    az = (options or {}).get("auth_header", "")
    if az:
        cmd += ["-H", "Authorization: " + az]
    cmd += [url]
    rc, out, ms, err = _run(cmd, timeout)
    try:
        code, size = (out.strip().split() + ["", ""])[:2]
        return int(code), int(size)
    except (ValueError, TypeError):
        return None, None


def ffuf(target, options=None, timeout=240):
    if not _which("ffuf"):
        return _result("ffuf", "ffuf", available=False)
    wordlist = (options or {}).get("wordlist", "/usr/share/seclists/Discovery/Web-Content/common.txt")
    base = target.rstrip("/") + "/FUZZ"
    # Soft-404 / catch-all baseline (a random path) + ffuf's own auto-calibration.
    base_code, base_len = _catch_all_baseline(target, options)
    catch_all = base_code in (200, 201, 204, 301, 302, 307, 401, 403)
    cmd = (["ffuf", "-u", base, "-w", wordlist, "-mc", "200,204,301,302,307,401,403",
            "-ac", "-of", "json", "-o", "/dev/stdout", "-s"]
           + _profile_args("ffuf", options) + _cookie_args("ffuf", options))
    rc, out, ms, err = _run(cmd, timeout)
    findings, obs = [], []
    suppressed = 0
    try:
        data = json.loads(out[out.index("{"):out.rindex("}") + 1]) if "{" in out else {}
        for r in data.get("results", []):
            path = r.get("url", ""); status = r.get("status", ""); length = r.get("length", 0)
            # Drop results that match the catch-all signature (same status + ~same size).
            if catch_all and status == base_code and (base_len is None or abs(length - base_len) <= 64):
                suppressed += 1
                continue
            obs.append(f"{status} {path}")
            if any(s in path.lower() for s in SENSITIVE_PATHS):
                findings.append({"title": f"Sensitive path exposed: {path}",
                                 "severity": "medium", "owasp": "A05", "mitre": "T1083",
                                 "evidence": f"HTTP {status} {path}",
                                 "description": "A sensitive or administrative path is reachable.",
                                 "remediation": "Remove/relocate or require authentication for sensitive paths."})
    except (ValueError, json.JSONDecodeError):
        pass
    if catch_all:
        obs.insert(0, f"catch-all / soft-404 detected: a random non-existent path returned HTTP "
                      f"{base_code} (~{base_len}B), so this host answers unknown paths like real ones. "
                      f"ffuf auto-calibration was enabled and {suppressed} residual wildcard match(es) "
                      f"dropped — path brute-forcing is unreliable here (gateway/SPA catch-all).")
    return _result("ffuf", cmd, rc, out, ms, findings, obs, error=err)


# --------------------------------------------------------- whatweb (fingerprint)
def whatweb(target, options=None, timeout=90):
    if not _which("whatweb"):
        return _result("whatweb", "whatweb", available=False)
    cmd = ["whatweb", "--log-json=-", "--color=never", target] + _cookie_args("whatweb", options)
    rc, out, ms, err = _run(cmd, timeout)
    findings, obs = [], []
    try:
        start = out.index("["); arr = json.loads(out[start:out.rindex("]") + 1])
        for entry in arr:
            plugins = entry.get("plugins", {})
            for name, meta in plugins.items():
                ver = ",".join(meta.get("version", []) or [])
                obs.append(f"{name} {ver}".strip())
                if ver:
                    findings.append({"title": f"Version disclosed: {name} {ver}",
                                     "severity": "low", "owasp": "A06", "mitre": "T1595.002",
                                     "evidence": f"{name} {ver}",
                                     "description": "Component/version banner disclosed, easing CVE targeting.",
                                     "remediation": "Suppress version banners where possible."})
    except (ValueError, json.JSONDecodeError):
        pass
    return _result("whatweb", cmd, rc, out, ms, findings, obs, error=err)


# ------------------------------------------------------ sqlmap (SQLi validation)
def sqlmap(target, options=None, timeout=420):
    if not _which("sqlmap"):
        return _result("sqlmap", "sqlmap", available=False)
    cmd = ["sqlmap", "-u", target, "--batch", "--level", "2", "--risk", "1",
           "--smart", "--flush-session", "--disable-coloring"] + _cookie_args("sqlmap", options)
    rc, out, ms, err = _run(cmd, timeout)
    findings = []
    low = (out or "").lower()
    if "is vulnerable" in low or "sqlmap identified the following injection point" in low \
            or "parameter:" in low and "type:" in low:
        findings.append({"title": "SQL injection confirmed (sqlmap)",
                         "severity": "critical", "owasp": "A03", "mitre": "T1190",
                         "evidence": _extract(out, "Parameter:", 400) or "sqlmap flagged an injectable parameter",
                         "description": "sqlmap confirmed an exploitable SQL injection point.",
                         "remediation": "Use parameterised queries; validate input; least-privilege DB account."})
    return _result("sqlmap", cmd, rc, out, ms, findings, error=err)


def _extract(text, marker, n):
    i = (text or "").find(marker)
    return text[i:i + n].strip() if i >= 0 else ""


def _host_only(target):
    return target.split("://")[-1].split("/")[0]


# --------------------------------------------------------- subfinder (recon)
def subfinder(target, options=None, timeout=180):
    if not _which("subfinder"):
        return _result("subfinder", "subfinder", available=False)
    host = _host_only(target).split(":")[0]
    cmd = ["subfinder", "-d", host, "-silent", "-all"]
    rc, out, ms, err = _run(cmd, timeout)
    subs = [l.strip() for l in (out or "").splitlines() if l.strip() and "." in l]
    return _result("subfinder", cmd, rc, out, ms, [], subs[:200], error=err)


# ------------------------------------------------------- theHarvester (recon/OSINT)
def theharvester(target, options=None, timeout=240):
    """Passive OSINT: aggregate emails and subdomains for a domain from public,
    key-free sources. Benign (no target contact beyond public services)."""
    binary = BINARIES.get("theharvester", "theHarvester")
    if not _which(binary):
        return _result("theharvester", binary, available=False)
    host = _host_only(target).split(":")[0]
    cmd = [binary, "-d", host, "-l", "500",
           "-b", "crtsh,hackertarget,rapiddns,otx,duckduckgo,bing,urlscan"]
    rc, out, ms, err = _run(cmd, timeout)
    emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", out or "")))
    host_re = re.compile(r"\b([a-z0-9][a-z0-9.-]*\." + re.escape(host) + r")\b", re.I)
    hosts = sorted({m.lower() for m in host_re.findall(out or "")})
    obs = [f"email: {e}" for e in emails[:50]] + [f"host: {h}" for h in hosts[:150]]
    findings = []
    if emails:
        findings.append({"title": f"{len(emails)} email address(es) exposed via OSINT",
                         "severity": "info", "owasp": "", "mitre": "T1589.002",
                         "evidence": ", ".join(emails[:12]),
                         "description": "Public OSINT sources disclose corporate/role email addresses, usable for phishing and credential attacks.",
                         "remediation": "Limit public exposure of corporate addresses; train staff against phishing."})
    return _result("theharvester", cmd, rc, out, ms, findings, obs, error=err)


# ------------------------------------------------------------- dnsx (recon/DNS)
def dnsx(target, options=None, timeout=180):
    """Resolve the target (or subfinder's discovered subdomains, via options
    `targets`) and pull A/AAAA/CNAME/NS/MX/TXT records for infrastructure recon."""
    if not _which("dnsx"):
        return _result("dnsx", "dnsx", available=False)
    listfile = _targets_file(options)
    if not listfile:
        host = _host_only(target).split(":")[0]
        f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        f.write(host)
        f.close()
        listfile = f.name
    cmd = ["dnsx", "-l", listfile, "-silent", "-nc", "-resp",
           "-a", "-aaaa", "-cname", "-ns", "-mx", "-txt"]
    try:
        rc, out, ms, err = _run(cmd, timeout)
    finally:
        try:
            os.remove(listfile)
        except OSError:
            pass
    lines = [l.strip() for l in (out or "").splitlines() if l.strip()]
    return _result("dnsx", cmd, rc, out, ms, [], lines[:200], error=err)


# ------------------------------------------------------------ katana (discovery)
def katana(target, options=None, timeout=180):
    if not _which("katana"):
        return _result("katana", "katana", available=False)
    cmd = ["katana", "-u", target, "-silent", "-d", "2", "-jc", "-nc"] + _cookie_args("katana", options)
    rc, out, ms, err = _run(cmd, timeout)
    urls = [l.strip() for l in (out or "").splitlines() if l.strip().startswith("http")]
    return _result("katana", cmd, rc, out, ms, [], urls[:300], error=err)


# ----------------------------------------------------------- wafw00f (fingerprint)
def wafw00f(target, options=None, timeout=90):
    if not _which("wafw00f"):
        return _result("wafw00f", "wafw00f", available=False)
    cmd = ["wafw00f", target, "-a"]
    rc, out, ms, err = _run(cmd, timeout)
    obs = ["WAF: " + m.group(1).strip() for m in re.finditer(r"is behind (.+?)(?: WAF| \()", out or "")]
    if not obs and re.search(r"(No WAF|seems to be behind no)", out or "", re.I):
        obs = ["No WAF detected"]
    return _result("wafw00f", cmd, rc, out, ms, [], obs, error=err)


# ----------------------------------------------------------- OWASP ZAP (DAST)
_ZAP_RISK = {"high": "high", "medium": "medium", "low": "low",
             "informational": "info", "info": "info"}


def _strip_html(s):
    return re.sub(r"<[^>]+>", "", s or "").strip()


def zap(target, options=None, timeout=600):
    """OWASP ZAP automated DAST: a headless spider + passive/quick-active scan of
    the web app. Baseline-style (no credential brute / weaponization); alerts are
    parsed from ZAP's JSON report into findings."""
    binary = BINARIES.get("zap", "zaproxy")
    if not _which(binary):
        return _result("zap", binary, available=False)
    out_json = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False).name
    cmd = [binary, "-cmd", "-silent", "-quickurl", target,
           "-quickout", out_json, "-quickprogress"]
    rc, out, ms, err = _run(cmd, timeout)
    findings, obs = [], []
    try:
        with open(out_json) as fh:
            data = json.load(fh)
    except Exception:  # noqa: BLE001
        data = None
    for site in ((data or {}).get("site") or []):
        for a in (site.get("alerts") or []):
            risk = (a.get("riskdesc", "") or "").split(" ")[0].lower()
            sev = _ZAP_RISK.get(risk, "info")
            name = a.get("alert") or a.get("name") or "ZAP alert"
            inst = a.get("instances") or []
            where = inst[0].get("uri", "") if inst else ""
            cwe = a.get("cweid")
            obs.append(f"[{sev}] {name}")
            if sev in ("high", "medium", "low"):
                findings.append({
                    "title": "ZAP: " + name[:90], "severity": sev, "owasp": "", "mitre": "T1595",
                    "evidence": (where or name)[:200] + (f"  (CWE-{cwe})" if cwe and str(cwe) != "-1" else ""),
                    "description": _strip_html(a.get("desc", ""))[:300],
                    "remediation": _strip_html(a.get("solution", ""))[:300] or "Review and remediate the ZAP finding."})
    try:
        os.remove(out_json)
    except Exception:  # noqa: BLE001
        pass
    return _result("zap", cmd, rc, out, ms, findings[:40], obs[:80], error=err)


# --------------------------------------------------------- dalfox (XSS exploit)
def dalfox(target, options=None, timeout=240):
    if not _which("dalfox"):
        return _result("dalfox", "dalfox", available=False)
    cmd = ["dalfox", "url", target, "--no-color", "--silence", "--no-spinner"] + _cookie_args("dalfox", options)
    rc, out, ms, err = _run(cmd, timeout)
    findings = []
    for line in (out or "").splitlines():
        if "[POC]" in line or "[VULN]" in line:
            findings.append({"title": "Cross-site scripting (dalfox)", "severity": "high",
                             "owasp": "A03", "mitre": "T1059.007", "evidence": line.strip()[:300],
                             "description": "dalfox produced a working XSS proof of concept.",
                             "remediation": "Context-aware output encoding; strict CSP."})
    return _result("dalfox", cmd, rc, out, ms, findings[:20], error=err)


# ------------------------------------------------- crlfuzz (CRLF injection)
def crlfuzz(target, options=None, timeout=240):
    """Fuzz the target for CRLF injection / HTTP response splitting: inject
    encoded CR/LF (%0d%0a) and flag where the server reflects it into the
    response headers. Detection only — it proves the reflection, it does not
    weaponise it into a poisoned response."""
    if not _which("crlfuzz"):
        return _result("crlfuzz", "crlfuzz", available=False)
    cmd = ["crlfuzz", "-u", target, "-s"] + _cookie_args("crlfuzz", options)
    rc, out, ms, err = _run(cmd, timeout)
    findings, seen = [], set()
    for line in (out or "").splitlines():
        low = line.lower()
        if "crlfuzz" in low or "dwisiswant0" in low:   # skip banner/usage noise
            continue
        m = re.search(r"https?://\S+", line)
        if not m:
            continue
        url = m.group(0)
        if url in seen:
            continue
        seen.add(url)
        findings.append({"title": "CRLF injection / HTTP response splitting (crlfuzz)",
                         "severity": "medium", "owasp": "A03", "mitre": "T1190",
                         "evidence": url[:300],
                         "description": "crlfuzz injected CR/LF (%0d%0a) and the server reflected it into the "
                                        "response headers — enabling header injection and response splitting, "
                                        "which can escalate to session fixation, XSS or cache poisoning.",
                         "remediation": "Strip or encode CR and LF in any user input that reaches response "
                                        "headers (Location, Set-Cookie, …); prefer framework header APIs that "
                                        "reject control characters."})
    return _result("crlfuzz", cmd, rc, out, ms, findings[:20], error=err)


# ------------------------------------------------- commix (command injection exploit)
def commix(target, options=None, timeout=300):
    """Validate OS command injection by exploiting it and running a single BENIGN
    proof command (`id`). Capturing `id` output proves shell-level code execution
    (the pentest-report standard) without any payload, reverse shell or change to
    the target — just evidence that an attacker could get a shell here."""
    if not _which("commix"):
        return _result("commix", "commix", available=False)
    # commix treats a non-TTY stdin as a piped targets list and ignores --url, so
    # run it under `script` to give it a pseudo-tty where -u is honoured.
    import shlex
    inner = "commix -u " + shlex.quote(target) + " --batch --skip-waf --os-cmd=id --level=2"
    cmd = (["script", "-qec", inner, "/dev/null"] if _which("script")
           else ["commix", "--url", target, "--batch", "--skip-waf", "--os-cmd=id"])
    rc, out, ms, err = _run(cmd, timeout)
    low = (out or "").lower()
    findings = []
    m = re.search(r"uid=\d+\(.*?\)\s+gid=\d+\([^)]*\)", out or "")   # output of `id`
    if m:
        findings.append({"title": "Remote code execution / shell access (commix)", "severity": "critical",
                         "owasp": "A03", "mitre": "T1059",
                         "evidence": "Ran `id` on the target → " + m.group(0),
                         "description": "commix exploited OS command injection and executed a command on the "
                                        "target, proving shell-level code execution is achievable.",
                         "remediation": "Never pass user input to a shell; use safe argument APIs; allow-list "
                                        "input; run with least privilege and no shell."})
    elif "is vulnerable" in low or ("injection point" in low and "command" in low):
        findings.append({"title": "OS command injection (commix)", "severity": "critical",
                         "owasp": "A03", "mitre": "T1059",
                         "evidence": _extract(out, "injection", 300) or "commix flagged a command-injection point",
                         "description": "commix confirmed an OS command injection point (not fully exploited).",
                         "remediation": "Avoid shell calls with user input; use safe APIs; allow-list input."})
    return _result("commix", cmd, rc, out, ms, findings, error=err)


# --------------------------------------------------------- gau (URL discovery)
def gau(target, options=None, timeout=180):
    if not _which("gau"):
        return _result("gau", "gau", available=False)
    host = _host_only(target).split(":")[0]
    cmd = ["gau", "--subs", "--threads", "5", host]
    rc, out, ms, err = _run(cmd, timeout)
    urls = [l.strip() for l in (out or "").splitlines() if l.strip().startswith("http")]
    return _result("gau", cmd, rc, out, ms, [], urls[:400], error=err)


# --------------------------------------------------------- arjun (param discovery)
def arjun(target, options=None, timeout=180):
    if not _which("arjun"):
        return _result("arjun", "arjun", available=False)
    cmd = ["arjun", "-u", target, "--stable"] + _cookie_args("arjun", options)
    rc, out, ms, err = _run(cmd, timeout)
    obs, seen = [], set()
    for line in (out or "").splitlines():
        m = re.search(r"parameters? found:\s*(.+)", line, re.I)
        if m:
            for p in re.split(r"[,\s]+", m.group(1).strip()):
                if p and p not in seen:
                    seen.add(p); obs.append("param: " + p)
    return _result("arjun", cmd, rc, out, ms, [], obs[:100], error=err)


# --------------------------------------------------------- testssl.sh (TLS vulns)
def testssl(target, options=None, timeout=300):
    bin_ = "testssl.sh" if _which("testssl.sh") else ("testssl" if _which("testssl") else None)
    if not bin_:
        return _result("testssl", "testssl.sh", available=False)
    host = _host_only(target)
    if ":" not in host:
        host += ":443"
    cmd = [bin_, "--color", "0", "--fast", "--quiet", "-U", host]
    rc, out, ms, err = _run(cmd, timeout)
    findings, obs = _parse_testssl(out or "")
    return _result("testssl", cmd, rc, out, ms, findings, obs, error=err)


# Severity per TLS vulnerability testssl.sh probes for.
_TLS_VULNS = {
    "Heartbleed": "critical", "ROBOT": "high", "Ticketbleed": "high", "CCS": "high",
    "CRIME": "medium", "BREACH": "medium", "POODLE": "high", "BEAST": "low",
    "LUCKY13": "medium", "SWEET32": "medium", "FREAK": "high", "DROWN": "high",
    "LOGJAM": "medium", "Winshock": "high",
}


def _parse_testssl(out):
    """Parse testssl.sh's per-test lines into findings.

    testssl prints one line per test. A SAFE result reads 'not vulnerable (OK)';
    a real issue reads uppercase 'VULNERABLE' (sometimes 'potentially
    VULNERABLE'). The distinction is CASE and the leading 'not' — so we match
    the literal uppercase token 'VULNERABLE' and explicitly skip any line that
    says 'not vulnerable'. (The old regex lower-cased everything and matched the
    word 'vulnerable' inside 'not vulnerable (OK)', flagging every safe test.)
    """
    findings, obs = [], []
    if isinstance(out, (bytes, bytearray)):         # defensive: never str-op on bytes
        out = bytes(out).decode("utf-8", "replace")
    for raw in (out or "").splitlines():
        line = raw.strip()
        if not line or "VULNERABLE" not in line:   # case-sensitive: safe lines say "not vulnerable"
            continue
        if re.search(r"not\s+vulnerable", line, re.I):
            continue
        for name, sev in _TLS_VULNS.items():
            if re.match(rf"{re.escape(name)}\b", line, re.I):
                potential = "potentially" in line.lower()
                label = f"{name} (potentially vulnerable)" if potential else name
                obs.append(f"{name}: {'potentially vulnerable' if potential else 'vulnerable'}")
                findings.append({
                    "title": f"TLS vulnerability: {label}", "severity": sev, "owasp": "A02",
                    "mitre": "T1040", "evidence": line[:300],
                    "description": (f"testssl.sh reports the TLS stack "
                                    f"{'potentially ' if potential else ''}vulnerable to {name}."),
                    "remediation": "Patch the TLS library; disable weak protocols/ciphers; use TLS 1.2+."})
                break
    return findings, obs


# --------------------------------------------------------- wpscan (WordPress)
def wpscan(target, options=None, timeout=360):
    if not _which("wpscan"):
        return _result("wpscan", "wpscan", available=False)
    cmd = ["wpscan", "--url", target, "--no-banner", "--format", "json",
           "--random-user-agent", "--disable-tls-checks"] + _cookie_args("wpscan", options)
    rc, out, ms, err = _run(cmd, timeout)
    findings = []
    try:
        start = (out or "").find("{")
        data = json.loads(out[start:out.rindex("}") + 1]) if start >= 0 else {}

        def _addv(vulns, where):
            for vv in (vulns or []):
                findings.append({"title": f"WordPress {where}: {vv.get('title', 'vulnerability')}",
                                 "severity": "high", "owasp": "A06", "mitre": "T1595.002",
                                 "evidence": str(vv.get('title', ''))[:200],
                                 "description": "wpscan matched a known WordPress vulnerability.",
                                 "remediation": "Update WordPress core/plugins/themes to patched versions."})
        ver = data.get("version") or {}
        if isinstance(ver, dict):
            _addv(ver.get("vulnerabilities"), "core")
        for name, pl in (data.get("plugins", {}) or {}).items():
            if isinstance(pl, dict):
                _addv(pl.get("vulnerabilities"), f"plugin {name}")
        for name, th in (data.get("themes", {}) or {}).items():
            if isinstance(th, dict):
                _addv(th.get("vulnerabilities"), f"theme {name}")
    except (ValueError, KeyError):
        pass
    return _result("wpscan", cmd, rc, out, ms, findings[:30], error=err)


# ----------------------------------- gitsecrets (exposed .git → dump → secrets)
def gitsecrets(target, options=None, timeout=300):
    """If a .git directory is exposed, dump it (git-dumper) and scan the recovered
    repository for leaked secrets (trufflehog, else gitleaks)."""
    import tempfile, shutil as _sh, urllib.request
    base = target if "://" in target else "http://" + target
    giturl = base.rstrip("/") + "/.git/"
    # Honest command string: the first thing that actually runs is a GET of
    # .git/config to confirm exposure. The dump/scan path below reports the real
    # git-dumper + scanner argv it executes (not a hand-written placeholder).
    cmd = f"GET {giturl}config  (exposure probe)"
    try:
        # Safe opener: refuse a redirect onto loopback/metadata (gate saw only
        # the initial target). NOTE: git-dumper itself still follows redirects.
        _op = urllib.request.build_opener(_NoInternalRedirect)
        r = _op.open(urllib.request.Request(giturl + "config"), timeout=15)
        cfg = r.read(200)
        if b"[core]" not in cfg and b"repositoryformatversion" not in cfg:
            return _result("gitsecrets", cmd, 0, "(.git not exposed)", 0, [], ["/.git not accessible"])
    except Exception as e:
        return _result("gitsecrets", cmd, None, "", 0, [], [f"/.git not accessible: {e}"])
    if not _which("git-dumper"):
        return _result("gitsecrets", cmd, None, "", 0,
                       [{"title": "Exposed .git directory", "severity": "high", "owasp": "A05",
                         "mitre": "T1213", "evidence": giturl,
                         "description": "A .git directory is web-accessible; source and history can be recovered.",
                         "remediation": "Block access to .git; don't deploy VCS metadata."}],
                       ["git-dumper not installed — reported exposure only"])
    d = tempfile.mkdtemp(prefix="gitdump_")
    out = ""
    findings = [{"title": "Exposed .git directory", "severity": "high", "owasp": "A05",
                 "mitre": "T1213", "evidence": giturl,
                 "description": "A .git directory is web-accessible; source and history can be recovered.",
                 "remediation": "Block access to .git; don't deploy VCS metadata."}]
    dumper_cmd = ["git-dumper", giturl, d]
    run_cmds = [" ".join(dumper_cmd)]
    try:
        _run(dumper_cmd, min(timeout - 60, 180))
        if _which("trufflehog"):
            scan_cmd = ["trufflehog", "filesystem", d, "--json", "--no-update"]
            run_cmds.append(" ".join(scan_cmd))
            rc, out, ms, err = _run(scan_cmd, 120)
            for line in (out or "").splitlines():
                try:
                    j = json.loads(line)
                    det = j.get("DetectorName") or j.get("DetectorType")
                    raw = str(j.get("Raw") or "")[:40]
                    if det:
                        findings.append({"title": f"Secret leaked in repo: {det}", "severity": "critical",
                                         "owasp": "A02", "mitre": "T1552",
                                         "evidence": f"{det}: {raw}…",
                                         "description": "A credential/secret was recovered from the exposed git repository.",
                                         "remediation": "Rotate the secret, purge it from git history, and block .git exposure."})
                except (ValueError, KeyError):
                    continue
        elif _which("gitleaks"):
            scan_cmd = ["gitleaks", "detect", "--source", d, "--no-banner",
                        "--report-format", "json", "--report-path", "/dev/stdout"]
            run_cmds.append(" ".join(scan_cmd))
            rc, out, ms, err = _run(scan_cmd, 120)
            try:
                for item in json.loads(out or "[]"):
                    findings.append({"title": f"Secret leaked in repo: {item.get('RuleID', 'secret')}",
                                     "severity": "critical", "owasp": "A02", "mitre": "T1552",
                                     "evidence": str(item.get('Secret', ''))[:40] + "…",
                                     "description": "A credential/secret was recovered from the exposed git repository.",
                                     "remediation": "Rotate the secret, purge it from git history, and block .git exposure."})
            except ValueError:
                pass
        return _result("gitsecrets", "; ".join(run_cmds), 0, out[:4000], 0,
                       findings[:40], [f"dumped repo + scanned ({d})"])
    finally:
        _sh.rmtree(d, ignore_errors=True)


# --------------------------------------- jsendpoints (SPA backend + page discovery)
_SCRIPT_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
_LINK_JS = re.compile(r'<link[^>]+href=["\']([^"\']+\.js[^"\']*)["\']', re.I)
_HREF = re.compile(r'<a[^>]+href=["\']([^"\']+)["\']', re.I)
# backend endpoints: /api, /v1, graphql, *.php/.asp/.jsp/.do/.action, etc.
_EP = re.compile(
    r"""["'`](?P<u>"""
    r"""(?:https?:)?//[^"'`\s<>]+\.[a-z]{2,}[^"'`\s<>]*"""           # absolute URL
    r"""|/(?:api|rest|graphql|service|services|ajax|backend|admin|data|gateway|open|portal|v\d+)"""
    r"""[\w\-./?=&%{}:+]*"""                                          # api-ish path
    r"""|[\w\-./]+\.(?:php|asp|aspx|jsp|do|action)(?:\?[^"'`]*)?"""   # backend file
    r""")["'`]""", re.I | re.X)
# generic in-app paths (frontend routes / pages)
_PATH = re.compile(r"""["'`](/[\w\-./]{1,100})["'`]""")
_STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
           ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".mp3", ".pdf", ".json")
_BACKEND_RE = re.compile(r"\.php|\.asp|\.aspx|\.jsp|\.do|\.action|/api/|/api$|/v\d+/|/graphql|/rest/|/ajax/", re.I)


def _fetch(url, cookies, timeout=20, cap=800000, auth_header=""):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Custom opener: honour the TLS context AND refuse redirects onto internal
    # hosts (the safety gate only saw the initial URL).
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx), _NoInternalRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "Dagger-AI/jsdisc"})
    if cookies:
        req.add_header("Cookie", cookies)
    if auth_header:
        req.add_header("Authorization", auth_header)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.read(cap).decode("utf-8", "replace")
    except Exception:
        return ""


def jsendpoints(target, options=None, timeout=180):
    """Discover a SPA's backend endpoints and frontend pages by parsing its HTML
    and JS bundles (stdlib only — no external binary). Returns discovered URLs so
    the operator can scan the real backend attack surface behind the frontend."""
    cookies = (options or {}).get("cookies", "")
    az = (options or {}).get("auth_header", "")
    base = target
    host = (urlparse(base).hostname or "")
    html = _fetch(base, cookies, auth_header=az)
    # JS bundle URLs (same host only — don't fetch arbitrary third-party scripts)
    js_urls = []
    for m in _SCRIPT_SRC.findall(html) + _LINK_JS.findall(html):
        ju = urljoin(base, m)
        if ".js" in ju.lower() and (urlparse(ju).hostname or "") in ("", host):
            js_urls.append(ju)
    js_urls = list(dict.fromkeys(js_urls))[:15]
    corpus = html
    for ju in js_urls:
        c = _fetch(ju, cookies, auth_header=az)
        if c:
            corpus += "\n" + c
    # extract candidate strings
    raw = set(_EP.findall(corpus)) | set(_PATH.findall(corpus))
    endpoints, pages = set(), set()
    for e in raw:
        e = (e or "").strip()
        if not e or e.startswith("data:") or e.startswith("#") or "{" in e or "}" in e or " " in e:
            continue
        # resolve to absolute
        if e.startswith("//"):
            ae = "https:" + e
        elif e.startswith("http"):
            ae = e
        else:
            ae = urljoin(base, e)
        p = urlparse(ae)
        if not p.hostname or (host and p.hostname != host):
            continue  # keep same-host only
        low = ae.lower().split("?")[0]
        if _BACKEND_RE.search(ae):
            endpoints.add(ae)
        elif not any(low.endswith(ext) for ext in _STATIC):
            pages.add(ae)
    endpoints = sorted(endpoints)[:80]
    pages = sorted(pages)[:80]
    obs = [f"[endpoint] {e}" for e in endpoints] + [f"[page] {e}" for e in pages]
    findings = []
    if endpoints:
        findings.append({
            "title": f"Backend endpoints discovered from JS ({len(endpoints)})",
            "severity": "info", "owasp": "", "mitre": "T1595.003",
            "evidence": "; ".join(endpoints[:25]),
            "description": "API / backend endpoints extracted from the SPA's HTML and JS bundles — the "
                           "real attack surface behind the frontend, where PHP/framework code runs.",
            "remediation": "Review these endpoints for authz/input validation; point vulnerability "
                           "scans at them (the operator tests them with the built-in web probes)."})
    res = _result("jsendpoints", f"jsendpoints {base} (js:{len(js_urls)})", 0,
                  "\n".join(obs)[:MAX_OUT], 0, findings, obs[:120])
    res["endpoints"] = endpoints
    res["pages"] = pages
    return res


# ------------------------------------------------------------- naabu (recon)
def naabu(target, options=None, timeout=240):
    """Fast TCP port discovery (ProjectDiscovery). Scans the top 1000 ports far
    quicker than a full nmap sweep; the open ports it finds are attack surface to
    pass on to nmap -sV for service/version detection."""
    if not _which("naabu"):
        return _result("naabu", "naabu", available=False)
    host = _host_only(target).split(":")[0]   # naabu wants a host/IP, not a URL
    cmd = (["naabu", "-host", host, "-silent", "-json", "-top-ports", "1000"]
           + _profile_args("naabu", options))
    rc, out, ms, err = _run(cmd, timeout)
    ports = []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("port"):
            ports.append(int(d["port"]))
    ports = sorted(set(ports))
    obs = [f"{p}/tcp open" for p in ports]
    findings = []
    if ports:
        findings.append({"title": f"{len(ports)} open TCP port(s) discovered",
                         "severity": "info", "owasp": "A05", "mitre": "T1046",
                         "evidence": ", ".join(str(p) for p in ports[:50]),
                         "description": "naabu found these TCP ports open. Each open port is attack "
                                        "surface; pair with service/version detection (nmap -sV) to assess exposure.",
                         "remediation": "Close or firewall ports that need not be reachable; apply least exposure."})
    return _result("naabu", cmd, rc, out, ms, findings, obs, error=err)


# --------------------------------------------------------------- tlsx (TLS)
def tlsx(target, options=None, timeout=120):
    """TLS fingerprinting & certificate-hygiene checks (ProjectDiscovery):
    negotiated protocol/cipher plus expired / self-signed / hostname-mismatch /
    untrusted certificates. Complements sslscan/testssl.sh."""
    if not _which("tlsx"):
        return _result("tlsx", "tlsx", available=False)
    host = _host_only(target)
    if ":" not in host:
        host += ":443"
    cmd = ["tlsx", "-u", host, "-json", "-silent", "-tls-version", "-cipher",
           "-expired", "-self-signed", "-mismatched", "-untrusted"]
    rc, out, ms, err = _run(cmd, timeout)
    findings, obs = [], []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        h = d.get("host", host)
        ver = str(d.get("tls_version") or d.get("version") or "")
        cipher = d.get("cipher") or ""
        if ver or cipher:
            obs.append(f"{h} {ver} {cipher}".strip())
        if ver.lower() in ("ssl30", "sslv3", "tls10", "tls11"):
            findings.append({"title": f"Weak TLS protocol negotiated: {ver}", "severity": "medium",
                             "owasp": "A02", "mitre": "T1040", "evidence": f"{h}: {ver}",
                             "description": "The endpoint negotiates a deprecated SSL/TLS protocol version.",
                             "remediation": "Disable SSLv3 / TLS 1.0 / TLS 1.1; require TLS 1.2 or higher."})
        for flag, label, sev in (("expired", "certificate expired", "high"),
                                 ("self_signed", "self-signed certificate", "medium"),
                                 ("mismatched", "hostname mismatch", "high"),
                                 ("untrusted", "untrusted certificate chain", "medium")):
            if d.get(flag):
                findings.append({"title": f"TLS certificate issue: {label}", "severity": sev,
                                 "owasp": "A02", "mitre": "T1040", "evidence": f"{h}: {label}",
                                 "description": f"tlsx flagged the certificate as {label}.",
                                 "remediation": "Install a valid CA-issued certificate that matches the "
                                                "hostname and keep it renewed."})
    return _result("tlsx", cmd, rc, out, ms, findings[:20], obs[:40], error=err)


# ------------------------------------------------- searchsploit (vuln intel)
def searchsploit(target, options=None, timeout=150):
    """Map detected products/versions to known public exploits via the offline
    Exploit-DB (searchsploit). Driven by `options['terms']` — service/version
    banners the operator gathered during recon/fingerprint. Offline, no network."""
    if not _which("searchsploit"):
        return _result("searchsploit", "searchsploit", available=False)
    terms = [t for t in ((options or {}).get("terms") or []) if t]
    q = (options or {}).get("query")
    if q:
        terms = [q] + terms
    terms = terms[:12]
    if not terms:
        return _result("searchsploit", "searchsploit", 0,
                       "(no service/version terms derived from recon — nothing to search)", 0,
                       [], ["no search terms available"])
    findings, obs, seen, cmds = [], [], set(), []
    # Per-term cap derived from the overall budget, plus an elapsed-time guard so
    # the sum of per-term runs never overruns `timeout` (searchsploit is offline
    # and fast; a floor of 5s is plenty and keeps worst-case within budget).
    deadline = time.time() + timeout
    per = max(5, timeout // max(1, len(terms)))
    for term in terms:
        remaining = deadline - time.time()
        if remaining <= 1:
            obs.append("time budget exhausted — remaining terms skipped")
            break
        cmd = ["searchsploit", "--json", "--disable-colour", term]
        cmds.append(" ".join(cmd))
        rc, out, ms, err = _run(cmd, min(per, int(remaining)))
        try:
            data = json.loads(out or "{}")
        except ValueError:
            continue
        for e in (data.get("RESULTS_EXPLOIT") or []):
            edb = str(e.get("EDB-ID") or "")
            title = (e.get("Title") or "").strip()
            if not title:
                continue
            key = edb or title
            if key in seen:
                continue
            seen.add(key)
            obs.append(f"{term} → EDB-{edb}: {title}")
            findings.append({"title": f"Known public exploit may affect “{term}”",
                             "severity": "medium", "owasp": "A06", "mitre": "T1595.002",
                             "evidence": f"Exploit-DB {edb}: {title}",
                             "description": "searchsploit matched a public exploit against a detected "
                                            "product/version string. This is a candidate (version-string "
                                            "match), not a confirmed exploitable vulnerability.",
                             "remediation": "Confirm the exact version and applicability; update the "
                                            "affected component to a patched release; validate with a "
                                            "benign PoC before relying on it."})
    return _result("searchsploit", "; ".join(cmds)[:300] or "searchsploit", 0,
                   "\n".join(obs)[:MAX_OUT], 0, findings[:40], obs[:120])


# --------------------------------------------------------- hydra (credential brute-force)
# Discovered port -> (hydra service module). Only services with a credential
# login that hydra can test; everything else is skipped.
_HYDRA_SVC = {
    22: "ssh", 21: "ftp", 23: "telnet", 25: "smtp", 110: "pop3", 143: "imap",
    389: "ldap3", 636: "ldap3", 445: "smb", 1433: "mssql", 3306: "mysql",
    5432: "postgres", 3389: "rdp", 5900: "vnc", 6379: "redis", 27017: "mongodb",
}
# A SMALL, curated weak/default credential list (login:password). Bounded on
# purpose: this is a default-credential SAFETY CHECK, not a password cracker, so
# it stays benign — it will not lock accounts or flood the service.
_HYDRA_CREDS = [
    "root:root", "root:toor", "root:password", "root:admin", "root:123456", "root:",
    "admin:admin", "admin:password", "admin:123456", "admin:admin123", "admin:",
    "administrator:password", "test:test", "user:user", "guest:guest",
    "oracle:oracle", "postgres:postgres", "mysql:mysql", "sa:sa", "sa:password",
    "ubuntu:ubuntu", "pi:raspberry", "ftp:ftp", "anonymous:anonymous", "redis:redis",
]


def hydra(target, options=None, timeout=240):
    """Bounded weak/default-credential check against the auth services found on
    the target. Tries a small curated login:password list (stop on first hit,
    low parallelism) — a default-credential safety check, not a cracker."""
    if not _which("hydra"):
        return _result("hydra", "hydra", available=False)
    options = options or {}
    host = _host_only(target).split(":")[0]
    ports = options.get("ports") or ([options["port"]] if options.get("port") else [])
    svcs = []
    for p in ports:
        try:
            p = int(p)
        except (TypeError, ValueError):
            continue
        if p in _HYDRA_SVC and (p, _HYDRA_SVC[p]) not in svcs:
            svcs.append((p, _HYDRA_SVC[p]))
    if not svcs:
        return _result("hydra", "hydra", obs=["no brute-forceable auth service among the discovered ports"])
    # Credential propagation: when the operator passes specific harvested
    # credentials, spray exactly those (lateral movement) instead of the curated
    # default list. hydra's -C file splits on the FIRST colon, so a login or
    # password containing ':' or whitespace can't be expressed — skip those.
    reuse_creds = []
    for pair in (options.get("credentials") or []):
        try:
            u, pw = pair[0], pair[1]
        except (TypeError, IndexError, KeyError):
            continue
        if any(c in (u or "") or c in (pw or "") for c in (":", " ", "\t", "\n", "\r")):
            continue
        combo = f"{u}:{pw}"
        if combo not in reuse_creds:
            reuse_creds.append(combo)
    reuse = bool(options.get("credentials"))
    combos = reuse_creds[:60] if reuse else _HYDRA_CREDS
    if reuse and not combos:
        return _result("hydra", "hydra", obs=["no sprayable harvested credentials (all contained a separator)"])
    import os
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("\n".join(combos))
        credfile = f.name
    findings, obs, all_out, rc, ms = [], [], [], None, 0
    try:
        for port, svc in svcs[:5]:          # cap services tested per run
            # -C login:pass combos · -t 4 low parallelism · -f stop on first hit
            # -w 5 wait · -I ignore restore file · bounded per-service timeout.
            cmd = ["hydra", "-C", credfile, "-t", "4", "-f", "-w", "5", "-I",
                   "-s", str(port), host, svc]
            rc, out, ms, err = _run(cmd, min(timeout, 150))
            all_out.append(f"[{svc}:{port}]\n{out or ''}")
            hit = False
            for m in re.finditer(r"login:\s*(\S+)\s+password:\s*(\S*)", out or ""):
                hit = True
                user, pw = m.group(1), m.group(2) or "(empty)"
                if reuse:
                    findings.append({
                        "title": f"Credential reuse → {svc.upper()} ({host}:{port}) [lateral movement]",
                        "severity": "critical", "owasp": "A07", "mitre": "T1078",
                        "evidence": f"{svc}://{host}:{port}  {user}:{pw}",
                        "description": f"A credential harvested elsewhere in this engagement "
                                       f"({user}:{pw}) also authenticates to the {svc} service — "
                                       f"confirmed credential reuse / lateral movement.",
                        "remediation": "Use unique credentials per service/account, rotate the shared "
                                       "secret everywhere it was reused, segment the network, and enable "
                                       "MFA so a single leaked secret cannot pivot across services."})
                else:
                    findings.append({
                        "title": f"Weak/default credentials on {svc.upper()} ({host}:{port})",
                        "severity": "critical", "owasp": "A07", "mitre": "T1110.001",
                        "evidence": f"{svc}://{host}:{port}  {user}:{pw}",
                        "description": f"Hydra confirmed valid credentials ({user}:{pw}) on the {svc} "
                                       f"service — a default or weak password that grants direct access.",
                        "remediation": "Rotate the credential immediately, enforce a strong password "
                                       "policy, restrict the service to trusted networks / VPN, and enable "
                                       "MFA where the service supports it."})
            if hit:
                obs.append(f"{svc}:{port} — " + ("CREDENTIAL REUSED (lateral movement)" if reuse
                                                 else "WEAK CREDENTIALS FOUND"))
            else:
                obs.append(f"{svc}:{port} — " + ("harvested credentials rejected" if reuse
                                                 else "no weak/default creds in the bounded list"))
    finally:
        try:
            os.unlink(credfile)
        except OSError:
            pass
    label = ("hydra -C <harvested-creds> (credential-reuse spray)" if reuse
             else "hydra -C <bounded-list> (weak/default credential check)")
    return _result("hydra", label, rc, "\n".join(all_out), ms, findings, obs)


# ANSI colour codes some tools emit on stdout (sstimap/xsstrike use colorama);
# strip them before matching so findings aren't missed behind escape sequences.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(s: str) -> str:
    return _ANSI.sub("", s or "")


# ------------------------------------------ sstimap (SSTI detection, benign)
def sstimap(target, options=None, timeout=240):
    """Server-Side Template Injection via SSTImap. Runs detection only: stdin is
    /dev/null and we never pass --os-shell/--os-cmd, so after identifying the
    engine and injection point it exits rather than dropping to a shell — this is
    a confirmation (engine + injection point), not weaponization. Complements
    dalfox/commix by covering the template-engine RCE class (Jinja2/Twig/...)."""
    bin_ = BINARIES.get("sstimap", "sstimap")
    if not _which(bin_):
        return _result("sstimap", bin_, available=False)
    opts = options or {}
    cmd = [bin_, "-u", target]
    c = opts.get("cookies", "")
    if c:
        cmd += ["--cookie", c]
    rc, out, ms, err = _run(cmd, timeout)
    clean = _strip_ansi(out or "")
    findings = []
    eng = ""
    em = re.search(r"Engine:\s*([A-Za-z0-9_.+-]+)", clean)
    if em:
        eng = em.group(1)
    if re.search(r"identified the following injection point", clean, re.I) or eng:
        findings.append({
            "title": "Server-side template injection (SSTImap)" + (f" — {eng}" if eng else ""),
            "severity": "critical", "owasp": "A03", "mitre": "T1221",
            "evidence": (_extract(clean, "injection point", 400)
                         or (f"Engine: {eng}" if eng else "SSTImap confirmed SSTI")),
            "description": ("SSTImap confirmed a server-side template injection point"
                            + (f" in the {eng} engine" if eng else "")
                            + ". SSTI typically escalates to remote code execution."),
            "remediation": ("Never render user input as a template. Use a logic-less/sandboxed "
                            "engine, pass user data only as context variables, and validate input.")})
    return _result("sstimap", cmd, rc, clean, ms, findings, error=err)


# ------------------------------------------ xsstrike (advanced XSS discovery)
def xsstrike(target, options=None, timeout=240):
    """Advanced XSS discovery via XSStrike: context analysis, WAF-aware payloads
    and crawling, covering reflected/DOM cases dalfox may miss. Non-destructive —
    it only reports working vectors, it does not deploy persistent payloads."""
    bin_ = BINARIES.get("xsstrike", "xsstrike")
    if not _which(bin_):
        return _result("xsstrike", bin_, available=False)
    # --skip-poc: don't pop a browser PoC; -t low concurrency keeps it polite.
    cmd = [bin_, "-u", target, "--skip-poc", "-t", "5"]
    rc, out, ms, err = _run(cmd, timeout)
    clean = _strip_ansi(out or "")
    findings, seen = [], set()
    for raw in clean.splitlines():
        line = raw.strip()
        if ("Payload:" in line) or re.search(r"vulnerable webpage", line, re.I):
            key = line[:160]
            if key in seen:
                continue
            seen.add(key)
            findings.append({"title": "Cross-site scripting (XSStrike)", "severity": "high",
                             "owasp": "A03", "mitre": "T1059.007", "evidence": line[:300],
                             "description": "XSStrike produced a working XSS vector against a "
                                            "reflected/DOM parameter after context analysis.",
                             "remediation": "Context-aware output encoding; a strict CSP; validate input."})
    return _result("xsstrike", cmd, rc, clean, ms, findings[:20], error=err)


# ------------------------------- trivy (container image / repo / IaC / SBOM-SCA)
_TRIVY_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
              "LOW": "low", "UNKNOWN": "info"}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _looks_repo(art: str) -> bool:
    a = (art or "").strip().lower()
    return ("://" in a) or a.endswith(".git") or a.startswith("git@")


def trivy(target, options=None, timeout=600):
    """Supply-chain / container scanning via Trivy on an ARTIFACT (not the web
    target): a container image reference (`nginx:1.25`) or a git repo URL. Runs
    `trivy image` or `trivy repository` with the vuln (OS + language deps / SCA),
    misconfig (IaC) and secret scanners, and normalises CVEs, IaC findings and
    leaked secrets into the standard finding shape. The artifact is supplied by
    the campaign (operator sets it); an empty target is a no-op."""
    if not _which("trivy"):
        return _result("trivy", "trivy", available=False)
    art = (target or "").strip()
    if not art:
        return _result("trivy", "trivy", 0, "(no image/repo artifact configured)", 0,
                       [], ["no artifact target configured — skipped"])
    sev = (options or {}).get("severity", "LOW,MEDIUM,HIGH,CRITICAL")
    if _looks_repo(art):
        mode, scanners = "repository", "vuln,misconfig,secret"
    else:
        mode, scanners = "image", "vuln,secret"
    cmd = ["trivy", mode, "--quiet", "--no-progress", "--format", "json",
           "--scanners", scanners, "--severity", sev, art]
    rc, out, ms, err = _run(cmd, timeout)
    findings, obs = [], []
    try:
        data = json.loads(out[out.index("{"):out.rindex("}") + 1]) if "{" in out else {}
    except (ValueError, json.JSONDecodeError):
        data = {}
    for res in (data.get("Results") or []):
        where = res.get("Target", "") or res.get("Class", "")
        for v in (res.get("Vulnerabilities") or []):
            vid = v.get("VulnerabilityID", "CVE")
            pkg = v.get("PkgName", ""); ver = v.get("InstalledVersion", "")
            fix = v.get("FixedVersion", "")
            cvss = None
            for src in (v.get("CVSS") or {}).values():
                cvss = src.get("V3Score") or src.get("V2Score") or cvss
            findings.append({
                "title": f"Vulnerable dependency: {pkg} {ver} ({vid})",
                "severity": _TRIVY_SEV.get(v.get("Severity", "UNKNOWN"), "info"),
                "owasp": "A06", "mitre": "T1195.001",
                "evidence": f"{pkg} {ver} → {fix or 'no fixed version'}  [{vid}] ({where})",
                "description": (v.get("Title") or v.get("Description", "") or
                                f"{vid} affects {pkg} {ver}.")[:300],
                "remediation": (f"Upgrade {pkg} to {fix}." if fix else
                                "Upgrade the component to a patched release or apply the vendor fix."),
                "cvss": cvss, "cwe": ",".join(v.get("CweIDs", []) or [])})
        for mc in (res.get("Misconfigurations") or []):
            if (mc.get("Status") or "FAIL").upper() != "FAIL":
                continue
            findings.append({
                "title": f"IaC misconfiguration: {mc.get('Title', mc.get('ID', 'misconfig'))}",
                "severity": _TRIVY_SEV.get(mc.get("Severity", "UNKNOWN"), "info"),
                "owasp": "A05", "mitre": "T1610",
                "evidence": f"{mc.get('ID', '')}: {(mc.get('Message') or '')[:200]} ({where})",
                "description": (mc.get("Description", "") or "Infrastructure-as-code misconfiguration.")[:300],
                "remediation": (mc.get("Resolution", "") or "Apply the recommended secure configuration.")[:300]})
        for sec in (res.get("Secrets") or []):
            findings.append({
                "title": f"Hardcoded secret: {sec.get('RuleID', sec.get('Category', 'secret'))}",
                "severity": _TRIVY_SEV.get(sec.get("Severity", "HIGH"), "high"),
                "owasp": "A02", "mitre": "T1552.001",
                "evidence": f"{sec.get('Title', '')} @ {where}:{sec.get('StartLine', '?')}",
                "description": "Trivy found a hardcoded secret/credential in the artifact.",
                "remediation": "Remove the secret from the artifact, rotate it, and inject via a secrets manager."})
    findings.sort(key=lambda f: _SEV_RANK.get(f.get("severity", "info"), 4))
    obs.append(f"trivy {mode} on {art}: {len(findings)} finding(s)")
    return _result("trivy", cmd, rc, out, ms, findings[:80], obs, error=err)


# tools whose binary name differs from the registry key
BINARIES = {"testssl": "testssl", "gitsecrets": "git-dumper", "theharvester": "theHarvester",
            "zap": "zaproxy"}
# pure-python tools (no external binary) — always available
PY_TOOLS = {"jsendpoints"}

REGISTRY = {
    "nmap": nmap, "httpx": httpx, "nuclei": nuclei, "ffuf": ffuf,
    "whatweb": whatweb, "sqlmap": sqlmap,
    "subfinder": subfinder, "theharvester": theharvester, "dnsx": dnsx,
    "katana": katana, "wafw00f": wafw00f,
    "zap": zap, "dalfox": dalfox, "crlfuzz": crlfuzz, "commix": commix,
    "gau": gau, "arjun": arjun, "testssl": testssl, "wpscan": wpscan, "gitsecrets": gitsecrets,
    "jsendpoints": jsendpoints,
    "naabu": naabu, "tlsx": tlsx, "searchsploit": searchsploit, "hydra": hydra,
    "sstimap": sstimap, "xsstrike": xsstrike, "trivy": trivy,
}


def available_tools():
    return {name: (True if name in PY_TOOLS else _which(BINARIES.get(name, name)))
            for name in REGISTRY}
