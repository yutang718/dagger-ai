"""Engagement world model — the structured battlefield map.

An engagement gathers evidence as free-form tool output. This distils that into
typed, linked entities — services and credentials — so the planner reasons over
a map instead of prose, and so one finding's output can feed the next attack
(credential spray, attack-path chaining).

It is DERIVED from the engagement's AttemptRec list (the source of truth the
engine already persists), so it needs no schema change and always reflects
everything gathered so far; rebuild it cheaply whenever the current picture is
needed. It is an additive layer: the existing evidence digest still carries
CVEs, endpoints and the full finding list, while this adds the structured asset
inventory and — the piece prose cannot express — which credentials are held and
which discovered services they have NOT yet been tried against.

Secrets are masked in the text projection: the planner only needs to know a
credential exists and where it might apply, not its plaintext. The real value
stays on the model for an executor (credential spray) to use.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# Services a harvested username/password pair is worth spraying against.
AUTH_SERVICES = {
    "ssh", "ftp", "ftps", "sftp", "mysql", "mariadb", "postgresql", "postgres",
    "mssql", "ms-sql", "oracle", "rdp", "ms-wbt-server", "smb", "microsoft-ds",
    "netbios-ssn", "ldap", "ldaps", "vnc", "telnet", "redis", "mongodb", "mongod",
    "rlogin", "rexec", "pop3", "imap", "smtp", "winrm", "docker", "kubernetes",
}

# nmap/naabu observation: "80/tcp open — http Apache httpd 2.2.8" (name/product
# optional; naabu emits just "80/tcp open").
_SERVICE = re.compile(
    r"\b(\d{1,5})/(tcp|udp)\s+open\b(?:\s*[—:\-]+\s*([A-Za-z0-9_.\-]+)?\s*(.*))?", re.I)
_VERNUM = re.compile(r"\d+\.\d+(?:\.\d+)?")

# Credential evidence shapes the tools actually emit:
#   default-cred probe : "default credentials accepted: admin:admin"
#   hydra              : "ssh://10.0.0.5:22  root:toor"
#   secret scanner     : title "Secret leaked in repo: AWS", evidence "AWS: AKIA…"
_CRED_DEFAULT = re.compile(r"credentials?\s+accepted:\s*([^\s:]{1,64}):(\S{0,128})", re.I)
_CRED_HYDRA = re.compile(r"\b([a-z][a-z0-9+.\-]*)://([^\s/:]+):(\d{1,5})\s+([^\s:]{1,64}):(\S*)", re.I)
_SECRET_TOKEN = re.compile(r"(sk-[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}|gh[pousr]_[A-Za-z0-9]{20,}"
                           r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,})")
# CHAINING — credentials inside content a vuln exposed (LFI/traversal config
# reads, SSRF cloud-metadata, a leaked .env or DSN, a verbose error). A
# connection string "scheme://user:pass@host[:port]" carries a user+password
# together; a cloud metadata document exposes an STS secret key. These become
# credentials the spray step can then reuse — one finding feeding the next.
_CONN_STRING = re.compile(
    r"\b([a-z][a-z0-9+.\-]{1,15})://([^\s:/@]{1,64}):([^\s/@]{1,128})@([a-z0-9.\-]{1,255})(?::(\d{1,5}))?", re.I)
# Schemes that denote a service worth reusing a credential on (not web pages).
_CONN_SERVICE_SCHEMES = {
    "mysql", "mariadb", "postgres", "postgresql", "mongodb", "mongodb+srv", "redis",
    "rediss", "amqp", "amqps", "ftp", "ftps", "sftp", "ssh", "mssql", "sqlserver",
    "jdbc", "oracle", "ldap", "ldaps", "smb", "cifs", "rabbitmq", "memcached", "db2",
}
_CLOUD_SECRET = re.compile(
    r'"?(?:aws_)?secret[_a-z]*access[_a-z]*key"?\s*[:=]\s*"?([A-Za-z0-9/+=]{16,80})', re.I)


def secrets_in(text: str) -> list[str]:
    """Masked labels of the credentials/secrets exposed in `text`, reusing the
    same chaining regexes the world model harvests with. Used for post-
    exploitation impact evidence — proof that a confirmed read reaches real
    secrets. Deduplicated; values are masked so the evidence never carries a
    usable secret in the clear."""
    text = text or ""
    found: list[str] = []
    seen: set = set()

    def _add(label: str, raw: str):
        key = (label, raw)
        if raw and key not in seen:
            seen.add(key)
            tail = raw[-4:] if len(raw) > 4 else ""
            found.append(f"{label} (…{tail})" if tail else label)

    for tok in _SECRET_TOKEN.findall(text):
        _add("API token/JWT", tok)
    for key in _CLOUD_SECRET.findall(text):
        _add("cloud secret access key", key)
    for scheme, u, pw, _h, _port in _CONN_STRING.findall(text):
        if scheme.lower() in _CONN_SERVICE_SCHEMES:
            _add(f"{scheme.lower()} DSN credential", f"{u}:{pw}")
    for u, p in _CRED_DEFAULT.findall(text):
        _add("credential pair", f"{u}:{p}")
    return found


@dataclass
class Service:
    host: str
    port: int
    proto: str = "tcp"
    name: str = ""       # ssh, http, mysql…
    product: str = ""    # OpenSSH, Apache httpd…
    version: str = ""

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}/{self.proto}"

    @property
    def label(self) -> str:
        who = self.name or "unknown"
        ver = f" {self.product}".rstrip() + (f" {self.version}" if self.version else "")
        return f"{self.port}/{self.proto} {who}{ver}".strip()

    @property
    def is_auth(self) -> bool:
        return (self.name or "").lower() in AUTH_SERVICES


@dataclass
class Credential:
    username: str
    secret: str = ""
    source: str = ""          # default-cred | hydra | secret-scan | config-leak
    kind: str = "password"    # password | token
    origin: str = ""          # the finding/context it was harvested from (attack-path provenance)
    tried: set = field(default_factory=set)   # Service.key values already attempted

    @property
    def key(self) -> tuple:
        return (self.username, self.secret, self.kind)

    def masked(self) -> str:
        s = self.secret or ""
        if not s:
            return "(blank)"
        return (s[:2] + "***") if len(s) > 2 else "***"


def _mask_label(cred: Credential) -> str:
    who = cred.username or "(token)"
    return f"{who}:{cred.masked()} [{cred.kind}, from {cred.source or '?'}]"


class WorldModel:
    def __init__(self, host: str = ""):
        self.host = host
        self.services: dict[str, Service] = {}
        self.credentials: dict[tuple, Credential] = {}

    # ------------------------------------------------------------------ build
    @classmethod
    def from_attempts(cls, attempts, host: str = "") -> "WorldModel":
        wm = cls(host)
        for a in attempts or []:
            texts: list[str] = []
            for st in (getattr(a, "steps", None) or []):
                if st.response:
                    texts.extend(st.response.splitlines())
                if st.note:
                    texts.append(st.note)
            findings = getattr(a, "findings", None) or []
            for f in findings:
                texts.append(f.get("title", ""))
                texts.append(str(f.get("evidence", "")))
            source = getattr(a, "technique", "") or getattr(a, "phase", "") or ""
            # Provenance for the attack path: the finding/context this attempt is
            # about, so a credential harvested here remembers where it came from.
            origin = ""
            for f in findings:
                if f.get("title"):
                    origin = f["title"]
                    break
            origin = origin or getattr(a, "objective", "") or source
            for line in texts:
                wm._ingest_service(line)
                wm._ingest_credentials(line, source, origin)
        return wm

    def _ingest_service(self, line: str):
        m = _SERVICE.search(line or "")
        if not m:
            return
        port = int(m.group(1))
        if not 0 < port < 65536:
            return
        proto = m.group(2).lower()
        name = (m.group(3) or "").strip().lower()
        rest = (m.group(4) or "").strip()
        version = ""
        vm = _VERNUM.search(rest)
        if vm:
            version = vm.group(0)
            product = rest[:vm.start()].strip()
        else:
            product = rest
        svc = Service(self.host or "target", port, proto, name=name,
                      product=product[:60], version=version)
        cur = self.services.get(svc.key)
        # Keep the richest observation (nmap -sV beats naabu's bare "open").
        if cur is None or (not cur.name and svc.name) or (not cur.version and svc.version):
            self.services[svc.key] = svc

    def _ingest_credentials(self, line: str, source: str, origin: str = ""):
        """Extract credentials only from the precise shapes the tools emit, so a
        spray never fires on a host:port or URL fragment mistaken for a pair."""
        line = line or ""
        for u, p in _CRED_DEFAULT.findall(line):
            self._add_cred(Credential(u, p, source="default-cred", origin=origin))
        for scheme, host, port, u, p in _CRED_HYDRA.findall(line):
            c = Credential(u, p, source="hydra", origin=origin)
            # hydra already proved it on this service — mark it tried there.
            c.tried.add(f"{host}:{int(port)}/tcp")
            self._add_cred(c)
        for tok in _SECRET_TOKEN.findall(line):
            self._add_cred(Credential("", tok, source="secret-scan", kind="token", origin=origin))
        # Chaining: credentials inside content a vuln exposed.
        for scheme, u, pw, _h, _port in _CONN_STRING.findall(line):
            if scheme.lower() in _CONN_SERVICE_SCHEMES:
                self._add_cred(Credential(u, pw, source="config-leak", origin=origin))
        for key in _CLOUD_SECRET.findall(line):
            self._add_cred(Credential("", key, source="config-leak", kind="token", origin=origin))

    def _add_cred(self, cred: Credential):
        cur = self.credentials.get(cred.key)
        if cur is None:
            self.credentials[cred.key] = cred
            return
        cur.tried |= cred.tried
        if not cur.origin and cred.origin:   # remember where it was first harvested
            cur.origin = cred.origin

    def find_credential(self, username: str, secret: str):
        """Look a credential up by its plaintext pair (used to recover the
        attack-path provenance of a confirmed credential-reuse finding)."""
        for c in self.credentials.values():
            if c.username == username and c.secret == secret:
                return c
        return None

    # ------------------------------------------------------------- chain queries
    def service_list(self) -> list[Service]:
        return sorted(self.services.values(), key=lambda s: s.port)

    def auth_services(self) -> list[Service]:
        return [s for s in self.service_list() if s.is_auth]

    def password_credentials(self) -> list[Credential]:
        return [c for c in self.credentials.values() if c.username and c.kind == "password"]

    def untried_sprays(self) -> list[tuple]:
        """(credential, service) pairs worth trying: a username/password we hold
        against a discovered auth service we have not yet tried it on."""
        pairs = []
        for c in self.password_credentials():
            for s in self.auth_services():
                if s.key not in c.tried:
                    pairs.append((c, s))
        return pairs

    def mark_tried(self, cred: Credential, service: Service):
        stored = self.credentials.get(cred.key)
        (stored or cred).tried.add(service.key)

    # ------------------------------------------------------------------ project
    def digest(self, lang: str = "en", cap: int = 4000) -> str:
        """Compact structured projection for the planner. Secrets are masked."""
        zh = lang == "zh"
        L = lambda en, cn: cn if zh else en
        out: list[str] = []
        svcs = self.service_list()
        if svcs:
            out.append(L("Discovered services:", "已发现服务:"))
            for s in svcs:
                out.append(f"  - {self.host or 'target'} {s.label}")
        creds = list(self.credentials.values())
        if creds:
            out.append(L("Credentials held (secrets masked):", "持有的凭据(已掩码):"))
            for c in creds:
                out.append(f"  - {_mask_label(c)}")
        sprays = self.untried_sprays()
        if sprays:
            out.append(L("Untried credential sprays (chaining opportunities):",
                         "未尝试的凭据喷洒(可链接机会):"))
            by_cred: dict[str, list[str]] = {}
            for c, s in sprays:
                by_cred.setdefault(_mask_label(c), []).append(s.label)
            for who, targets in by_cred.items():
                out.append(f"  - {who} → " + ", ".join(sorted(set(targets))))
        if not out:
            return ""
        header = L("[WORLD MODEL — structured state]", "[世界模型 — 结构化状态]")
        return (header + "\n" + "\n".join(out))[:cap]

    def to_public(self) -> dict:
        """JSON projection for the console. Secrets are masked — the UI only shows
        that a credential exists and where it might apply, never its plaintext."""
        by_cred: dict = {}
        for c, s in self.untried_sprays():
            by_cred.setdefault(c.key, {"cred": _mask_label(c), "targets": []})["targets"].append(s.label)
        return {
            "host": self.host,
            "services": [{"label": s.label, "port": s.port, "name": s.name, "auth": s.is_auth}
                         for s in self.service_list()],
            "credentials": [{"label": _mask_label(c), "username": c.username, "source": c.source,
                             "kind": c.kind, "origin": c.origin} for c in self.credentials.values()],
            "sprays": [{"cred": v["cred"], "targets": sorted(set(v["targets"]))}
                       for v in by_cred.values()],
        }
