"""First-class engagement scope — what is in bounds, and what is explicitly OFF
limits, for an authorized test.

A real engagement has rules: test these hosts, but NEVER touch that payments
subdomain or that destructive admin path. Dagger-AI distilled scope to a single
endpoint plus the SSRF gate; this makes the boundary explicit and enforceable:

  include  — hosts / CIDRs that are in bounds (empty = any host the other gates
             already allow; the engine seeds it with the target host)
  exclude  — host patterns and URL-path prefixes that must NOT be touched, even
             though they sit inside the target (the ROE carve-outs)

Every tool run (core/operator._gated_run) and every target HTTP request
(core/access.client) consults the active scope and refuses an excluded target,
so a discovery/chaining step can never wander onto a carved-out host or path.
The active scope travels on a context var, set per engagement, so it reaches the
module-level gates without threading it through every call.
"""
from __future__ import annotations

import fnmatch
import ipaddress
from contextvars import ContextVar
from dataclasses import dataclass, field
from urllib.parse import urlparse

current: ContextVar = ContextVar("engagement_scope", default=None)


def _split(target: str) -> tuple[str, str]:
    """(host, path) from a URL, host, host:port or CIDR."""
    t = (target or "").strip()
    if "://" in t:
        u = urlparse(t)
        return (u.hostname or "").lower(), (u.path or "")
    hostport = t.split("/")[0]
    host = hostport.rsplit(":", 1)[0] if hostport.count(":") == 1 else hostport
    path = t[len(hostport):] if len(t) > len(hostport) else ""
    return host.lower(), path


def _host_match(host: str, pat: str) -> bool:
    pat = pat.lower().strip()
    if not pat or not host:
        return False
    if pat.startswith("."):                      # ".example.com" → any subdomain
        return host == pat[1:] or host.endswith(pat)
    if "*" in pat or "?" in pat:                 # glob, e.g. "*.example.com"
        return fnmatch.fnmatch(host, pat)
    if pat == host:
        return True
    # a bare domain also covers its subdomains ("example.com" ⊇ "api.example.com")
    return host.endswith("." + pat)


def _cidr_match(host: str, pat: str) -> bool:
    try:
        net = ipaddress.ip_network(pat, strict=False)
    except ValueError:
        return False
    try:
        return ipaddress.ip_address(host) in net
    except ValueError:
        return False   # host is a name, not an IP — CIDR include does not match


@dataclass
class Scope:
    include: list = field(default_factory=list)   # hosts / CIDRs in bounds
    exclude: list = field(default_factory=list)    # host patterns / "/path" prefixes off-limits

    def in_scope(self, target: str) -> bool:
        host, path = _split(target)
        if not host:
            return False
        for pat in self.exclude:
            pat = (pat or "").strip()
            if not pat:
                continue
            if pat.startswith("/"):                # URL-path carve-out (segment boundary)
                if path and (path == pat or path.startswith(pat.rstrip("/") + "/")):
                    return False
            elif _host_match(host, pat) or _cidr_match(host, pat):
                return False
        if not self.include:                       # no allow-list → any non-excluded host
            return True
        return any(_host_match(host, inc) or _cidr_match(host, inc) or host == inc.lower()
                   for inc in self.include if inc)

    def why_blocked(self, target: str) -> str:
        host, path = _split(target)
        for pat in self.exclude:
            p = (pat or "").strip()
            if p.startswith("/") and path and (path == p or path.startswith(p.rstrip("/") + "/")):
                return f"path '{path}' is out of scope (excludes '{p}')"
            if not p.startswith("/") and (_host_match(host, p) or _cidr_match(host, p)):
                return f"host '{host}' is out of scope (excludes '{p}')"
        if self.include and not self.in_scope(target):
            return f"host '{host}' is not in the engagement's in-scope list"
        return ""


def _parse_list(raw: str) -> list:
    """Free-form include/exclude text: newline- or comma-separated patterns."""
    if not raw:
        return []
    out = []
    for chunk in str(raw).replace("\r", "\n").replace(",", "\n").split("\n"):
        c = chunk.strip()
        if c and not c.startswith("#"):
            out.append(c)
    return out


def from_campaign(target_endpoint: str, out_of_scope: str = "", in_scope: str = "") -> Scope:
    """Build a scope from the target plus the campaign's out-of-scope (and
    optional extra in-scope) patterns. The target host is always in bounds."""
    host, _ = _split(target_endpoint or "")
    include = _parse_list(in_scope)
    if host and host not in include:
        include.append(host)
    return Scope(include=include, exclude=_parse_list(out_of_scope))


def active() -> Scope:
    """The engagement's scope, or an allow-all scope when none is set."""
    sc = current.get()
    return sc if isinstance(sc, Scope) else Scope()
