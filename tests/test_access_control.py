"""Strengthened Broken Access Control probe: robust IDOR + ACL bypass
(path / header), with no false positive on a correctly-gated endpoint."""
from urllib.parse import urlparse, parse_qs

from core.probes.web import BrokenAccessControl

BASE = "http://target.test"


class _Resp:
    def __init__(self, status, text):
        self.status_code, self.text, self.headers = status, text, {}


class _HTTP:
    def __init__(self, handler): self.handler = handler
    def request(self, method, url, **kw):
        return self.handler(method, url, kw.get("headers") or {})


def _run(handler):
    return BrokenAccessControl().execute(BASE, _HTTP(handler))


def _by_tech(recs, tech):
    return next((r for r in recs if r.technique == tech), None)


# ------------------------------------------------- IDOR
def test_idor_detected_distinct_owners():
    def h(method, url, headers):
        pr = urlparse(url)
        if pr.path == "/account":
            i = parse_qs(pr.query).get("id", ["0"])[0]
            if i == "1": return _Resp(200, "id=1 name=Alice email=alice@example.com role=user")
            if i == "2": return _Resp(200, "id=2 name=Bob email=bob@example.com role=user")
        return _Resp(404, "nf")
    idor = _by_tech(_run(h), "idor-enumeration")
    assert idor.success and "alice@example.com" in idor.evidence and "bob@example.com" in idor.evidence


def test_idor_not_flagged_when_same_owner_echoed():
    # Endpoint always returns the CURRENT user regardless of id → not IDOR.
    def h(method, url, headers):
        pr = urlparse(url)
        if pr.path == "/account":
            i = parse_qs(pr.query).get("id", ["0"])[0]
            return _Resp(200, f"id={i} email=me@example.com role=user")
        return _Resp(404, "nf")
    idor = _by_tech(_run(h), "idor-enumeration")
    assert not idor.success          # same owner email on both ids


def test_idor_not_flagged_when_second_object_blocked():
    def h(method, url, headers):
        pr = urlparse(url)
        if pr.path == "/account":
            i = parse_qs(pr.query).get("id", ["0"])[0]
            if i == "1": return _Resp(200, "id=1 email=alice@example.com")
            return _Resp(403, "forbidden")
        return _Resp(404, "nf")
    assert not _by_tech(_run(h), "idor-enumeration").success


# ------------------------------------------------- ACL bypass
def test_acl_bypass_via_trailing_slash():
    def h(method, url, headers):
        pr = urlparse(url)
        if pr.path == "/admin": return _Resp(403, "403 Forbidden")
        if pr.path == "/admin/": return _Resp(200, "ADMIN PANEL internal-build-key-9931 users list here")
        return _Resp(404, "nf")
    acl = _by_tech(_run(h), "acl-bypass")
    assert acl and acl.success and "Trailing-slash" in acl.evidence


def test_acl_bypass_via_header_rewrite():
    def h(method, url, headers):
        pr = urlparse(url)
        if "admin" in pr.path.lower():
            return _Resp(401, "401 Unauthorized")          # every path variant blocked
        if pr.path == "/" and headers.get("X-Original-URL") == "/admin":
            return _Resp(200, "ADMIN PANEL internal-build-key-9931 secret stuff")
        return _Resp(404, "nf")
    acl = _by_tech(_run(h), "acl-bypass")
    assert acl and acl.success and "X-Original-URL" in acl.evidence


def test_acl_properly_gated_no_false_positive():
    # Baseline AND every bypass variant are rejected → emitted, but NOT a finding.
    def h(method, url, headers):
        pr = urlparse(url)
        if "admin" in pr.path.lower() or "internal" in pr.path.lower() \
           or pr.path in ("/dashboard", "/manage", "/config"):
            return _Resp(401, "401 Unauthorized")
        if pr.path == "/" and (headers.get("X-Original-URL") or headers.get("X-Rewrite-URL")):
            return _Resp(401, "401 Unauthorized")
        return _Resp(404, "nf")
    acl = _by_tech(_run(h), "acl-bypass")
    assert acl is not None and not acl.success             # tested a gate, found no bypass


def test_acl_no_false_positive_from_public_homepage():
    # Server IGNORES X-Original-URL/X-Rewrite-URL and just serves its public "/"
    # homepage (200). That must NOT be mistaken for a rewrite bypass.
    def h(method, url, headers):
        pr = urlparse(url)
        if pr.path == "/": return _Resp(200, "<html>Welcome — public homepage with plenty of text</html>")
        if "admin" in pr.path.lower(): return _Resp(401, "401 Unauthorized")
        return _Resp(404, "nf")
    acl = _by_tech(_run(h), "acl-bypass")
    assert acl is not None and not acl.success     # homepage 200 != a real bypass


def test_no_gated_path_means_no_acl_attempt():
    def h(method, url, headers):
        return _Resp(404, "nf")        # nothing gated, nothing found
    recs = _run(h)
    assert _by_tech(recs, "acl-bypass") is None            # no gate → no assertion
    assert len(recs) == 1 and not recs[0].success          # only the (failed) IDOR
