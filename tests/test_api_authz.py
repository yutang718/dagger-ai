"""Authenticated API authorization tests: BFLA (OWASP API5) and confirmed
cross-account BOLA (OWASP API1) using a second, low-privilege account.

Covers the two new detectors in core.operator and the account-B login overlay
in core.login. No network: a tiny fake client answers per-URL."""
from core import operator, login


class _Resp:
    def __init__(self, status, text=""):
        self.status_code = status
        self.text = text


class _Client:
    """Fake httpx-style client: routes is {path_suffix: (status, body)}; an
    unlisted path is 404. Matches on the tail of the requested URL."""
    def __init__(self, routes):
        self.routes = routes

    def get(self, url):
        for suffix, (status, body) in self.routes.items():
            if url.endswith(suffix):
                return _Resp(status, body)
        return _Resp(404, "")


BASE = "http://t"
OPS_ID = [("GET", "/api/users/{id}", True)]


# --------------------------------------------------------------- differential BOLA
def test_bola_diff_confirmed_cross_account():
    # A sees alice@1 / bob@2; B sees alice@1 (SAME owner object → shared) and a
    # different object at 2 (proves the endpoint IS per-principal).
    a = _Client({"/api/users/1": (200, '{"id":1,"email":"alice@corp.com"}'),
                 "/api/users/2": (200, '{"id":2,"email":"bob@corp.com"}')})
    b = _Client({"/api/users/1": (200, '{"id":1,"email":"alice@corp.com"}'),
                 "/api/users/2": (200, '{"id":2,"email":"carol@corp.com"}')})
    out = operator._api_bola_diff(BASE, a, b, OPS_ID)
    assert len(out) == 1
    f = out[0].findings[0]
    assert f["severity"] == "high"
    assert "BOLA" in f["title"]
    assert "alice@corp.com" in out[0].evidence


def test_bola_diff_no_fp_on_shared_public_resource():
    # A and B get byte-identical responses for every id → no per-principal signal,
    # so even with an email present it must NOT be flagged (it is a shared resource).
    same1 = (200, '{"id":1,"email":"info@corp.com"}')
    same2 = (200, '{"id":2,"email":"info@corp.com"}')
    a = _Client({"/api/users/1": same1, "/api/users/2": same2})
    b = _Client({"/api/users/1": same1, "/api/users/2": same2})
    assert operator._api_bola_diff(BASE, a, b, OPS_ID) == []


def test_bola_diff_no_fp_without_owner_pii():
    # Per-principal endpoint, but the shared object carries no owner PII (email):
    # not enough to confirm a cross-account read.
    a = _Client({"/api/users/1": (200, '{"id":1,"status":"ok"}'),
                 "/api/users/2": (200, '{"id":2,"status":"ok"}')})
    b = _Client({"/api/users/1": (200, '{"id":1,"status":"ok"}'),
                 "/api/users/2": (200, '{"id":2,"status":"different"}')})
    assert operator._api_bola_diff(BASE, a, b, OPS_ID) == []


# ------------------------------------------------------------------------- BFLA
def test_bfla_low_priv_reaches_admin_function():
    ops = [("GET", "/api/admin/users", True), ("GET", "/api/profile", True)]
    b = _Client({"/api/admin/users": (200, '[{"id":1}]'),
                 "/api/profile": (200, '{"me":1}')})
    out = operator._api_bfla(BASE, b, ops)
    assert len(out) == 1                      # only the admin path, not /profile
    assert "/api/admin/users" in out[0].evidence
    assert out[0].findings[0]["title"].startswith("Broken Function Level")


def test_bfla_not_flagged_when_denied():
    ops = [("GET", "/api/admin/users", True)]
    b = _Client({"/api/admin/users": (403, "")})
    assert operator._api_bfla(BASE, b, ops) == []


def test_bfla_ignores_non_privileged_paths():
    ops = [("GET", "/api/profile", True), ("GET", "/api/cart", True)]
    b = _Client({"/api/profile": (200, "{}"), "/api/cart": (200, "{}")})
    assert operator._api_bfla(BASE, b, ops) == []


# --------------------------------------------------------------- account-B login
class _Campaign:
    login_mode = "form"
    login_url = "http://t/login"
    login_user = "admin"
    login_password = "adminpw"
    login_user_field = "username"
    login_pass_field = "password"
    login_token_path = "token"
    session_cookies = ""
    login_user_b = "lowpriv"
    login_password_b = "lowprivpw"
    session_cookies_b = ""


def test_account_b_overlay_swaps_credentials():
    c = _Campaign()
    ob = login._AccountB(c)
    # overridden
    assert ob.login_user == "lowpriv"
    assert ob.login_password == "lowprivpw"
    # reused from the primary config
    assert ob.login_mode == "form"
    assert ob.login_url == "http://t/login"
    assert ob.login_user_field == "username"


def test_has_account_b():
    assert login.has_account_b(_Campaign()) is True

    class _None:
        login_user_b = ""
        session_cookies_b = ""
    assert login.has_account_b(_None()) is False

    class _CookiesOnly:
        login_user_b = ""
        session_cookies_b = "sid=abc"
    assert login.has_account_b(_CookiesOnly()) is True
