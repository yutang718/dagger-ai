"""Auto-login — derive an authenticated session from credentials.

Given a campaign's login settings (URL + username/password), perform the login
once and return the session so the engine can inject it into web probes and the
cookie/header-capable tools. This lets scans reach pages *behind* the login,
instead of only the public landing page.

Three modes, covering the vast majority of username/password login pages:
  * form   — HTML form POST (application/x-www-form-urlencoded). Fetches the
             login page first to pick up any CSRF/anti-forgery hidden token and
             carry it into the POST. Session lives in Set-Cookie.
  * json   — JSON POST ({user_field: ..., pass_field: ...}). Session lives in
             Set-Cookie (and the response is scanned for a bearer token too).
  * bearer — JSON POST, then extract a token from the JSON response at
             `login_token_path` and send it as `Authorization: Bearer <token>`.

Pure-JS / SPA logins (login logic entirely client-side) are out of scope — they
need a headless browser; this module speaks HTTP directly.
"""
from __future__ import annotations

import json
import re

import httpx
from . import access

from . import config

# Hidden-input names that typically carry a CSRF / anti-forgery token.
_CSRF_RE = re.compile(
    r'<input[^>]+name=["\']([^"\']*(?:csrf|token|authenticity|__requestverification)[^"\']*)["\']'
    r'[^>]*value=["\']([^"\']*)["\']',
    re.I,
)
# Also match value-before-name ordering.
_CSRF_RE2 = re.compile(
    r'<input[^>]+value=["\']([^"\']*)["\'][^>]*name=["\']'
    r'([^"\']*(?:csrf|token|authenticity|__requestverification)[^"\']*)["\']',
    re.I,
)


def _dig(obj, dotted: str):
    cur = obj
    for part in (dotted or "").split("."):
        if part == "":
            continue
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _find_csrf(html: str):
    """Return (field, value) for a CSRF hidden input, or (None, None)."""
    if not html:
        return None, None
    m = _CSRF_RE.search(html)
    if m:
        return m.group(1), m.group(2)
    m = _CSRF_RE2.search(html)
    if m:
        return m.group(2), m.group(1)
    return None, None


def _jar_to_cookie(cookies) -> str:
    """Serialise an httpx cookie jar to a 'name=value; name=value' header."""
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def _scan_body_for_token(resp) -> str:
    """Best-effort bearer-token discovery in a login response body."""
    try:
        data = resp.json()
    except Exception:
        return ""
    for key in ("access_token", "accessToken", "token", "jwt", "id_token", "idToken"):
        v = _dig(data, key)
        if isinstance(v, str) and v:
            return v
    return ""


def _derive_session_raw(campaign, allow_internal: bool = False) -> dict:
    """Log in and return the captured session.

    Returns {"ok": bool, "cookies": str, "authz": str, "diag": str}, where
    `cookies` is a Cookie header value and `authz` is an Authorization header
    value (e.g. "Bearer x"). Either/both may be empty. Never raises — transport
    and parse errors are reported in `diag` with ok=False.
    """
    mode = (getattr(campaign, "login_mode", "") or "").strip().lower()
    url = (getattr(campaign, "login_url", "") or "").strip()
    user = getattr(campaign, "login_user", "") or ""
    pw = getattr(campaign, "login_password", "") or ""
    uf = (getattr(campaign, "login_user_field", "") or "username").strip()
    pf = (getattr(campaign, "login_pass_field", "") or "password").strip()
    if mode not in ("form", "json", "bearer"):
        return {"ok": False, "cookies": "", "authz": "", "diag": "auto-login disabled"}
    if not url or not user:
        return {"ok": False, "cookies": "", "authz": "",
                "diag": "login URL and username are required"}

    try:
        with access.client(url, allow_internal, timeout=config.REQUEST_TIMEOUT, follow_redirects=True,
                          headers={"User-Agent": "Dagger-AI/1.0"}) as c:
            if mode == "form":
                data = {uf: user, pf: pw}
                try:
                    pre = c.get(url)
                    cf, cv = _find_csrf(pre.text)
                    if cf:
                        data[cf] = cv
                except httpx.HTTPError:
                    cf = None
                r = c.post(url, data=data)
                ck = _jar_to_cookie(c.cookies)
                ok = bool(ck) and r.status_code < 400
                diag = (f"form login → HTTP {r.status_code}, "
                        f"{len(c.cookies)} cookie(s){', CSRF carried' if cf else ''}")
                if not ck:
                    diag += " — no Set-Cookie returned"
                return {"ok": ok, "cookies": ck, "authz": "", "diag": diag}

            # json / bearer both POST JSON credentials
            r = c.post(url, json={uf: user, pf: pw})
            ck = _jar_to_cookie(c.cookies)
            if mode == "json":
                ok = bool(ck) and r.status_code < 400
                diag = f"json login → HTTP {r.status_code}, {len(c.cookies)} cookie(s)"
                if not ck:
                    diag += " — no Set-Cookie (API may be token-based; try bearer mode)"
                return {"ok": ok, "cookies": ck, "authz": "", "diag": diag}

            # bearer
            tok = _dig(_safe_json(r), getattr(campaign, "login_token_path", "") or "token")
            if not isinstance(tok, str) or not tok:
                tok = _scan_body_for_token(r)
            if r.status_code >= 400:
                return {"ok": False, "cookies": ck, "authz": "",
                        "diag": f"bearer login → HTTP {r.status_code}"}
            if not tok:
                return {"ok": False, "cookies": ck, "authz": "",
                        "diag": f"bearer login → HTTP {r.status_code} but no token at "
                                f"'{getattr(campaign, 'login_token_path', 'token')}'"}
            return {"ok": True, "cookies": ck, "authz": f"Bearer {tok}",
                    "diag": f"bearer login → HTTP {r.status_code}, token captured"}
    except httpx.HTTPError as e:
        return {"ok": False, "cookies": "", "authz": "", "diag": f"login transport error: {type(e).__name__}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "cookies": "", "authz": "", "diag": f"login error: {type(e).__name__}"}


def _safe_json(resp):
    try:
        return resp.json()
    except Exception:
        return {}


# Login-page signals used to tell "still unauthenticated" from a real post-login
# page. We require two independent signals before declaring a session invalid, so
# a benign in-app password field (e.g. a change-password form) doesn't trip it.
_PW_RE = re.compile(r'type=["\']password["\']', re.I)
_USERFIELD_RE = re.compile(r'name=["\'](?:user(?:name)?|email|login)["\']', re.I)
_LOGIN_ACTION_RE = re.compile(
    r'action=["\'][^"\']*(?:login|signin|sign-in|auth|session)[^"\']*["\']', re.I)
_LOGIN_URL_RE = re.compile(r'(?:login|signin|sign-in|/auth\b|/sso\b)', re.I)


def verify_session(verify_url: str, cookies: str, authz: str,
                   allow_internal: bool = False) -> dict:
    """Confirm a captured session is actually authenticated by fetching a
    protected page and checking we are NOT bounced back to a login page.

    Many apps return 200 + a Set-Cookie even on a FAILED login (they just
    re-render the login form), so "we got a cookie" is not proof. Returns
    {"ok": bool, "diag": str}. ok=True when there is nothing to check against
    (no verify_url), so verification never blocks a scan it cannot evaluate."""
    if not verify_url:
        return {"ok": True, "diag": "no verify URL — verification skipped"}
    headers = {"User-Agent": "Dagger-AI/1.0"}
    if cookies:
        headers["Cookie"] = cookies
    if authz:
        headers["Authorization"] = authz
    try:
        with access.client(verify_url, allow_internal, timeout=config.REQUEST_TIMEOUT, follow_redirects=True,
                          headers=headers) as c:
            r = c.get(verify_url)
    except httpx.HTTPError as e:
        return {"ok": False, "diag": f"verify transport error: {type(e).__name__}"}
    final = str(r.url)
    if r.status_code >= 400:
        return {"ok": False, "diag": f"verify → HTTP {r.status_code}"}
    body = r.text or ""
    signals = 0
    if _PW_RE.search(body):
        signals += 1
    if _USERFIELD_RE.search(body):
        signals += 1
    if _LOGIN_ACTION_RE.search(body):
        signals += 1
    on_login_url = bool(_LOGIN_URL_RE.search(final))
    # Two independent login signals, or a login-looking landing URL plus one,
    # means the "session" is really just the login page again.
    if signals >= 2 or (on_login_url and signals >= 1):
        return {"ok": False,
                "diag": f"verify → login page still shown "
                        "(session NOT authenticated — check credentials / login mode)"}
    return {"ok": True, "diag": f"verify → HTTP {r.status_code}, authenticated"}


def derive_session(campaign, allow_internal: bool = False, verify_url: str = "") -> dict:
    """Log in, then (when verify_url is given) CONFIRM the session is really
    authenticated. A captured cookie alone is not proof of login, so this folds
    verify_session's verdict into `ok`/`diag` uniformly across all login modes.
    See _derive_session_raw for the form/json/bearer mechanics."""
    res = _derive_session_raw(campaign, allow_internal)
    if res.get("ok") and verify_url and (res.get("cookies") or res.get("authz")):
        v = verify_session(verify_url, res.get("cookies", ""), res.get("authz", ""),
                           allow_internal)
        res = {**res, "ok": bool(v.get("ok")),
               "diag": (res.get("diag", "") + " | " + v.get("diag", "")).strip(" |")}
    return res


class _AccountB:
    """Presents a campaign's SECOND (low-privilege) account to the login helpers.

    It proxies every attribute to the campaign but overrides login_user /
    login_password / session_cookies with the `_b` values, so the second account
    logs in through the SAME login_mode/login_url/field config as the primary —
    only the username and password differ."""

    def __init__(self, campaign):
        self._c = campaign

    def __getattr__(self, name):
        if name == "login_user":
            return getattr(self._c, "login_user_b", "") or ""
        if name == "login_password":
            return getattr(self._c, "login_password_b", "") or ""
        if name == "session_cookies":
            return getattr(self._c, "session_cookies_b", "") or ""
        return getattr(self._c, name)


def has_account_b(campaign) -> bool:
    """True when a second (low-priv) account is configured — either a pasted
    session (session_cookies_b) or auto-login credentials (login_user_b)."""
    return bool((getattr(campaign, "login_user_b", "") or "").strip()
                or (getattr(campaign, "session_cookies_b", "") or "").strip())


def derive_session_b(campaign, allow_internal: bool = False, verify_url: str = "") -> dict:
    """Log in as the campaign's second (low-priv) account. Same mechanics and
    verification as derive_session, applied through the _AccountB overlay."""
    return derive_session(_AccountB(campaign), allow_internal, verify_url=verify_url)
