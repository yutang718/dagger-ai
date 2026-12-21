"""Minimal single-operator auth: a bearer token issued at login.

Dagger-AI is a self-hosted, single-tenant tool; this gate keeps the console
and API from being driven by anyone who can reach the port. Credentials come
from the environment (DAGGER_ADMIN_USER / DAGGER_ADMIN_PASSWORD).
"""
from __future__ import annotations

import hashlib
import hmac
import time
from collections import deque
from threading import Lock

from fastapi import Depends, Header, HTTPException

from . import config


def _sign(payload: str) -> str:
    sig = hmac.new(config.SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def issue_token(user: str) -> str:
    exp = int(time.time()) + config.TOKEN_HOURS * 3600
    return _sign(f"{user}:{exp}")


def verify(token: str) -> str | None:
    try:
        payload, sig = token.rsplit(".", 1)
    except ValueError:
        return None
    if not hmac.compare_digest(_sign(payload).rsplit(".", 1)[1], sig):
        return None
    user, exp = payload.rsplit(":", 1)
    if user != config.ADMIN_USER or int(exp) <= time.time():
        return None
    return user


# Single-operator, process-local throttle. Never trust a forwarded IP header.
_failures = deque()
_lock = Lock()


def login(user: str, password: str) -> str | None:
    with _lock:
        now = time.monotonic()
        while _failures and _failures[0] <= now - 60:
            _failures.popleft()
        if len(_failures) >= 10:
            raise HTTPException(429, "Too many attempts", headers={"Retry-After": "60"})
        if (config.ADMIN_PASSWORD and config.SECRET_KEY
                and hmac.compare_digest(user.encode(), config.ADMIN_USER.encode())
                and hmac.compare_digest(password.encode(), config.ADMIN_PASSWORD.encode())):
            _failures.clear()
            return issue_token(user)
        _failures.append(now)
        return None


def current_user(authorization: str = Header(default="")) -> str:
    token = authorization[7:] if authorization.lower().startswith("bearer ") else authorization
    user = verify(token)
    if not user:
        raise HTTPException(status_code=401, detail="not authenticated")
    return user


auth_dep = Depends(current_user)
