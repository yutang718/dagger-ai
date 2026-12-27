"""Out-of-band (OAST) blind-vulnerability confirmation client.

Blind SSRF / SSTI / RCE leave no evidence in the HTTP response the tester sees:
the only proof is the target reaching OUT to a host we control. This client
drives the tool-runner's built-in OAST catcher (tool_runner/oast.py):

  * start()  — register a correlation and get an unguessable callback URL to
               plant in a payload;
  * wait()   — after the payload is delivered, block briefly for the target's
               server-side fetch of that URL to arrive.

An inbound callback is out-of-band proof — it upgrades a signature guess to an
evidence-backed finding and cuts false positives, the way XBOW-style validators
sit OUTSIDE the model and check its claims against reality.

Self-hosted and offline: the catcher is the sidecar, not a third-party
interaction server. Every call degrades silently (returns None / []) when OAST
is disabled or the runner is unreachable, so probes behave exactly as before.
"""
from __future__ import annotations

import time

import httpx

from . import config, tools_client


def enabled() -> bool:
    return bool(config.OAST_ENABLED and config.TOOL_RUNNER_URL)


class Session:
    """One registered correlation: the callback URL to plant, and polling."""

    def __init__(self, correlation_id: str, url: str):
        self.correlation_id = correlation_id
        self.url = url

    def poll(self) -> list:
        return _poll(self.correlation_id)

    def wait(self, timeout: float = 6.0, interval: float = 1.2) -> list:
        """Block up to `timeout` seconds for the first callback, returning as
        soon as any interaction arrives (so a fast hit doesn't wait the whole
        budget). Returns [] if nothing called back in time."""
        hits = self.poll()
        deadline = time.monotonic() + max(0.0, timeout)
        while not hits and time.monotonic() < deadline:
            time.sleep(interval)
            hits = self.poll()
        return hits


def start() -> "Session | None":
    """Register a correlation with the runner's catcher. None when OAST is
    disabled or the runner can't be reached (caller skips the blind path)."""
    if not enabled():
        return None
    try:
        with httpx.Client(timeout=15) as c:
            r = c.post(f"{config.TOOL_RUNNER_URL}/oast/register",
                       headers=tools_client._headers())
            if r.status_code >= 400:
                return None
            d = r.json()
    except Exception:
        return None
    cid, url = d.get("correlation_id"), d.get("url")
    return Session(cid, url) if cid and url else None


def _poll(correlation_id: str) -> list:
    try:
        with httpx.Client(timeout=15) as c:
            r = c.post(f"{config.TOOL_RUNNER_URL}/oast/poll",
                       headers=tools_client._headers(),
                       json={"correlation_id": correlation_id})
            if r.status_code >= 400:
                return []
            return r.json().get("hits", []) or []
    except Exception:
        return []
