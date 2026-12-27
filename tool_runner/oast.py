"""Built-in OAST (out-of-band application security testing) catcher store.

Blind vulnerabilities — blind SSRF, blind SSTI/RCE, blind command injection —
leave NO trace in the HTTP response the tester sees. The only proof is the
target reaching OUT to a host the tester controls. This module is the sidecar's
self-hosted interaction catcher: the app `register()`s to mint an unguessable
correlation token (handed out as a callback URL inside a payload), the target's
server-side fetch of that URL is `record()`ed here, and the app `poll()`s to see
whether the callback arrived — turning a signature guess into out-of-band proof.

Self-hosted and offline: no third-party interaction server (unlike the public
interactsh default). Pure stdlib, in-memory, and strictly bounded — expired
tokens, a token cap, and a per-token hit cap keep memory flat even under a flood
of callbacks from untrusted targets. Thread-safe: the catcher routes run on the
same uvicorn worker pool as the tool runs.
"""
from __future__ import annotations

import secrets
import threading
import time

# Bounds (an untrusted target controls how often it calls the catcher, so every
# dimension is capped and old state is evicted).
_TTL_SECONDS = 1800        # a correlation token lives 30 min, then is forgotten
_MAX_TOKENS = 512          # most concurrent live correlations
_MAX_HITS = 50             # most interactions retained per token


class OastStore:
    def __init__(self, ttl: int = _TTL_SECONDS, max_tokens: int = _MAX_TOKENS,
                 max_hits: int = _MAX_HITS):
        self._lock = threading.Lock()
        self._data: dict[str, dict] = {}   # token -> {"created": ts, "hits": [..]}
        self.ttl = ttl
        self.max_tokens = max_tokens
        self.max_hits = max_hits

    def _evict(self, now: float) -> None:
        """Caller holds the lock. Drop expired tokens, then the oldest if over cap."""
        dead = [t for t, v in self._data.items() if now - v["created"] > self.ttl]
        for t in dead:
            self._data.pop(t, None)
        if len(self._data) > self.max_tokens:
            overflow = sorted(self._data, key=lambda k: self._data[k]["created"])
            for t in overflow[: len(self._data) - self.max_tokens]:
                self._data.pop(t, None)

    def register(self) -> str:
        """Mint a fresh, unguessable correlation token."""
        now = time.time()
        token = secrets.token_hex(8)
        with self._lock:
            self._evict(now)
            self._data[token] = {"created": now, "hits": []}
        return token

    def record(self, token: str, interaction: dict) -> bool:
        """Record one inbound interaction for a KNOWN token. Returns False for an
        unknown/expired token (so random scanners can't grow the store), and
        silently drops interactions beyond the per-token cap."""
        with self._lock:
            v = self._data.get(token)
            if v is None:
                return False
            if len(v["hits"]) < self.max_hits:
                v["hits"].append(interaction)
            return True

    def poll(self, token: str):
        """Return a COPY of the interactions seen for a token, or None if the
        token is unknown/expired (lets the caller tell 'no callbacks yet' from
        'this correlation was never registered')."""
        with self._lock:
            v = self._data.get(token)
            return list(v["hits"]) if v is not None else None
