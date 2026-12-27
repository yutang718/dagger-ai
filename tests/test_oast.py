"""OAST blind-vulnerability confirmation: store, app client, and SSRF probe."""
import os
import sys

import pytest

from core import config, oast
from core.probes.web import SSRF

# The runner-side store is pure stdlib; import it directly from the sidecar dir.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tool_runner"))
import oast as runner_oast  # noqa: E402  (sidecar module, not core.oast)


# --------------------------------------------------------------- runner store
def test_store_register_record_poll():
    store = runner_oast.OastStore()
    tok = store.register()
    assert store.poll(tok) == []                      # known, no hits yet
    assert store.record(tok, {"method": "GET"}) is True
    hits = store.poll(tok)
    assert len(hits) == 1 and hits[0]["method"] == "GET"


def test_store_unknown_token():
    store = runner_oast.OastStore()
    assert store.poll("deadbeef") is None             # never registered
    assert store.record("deadbeef", {"x": 1}) is False  # not recorded


def test_store_caps_hits_per_token():
    store = runner_oast.OastStore(max_hits=3)
    tok = store.register()
    for i in range(10):
        store.record(tok, {"i": i})
    assert len(store.poll(tok)) == 3                  # bounded


def test_store_evicts_expired():
    store = runner_oast.OastStore(ttl=-1)             # everything is already expired
    tok = store.register()
    store.register()                                  # triggers _evict of the first
    assert store.poll(tok) is None


# --------------------------------------------------------------- app client
def test_enabled_gates_on_config(monkeypatch):
    monkeypatch.setattr(config, "TOOL_RUNNER_URL", "http://tool-runner:9020")
    monkeypatch.setattr(config, "OAST_ENABLED", True)
    assert oast.enabled() is True
    monkeypatch.setattr(config, "OAST_ENABLED", False)
    assert oast.enabled() is False


def test_start_returns_none_when_disabled(monkeypatch):
    monkeypatch.setattr(config, "OAST_ENABLED", False)
    assert oast.start() is None


def test_session_wait_returns_on_first_hit(monkeypatch):
    calls = {"n": 0}

    def fake_poll(cid):
        calls["n"] += 1
        return [{"method": "GET", "remote": "10.0.0.9"}] if calls["n"] >= 2 else []

    monkeypatch.setattr(oast, "_poll", fake_poll)
    sess = oast.Session("abcd", "http://tool-runner:9020/oast/c/abcd")
    hits = sess.wait(timeout=5, interval=0)           # interval 0 → no real sleep
    assert hits and hits[0]["remote"] == "10.0.0.9"
    assert calls["n"] == 2                            # stopped as soon as a hit arrived


# --------------------------------------------------------------- SSRF probe
class _Resp:
    def __init__(self, text=""):
        self.text = text
        self.status_code = 200
        self.headers = {}


class _Http:
    """Minimal stand-in for the scoped httpx client the probe is handed."""
    def request(self, method, url, **kw):
        return _Resp("nothing reflected here")        # no in-band SSRF signal


def _fake_session(hit):
    class _S:
        correlation_id = "corr123"
        url = "http://tool-runner:9020/oast/c/corr123"
        def wait(self, timeout=6, interval=1.2):
            return [hit] if hit else []
    return _S()


def test_ssrf_blind_oast_confirmed(monkeypatch):
    monkeypatch.setattr(oast, "enabled", lambda: True)
    monkeypatch.setattr(oast, "start",
                        lambda: _fake_session({"method": "GET", "remote": "10.1.2.3"}))
    recs = SSRF().execute("http://real.example.com/open?target=x", _Http())
    assert len(recs) == 1
    assert recs[0].success and recs[0].technique == "blind-ssrf-oast"
    assert "10.1.2.3" in recs[0].evidence


def test_ssrf_blind_oast_no_callback(monkeypatch):
    monkeypatch.setattr(oast, "enabled", lambda: True)
    monkeypatch.setattr(oast, "start", lambda: _fake_session(None))
    recs = SSRF().execute("http://real.example.com/open?target=x", _Http())
    assert len(recs) == 1
    assert not recs[0].success and recs[0].technique == "blind-ssrf-oast"


def test_ssrf_disabled_skips_blind(monkeypatch):
    monkeypatch.setattr(oast, "enabled", lambda: False)
    # No URL-ish param and not the demo app → nothing to inject, no blind attempt.
    recs = SSRF().execute("http://real.example.com/", _Http())
    assert len(recs) == 1
    assert not recs[0].success and recs[0].technique == "internal-metadata-fetch"
