"""crlfuzz integration: CRLF injection / HTTP response splitting detection.
Exercises the tool wrapper's finding extraction (no live binary — _run is
stubbed), the auth-cookie argv, the REGISTRY entry, and that the probe is
registered across the core maps (operator / policy / translations)."""
import pytest

from tool_runner import tools


def _stub(monkeypatch, out, rc=0):
    monkeypatch.setattr(tools, "_which", lambda name: True)
    monkeypatch.setattr(tools, "_run", lambda cmd, timeout=240: (rc, out, 12, None))


# ---------------------------------------------------------- finding extraction
def test_crlfuzz_flags_reflected_crlf(monkeypatch):
    out = ("[crlfuzz] v2.0.0 by @dwisiswant0\n"            # banner → must be ignored
           "https://victim.example/redirect?url=1%0d%0aSet-Cookie:crlf=1\n")
    _stub(monkeypatch, out)
    res = tools.crlfuzz("https://victim.example/redirect?url=1")
    assert res["available"] is True
    assert len(res["findings"]) == 1
    f = res["findings"][0]
    assert f["severity"] == "medium" and f["owasp"] == "A03"
    assert "CRLF" in f["title"]
    assert f["evidence"].startswith("https://victim.example/redirect")


def test_crlfuzz_dedups_repeated_urls(monkeypatch):
    url = "https://v.example/x?q=1%0d%0aX:1"
    _stub(monkeypatch, url + "\n" + url + "\n")
    assert len(tools.crlfuzz("https://v.example/x?q=1")["findings"]) == 1


def test_crlfuzz_no_finding_when_clean(monkeypatch):
    # silent run with no vulnerable URL (only banner noise) → nothing flagged
    _stub(monkeypatch, "[crlfuzz] v2.0.0 by @dwisiswant0\n")
    assert tools.crlfuzz("https://safe.example/")["findings"] == []


def test_crlfuzz_unavailable_when_binary_missing(monkeypatch):
    monkeypatch.setattr(tools, "_which", lambda name: False)
    res = tools.crlfuzz("https://x.example/")
    assert res["available"] is False and res["findings"] == []


# --------------------------------------------------------------- auth / argv
def test_crlfuzz_cookie_and_auth_header_argv():
    assert tools._cookie_args("crlfuzz", {"cookies": "sess=abc"}) == ["-H", "Cookie: sess=abc"]
    assert tools._cookie_args("crlfuzz", {"auth_header": "Bearer t0k"}) == \
        ["-H", "Authorization: Bearer t0k"]


def test_crlfuzz_in_registry():
    assert "crlfuzz" in tools.REGISTRY
    assert tools.REGISTRY["crlfuzz"] is tools.crlfuzz


# ------------------------------------------------ core-side probe registration
def test_crlfuzz_probe_registered_in_core():
    from core import operator, policy, translations
    assert operator.MODULES["crli_crlfuzz"] == ("exploit", "crlfuzz")
    assert "crlfuzz" in operator.MODULE_META["crli_crlfuzz"][0].lower()
    assert policy.TOOL_TIER["crlfuzz"] == "exploit"
    assert "crli_crlfuzz" in translations.MODULE_ZH
