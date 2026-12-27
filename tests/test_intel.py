"""EPSS + KEV threat-intel enrichment and triage ordering. No real network:
intel._http is stubbed, and the module fails open when feeds error."""
from core import intel, engine


def _reset():
    intel._kev_cache["at"] = 0.0
    intel._kev_cache["set"] = frozenset()
    intel._epss_cache.clear()


class _Resp:
    def __init__(self, payload): self._p = payload
    def raise_for_status(self): pass
    def json(self): return self._p


class _Client:
    def __init__(self, routes): self.routes = routes
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def get(self, url, params=None): return _Resp(self.routes(url, params))


def _stub(monkeypatch, routes):
    monkeypatch.setattr(intel, "_http", lambda: _Client(routes))


# ------------------------------------------------- cve extraction
def test_cves_in_distinct_and_ordered():
    got = intel.cves_in("CVE-2021-44228 and cve-2021-44228", "see CVE-2024-4577")
    assert got == ["CVE-2021-44228", "CVE-2024-4577"]


# ------------------------------------------------- KEV / EPSS fetch
def test_kev_and_epss_fetch(monkeypatch):
    _reset()

    def routes(url, params):
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2021-44228"}, {"cveID": "CVE-2024-4577"}]}
        return {"data": [{"cve": "CVE-2021-44228", "epss": "0.97"},
                         {"cve": "CVE-2000-0001", "epss": "0.002"}]}
    _stub(monkeypatch, routes)
    kev = intel.kev_set()
    assert "CVE-2021-44228" in kev and "CVE-2024-4577" in kev
    epss = intel.epss_scores(["CVE-2021-44228", "CVE-2000-0001"])
    assert epss["CVE-2021-44228"] == 0.97 and epss["CVE-2000-0001"] == 0.002


def test_enrich_combines(monkeypatch):
    _reset()

    def routes(url, params):
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}
        return {"data": [{"cve": "CVE-2021-44228", "epss": "0.9"}]}
    _stub(monkeypatch, routes)
    out = intel.enrich(["CVE-2021-44228", "CVE-2000-0001"])
    assert out["CVE-2021-44228"] == {"epss": 0.9, "kev": True}
    assert out["CVE-2000-0001"] == {"epss": None, "kev": False}


def test_fail_open_on_network_error(monkeypatch):
    _reset()

    def boom():
        raise RuntimeError("no internet")
    monkeypatch.setattr(intel, "_http", boom)
    assert intel.kev_set() == frozenset()
    assert intel.epss_scores(["CVE-2021-44228"]) == {}
    # enrich still returns per-cve rows (kev False / epss None) — findings unchanged
    assert intel.enrich(["CVE-2021-44228"]) == {"CVE-2021-44228": {"epss": None, "kev": False}}


def test_disabled_gate(monkeypatch):
    _reset()
    monkeypatch.setattr(intel.config, "INTEL_ENABLED", False)
    assert intel.enrich(["CVE-2021-44228"]) == {}


# ------------------------------------------------- triage priority
def test_priority_kev_beats_high_epss_beats_cvss():
    kev = intel.priority(True, 0.01, 4.0)
    hi = intel.priority(False, 0.9, 9.8)
    mid = intel.priority(False, 0.2, 5.0)
    low = intel.priority(False, 0.0, 9.9)
    assert kev > hi > mid > low


# ------------------------------------------------- engine enrichment pass
class _F:
    def __init__(self, title="", evidence="", description=""):
        self.title, self.evidence, self.description = title, evidence, description
        self.epss, self.kev = None, False


class _Scalars:
    def __init__(self, rows): self._rows = rows
    def all(self): return self._rows


class _DB:
    def __init__(self, rows): self._rows = rows; self.flushed = False
    def scalars(self, *a, **k): return _Scalars(self._rows)
    def flush(self): self.flushed = True


def test_engine_enrich_findings_stamps_and_summarises(monkeypatch):
    rows = [_F(title="Log4Shell CVE-2021-44228 RCE"),
            _F(title="Info disclosure", evidence="no cve here")]
    monkeypatch.setattr(intel, "enabled", lambda: True)
    monkeypatch.setattr(intel, "enrich",
                        lambda cves: {"CVE-2021-44228": {"epss": 0.97, "kev": True}})
    triage = engine._enrich_findings(_DB(rows), 1)
    assert rows[0].kev is True and rows[0].epss == 0.97
    assert rows[1].kev is False and rows[1].epss is None       # no CVE → untouched
    assert triage["kev_count"] == 1 and triage["high_epss_count"] == 1
    assert triage["kev"] == ["CVE-2021-44228"]


def test_engine_enrich_findings_no_cves_is_empty(monkeypatch):
    monkeypatch.setattr(intel, "enabled", lambda: True)
    triage = engine._enrich_findings(_DB([_F(title="plain finding")]), 1)
    assert triage == {}
