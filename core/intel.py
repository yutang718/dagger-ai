"""Threat-intel enrichment for findings: EPSS and CISA KEV.

EPSS (FIRST.org) is the probability a CVE is exploited in the next 30 days;
CISA KEV is the catalogue of CVEs *confirmed exploited in the wild*. Together
they turn a flat findings list into a triage order — surface what is actually
being exploited first, not merely what scores high on CVSS.

Self-hosted and FAIL-OPEN: with no internet, or when the feeds are down or
disabled, enrichment is skipped silently and findings keep their CVSS/severity.
Uses its OWN http client (NOT access.client, which is scoped to the engagement
target and would reject these feeds), with short timeouts and in-process caches
so a run makes at most one small batch of requests.
"""
from __future__ import annotations

import re
import threading
import time

import httpx

from . import config

_CVE_RE = re.compile(r"CVE-\d{4}-\d{3,7}", re.I)

_lock = threading.Lock()
_kev_cache: dict = {"at": 0.0, "set": frozenset()}   # TTL-cached KEV id set
_epss_cache: dict[str, float] = {}                    # CVE -> epss, process-lifetime

# Triage: KEV (in the wild) dominates, then an EPSS band, then CVSS. FIRST.org's
# EPSS is heavily long-tailed — the vast majority sit far below 0.1, so >=0.1 is
# already a meaningfully elevated probability.
EPSS_HIGH = 0.10


def enabled() -> bool:
    return bool(getattr(config, "INTEL_ENABLED", True))


def cves_in(*texts) -> list[str]:
    """Distinct, upper-cased CVE ids mentioned across the given texts, in order."""
    found: list[str] = []
    for t in texts:
        for m in _CVE_RE.findall(str(t or "")):
            u = m.upper()
            if u not in found:
                found.append(u)
    return found


def _http() -> httpx.Client:
    return httpx.Client(timeout=getattr(config, "INTEL_TIMEOUT", 8), trust_env=False,
                        headers={"User-Agent": "Dagger-AI/intel"})


def kev_set() -> frozenset:
    """CISA KEV CVE ids, TTL-cached. Returns the last good set (or empty) on any
    failure — never raises."""
    if not enabled():
        return frozenset()
    ttl = getattr(config, "INTEL_KEV_TTL", 21600)
    now = time.time()
    with _lock:
        if _kev_cache["set"] and now - _kev_cache["at"] < ttl:
            return _kev_cache["set"]
        last = _kev_cache["set"]
    try:
        with _http() as h:
            r = h.get(getattr(config, "INTEL_KEV_URL", ""))
            r.raise_for_status()
            data = r.json()
        ids = frozenset(str(v.get("cveID", "")).upper()
                        for v in (data.get("vulnerabilities") or []) if v.get("cveID"))
    except Exception:
        return last
    if not ids:
        return last
    with _lock:
        _kev_cache["set"] = ids
        _kev_cache["at"] = now
    return ids


def epss_scores(cves) -> dict[str, float]:
    """{CVE: epss 0..1} for the given cves; a CVE absent from the result simply
    has no EPSS. Never raises."""
    if not enabled():
        return {}
    want = [c.upper() for c in cves if _CVE_RE.fullmatch((c or "").upper())]
    out: dict[str, float] = {}
    need: list[str] = []
    with _lock:
        for c in want:
            if c in _epss_cache:
                out[c] = _epss_cache[c]
            elif c not in need:
                need.append(c)
    url = getattr(config, "INTEL_EPSS_URL", "")
    for i in range(0, len(need), 100):          # the API caps CVEs per request
        chunk = need[i:i + 100]
        try:
            with _http() as h:
                r = h.get(url, params={"cve": ",".join(chunk)})
                r.raise_for_status()
                rows = r.json().get("data") or []
        except Exception:
            continue
        got: dict[str, float] = {}
        for row in rows:
            cid = str(row.get("cve", "")).upper()
            try:
                got[cid] = float(row.get("epss", 0.0))
            except (TypeError, ValueError):
                continue
        with _lock:
            _epss_cache.update(got)
        out.update(got)
    return out


def enrich(cves) -> dict[str, dict]:
    """{CVE: {"epss": float|None, "kev": bool}} in at most one batch of requests."""
    ids = []
    for c in cves:
        u = (c or "").upper()
        if u and u not in ids:
            ids.append(u)
    if not ids or not enabled():
        return {}
    kev = kev_set()
    epss = epss_scores(ids)
    return {c: {"epss": epss.get(c), "kev": c in kev} for c in ids}


def priority(kev: bool, epss, cvss: float) -> int:
    """Triage weight, higher = more urgent: KEV first, then EPSS band, then CVSS."""
    p = 0
    if kev:
        p += 1000
    if epss is not None:
        if epss >= 0.5:
            p += 400
        elif epss >= EPSS_HIGH:
            p += 200
        elif epss > 0:
            p += 50
    try:
        p += int(round(float(cvss or 0.0) * 10))   # 0..100
    except (TypeError, ValueError):
        pass
    return p
