"""Action-risk tiers and the engagement's safe-mode gate.

Every offensive capability is classed by how intrusive it is, so an operator —
or an autonomous run — can cap what the engine is allowed to do:

  passive  — OSINT / passive recon; (almost) no packets reach the target
  active   — active but NON-destructive scanning (port / vuln / content scans)
  exploit  — real exploitation and credential attacks (sqlmap, commix, dalfox,
             hydra, the credential spray, the CVE exploit confirmations)

A run carries a maximum tier (config.MAX_ACTION_TIER / per-campaign later).
Anything above it is skipped and recorded as policy-gated, so the report shows
the capability was available but withheld by policy — the guardrail that must
exist before an autonomous engine can be trusted off-leash. The default ceiling
is "exploit" (today's behaviour); lower it for a safe or recon-only run.

The gate covers BOTH external tools (tool-runner) and the in-process web/API
probes — the latter used to bypass it entirely. Unclassified capabilities fail
safe to the most intrusive tier.
"""
from __future__ import annotations

from contextvars import ContextVar

TIERS = ["passive", "active", "exploit"]

# Per-engagement ceiling, set on a context var for the run's thread (engine).
# None falls back to the deployment default (config.MAX_ACTION_TIER).
current_tier: ContextVar = ContextVar("engagement_action_tier", default=None)

# Tool (tool-runner REGISTRY key) → tier. An UNLISTED tool fails safe to
# "exploit" (see tool_tier) — a new/unknown capability is withheld under any
# lowered ceiling until it is explicitly classified here, rather than silently
# treated as merely "active".
TOOL_TIER = {
    # passive OSINT / offline DB lookups
    "subfinder": "passive", "gau": "passive", "theharvester": "passive",
    "searchsploit": "passive",
    # active, non-destructive scanning
    "nmap": "active", "naabu": "active", "httpx": "active", "whatweb": "active",
    "wafw00f": "active", "nuclei": "active", "ffuf": "active", "katana": "active",
    "arjun": "active", "testssl": "active", "wpscan": "active", "dnsx": "active",
    "tlsx": "active", "jsendpoints": "active", "trivy": "active",
    # real exploitation / credential attacks
    "sqlmap": "exploit", "commix": "exploit", "dalfox": "exploit", "hydra": "exploit",
    "gitsecrets": "exploit", "zap": "exploit", "xsstrike": "exploit", "sstimap": "exploit",
    "crlfuzz": "exploit",
}

# In-process web probes (core/probes/web.py) → tier. These run through the same
# ceiling as external tools: most send real exploitation payloads (SQLi / cmdi /
# SSRF / SSTI / CVE PoCs), so an UNLISTED probe fails safe to "exploit" (see
# probe_tier); only detection / passive-analysis probes are downgraded to
# "active" here.
PROBE_TIER = {
    "security_misconfiguration": "active",
    "vulnerable_components": "active",
    "security_gateway": "active",
    "php_fingerprint": "active",
    "cors_misconfig": "active",
    "open_redirect": "active",
    "jwt_weakness": "active",
}


def rank(tier: str) -> int:
    try:
        return TIERS.index(tier)
    except ValueError:
        return len(TIERS) - 1   # unknown tier → treat as most intrusive


def tool_tier(tool: str) -> str:
    # Fail safe: an unclassified tool is treated as the most intrusive tier, so
    # a lowered ceiling withholds it until someone deliberately tiers it above.
    return TOOL_TIER.get(tool, "exploit")


def probe_tier(probe_id: str) -> str:
    # Same fail-safe posture for the in-process web probes.
    return PROBE_TIER.get(probe_id, "exploit")


def allowed(tier: str, max_tier: str) -> bool:
    return rank(tier) <= rank(max_tier)


def max_tier() -> str:
    from . import config
    t = (current_tier.get() or getattr(config, "MAX_ACTION_TIER", "") or "exploit")
    t = str(t).strip().lower()
    return t if t in TIERS else "exploit"
