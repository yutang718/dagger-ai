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
"""
from __future__ import annotations

from contextvars import ContextVar

TIERS = ["passive", "active", "exploit"]

# Per-engagement ceiling, set on a context var for the run's thread (engine).
# None falls back to the deployment default (config.MAX_ACTION_TIER).
current_tier: ContextVar = ContextVar("engagement_action_tier", default=None)

# Tool (tool-runner REGISTRY key) → tier. Unlisted tools default to "active".
TOOL_TIER = {
    # passive OSINT / offline DB lookups
    "subfinder": "passive", "gau": "passive", "theharvester": "passive",
    "searchsploit": "passive",
    # active, non-destructive scanning
    "nmap": "active", "naabu": "active", "httpx": "active", "whatweb": "active",
    "wafw00f": "active", "nuclei": "active", "ffuf": "active", "katana": "active",
    "arjun": "active", "testssl": "active", "wpscan": "active", "dnsx": "active",
    "tlsx": "active", "jsendpoints": "active",
    # real exploitation / credential attacks
    "sqlmap": "exploit", "commix": "exploit", "dalfox": "exploit", "hydra": "exploit",
    "gitsecrets": "exploit", "zap": "exploit",
}


def rank(tier: str) -> int:
    try:
        return TIERS.index(tier)
    except ValueError:
        return len(TIERS) - 1   # unknown tier → treat as most intrusive


def tool_tier(tool: str) -> str:
    return TOOL_TIER.get(tool, "active")


def allowed(tier: str, max_tier: str) -> bool:
    return rank(tier) <= rank(max_tier)


def max_tier() -> str:
    from . import config
    t = (current_tier.get() or getattr(config, "MAX_ACTION_TIER", "") or "exploit")
    t = str(t).strip().lower()
    return t if t in TIERS else "exploit"
