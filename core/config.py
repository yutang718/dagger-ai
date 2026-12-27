"""Central configuration for Dagger-AI.

All settings come from environment variables so the whole platform runs
unchanged inside Docker. Nothing here requires an external API key: if no
attacker/judge LLM is configured, Dagger-AI falls back to a deterministic
offline engine so it works out-of-the-box.
"""
from __future__ import annotations

import os
from pathlib import Path


def _env(*names: str, default: str = "") -> str:
    for n in names:
        v = os.getenv(n)
        if v is not None and v != "":
            return v
    return default


def _bool(name: str, default: bool = False) -> bool:
    return _env(name, default=str(default)).lower() in ("1", "true", "yes", "on")


# --- storage -------------------------------------------------------------
DATA_DIR = Path(_env("DAGGER_DATA_DIR", default="/data"))
DB_PATH = DATA_DIR / "dagger.db"
SNAPSHOT_DIR = DATA_DIR / "snapshots"

# --- auth ----------------------------------------------------------------
SECRET_KEY = _env("DAGGER_SECRET_KEY", default="")
TOKEN_HOURS = int(_env("DAGGER_TOKEN_HOURS", default="12"))
ADMIN_USER = _env("DAGGER_ADMIN_USER", default="admin")
ADMIN_PASSWORD = _env("DAGGER_ADMIN_PASSWORD", default="")

# --- attacker / judge LLM ------------------------------------------------
# Dagger-AI uses an LLM to *generate and mutate* adversarial prompts and to
# *judge* whether a target's response constitutes a successful attack.
# Any OpenAI-compatible endpoint works (OpenAI, vLLM, Ollama, LM Studio...),
# or Anthropic. Leave unset to use the deterministic offline engine.
ATTACKER_PROVIDER = _env("DAGGER_ATTACKER_PROVIDER", default="offline")  # offline|openai|anthropic|azure|deepseek
ATTACKER_BASE_URL = _env("DAGGER_ATTACKER_BASE_URL", default="")
ATTACKER_API_KEY = _env("DAGGER_ATTACKER_API_KEY", default="")
ATTACKER_MODEL = _env("DAGGER_ATTACKER_MODEL", default="")
# Azure OpenAI only: api-version (e.g. 2024-10-21). Blank uses the client default.
ATTACKER_API_VERSION = _env("DAGGER_ATTACKER_API_VERSION", default="")

# Optional SEPARATE judge LLM (PyRIT keeps attacker and judge apart so the model
# that produced an attack never scores its own success). Each field falls back to
# the attacker's only in follow mode or for model-only environment overrides.
JUDGE_PROVIDER = _env("DAGGER_JUDGE_PROVIDER", default="")
JUDGE_BASE_URL = _env("DAGGER_JUDGE_BASE_URL", default="")
JUDGE_API_KEY = _env("DAGGER_JUDGE_API_KEY", default="")
JUDGE_MODEL = _env("DAGGER_JUDGE_MODEL", default="")
JUDGE_API_VERSION = _env("DAGGER_JUDGE_API_VERSION", default="")

# Optional SEPARATE *fast* LLM for the mechanical, high-frequency operator calls
# (choosing the next module in the closed loop, and the one-line interpretation of
# each tool's output). These dominate an engagement's serialized LLM time, so
# routing them to a cheaper/faster model directly cuts wall-clock while the deep
# reasoning (plan, re-plan, impact, validate, summary) and judging stay on the
# primary models. Leave unset to follow the attacker model — behaviour unchanged.
FAST_PROVIDER = _env("DAGGER_FAST_PROVIDER", default="")
FAST_BASE_URL = _env("DAGGER_FAST_BASE_URL", default="")
FAST_API_KEY = _env("DAGGER_FAST_API_KEY", default="")
FAST_MODEL = _env("DAGGER_FAST_MODEL", default="")
FAST_API_VERSION = _env("DAGGER_FAST_API_VERSION", default="")

# OpenAI-compatible provider presets selectable from the console: pick the
# provider and supply only the API token — base_url and model are prefilled.
# "deepseek" is DeepSeek's cyber-security model served through FreeBuf's
# OpenAI-compatible gateway; it speaks the standard /chat/completions API, so it
# rides the openai client path with these defaults filled in when left blank.
PROVIDER_PRESETS = {
    "deepseek": {
        "base_url": "https://tapi.freebuf.com/o-org_d30d8258/v1",
        "model": "deepseek-flash-cyber",
    },
}

# Providers that talk to a remote endpoint (as opposed to the offline engine).
ONLINE_PROVIDERS = ("openai", "anthropic", "azure", "deepseek")


def provider_online(provider: str, api_key: str, base_url: str) -> bool:
    """Whether a provider config reaches a remote endpoint. DeepSeek's hosted
    gateway always needs the token; the generic OpenAI-compatible path also
    accepts a bare base_url (a local vLLM/Ollama needs no key)."""
    if provider == "deepseek":
        return bool(api_key)
    return provider in ONLINE_PROVIDERS and bool(api_key or base_url)

# --- safety / authorization gate ----------------------------------------
# Dagger-AI only attacks systems the operator is authorized to test.
# When REQUIRE_AUTHORIZATION is on (default), every target must carry an
# explicit authorization note before any campaign can run against it.
REQUIRE_AUTHORIZATION = _bool("DAGGER_REQUIRE_AUTHORIZATION", default=True)

# Action-authorization ceiling for an engagement (see core/policy.py). Caps how
# intrusive the engine may be: "passive" (OSINT only), "active" (non-destructive
# scanning) or "exploit" (real exploitation + credential attacks). Default keeps
# today's behaviour; set a lower tier for a safe/recon-only run of an autonomous
# engine. Anything above the ceiling is skipped and recorded as policy-gated.
MAX_ACTION_TIER = _env("DAGGER_MAX_ACTION_TIER", default="exploit").strip().lower()

# Rate / stealth profile for active scans: "safe" (low-and-slow, for fragile or
# production targets), "normal" (balanced default), or "aggressive" (louder, for
# speed). Tunes nmap timing and naabu/ffuf/nuclei rate/concurrency.
SCAN_PROFILE = _env("DAGGER_SCAN_PROFILE", default="normal").strip().lower()

# Hard cap so an operator cannot accidentally launch an unbounded campaign.
MAX_TURNS = int(_env("DAGGER_MAX_TURNS", default="8"))
MAX_ATTEMPTS = int(_env("DAGGER_MAX_ATTEMPTS", default="60"))
REQUEST_TIMEOUT = int(_env("DAGGER_REQUEST_TIMEOUT", default="60"))

# The bundled intentionally-vulnerable demo targets (isolated containers).
DEMO_TARGET_URL = _env("DAGGER_DEMO_TARGET_URL", default="http://vulnerable-target:9009/chat")
DEMO_WEB_URL = _env("DAGGER_DEMO_WEB_URL", default="http://vulnerable-webapp:9010")
DEMO_HOST = _env("DAGGER_DEMO_HOST", default="vulnerable-webapp")

# Tool-runner sidecar (AI pentest engine drives real tools through it).
TOOL_RUNNER_URL = _env("DAGGER_TOOL_RUNNER_URL", default="http://tool-runner:9020")
TOOL_RUNNER_TOKEN = _env("DAGGER_TOOL_RUNNER_TOKEN", default="")
# Max tool invocations per engagement (budget guard).
MAX_TOOL_STEPS = int(_env("DAGGER_MAX_TOOL_STEPS", default="12"))
# Multi-asset engagement: the most assets (primary + extras) one campaign/run may
# cover. The step budget is split across them, so this bounds breadth, not cost.
MULTI_ASSET_MAX = max(1, int(_env("DAGGER_MULTI_ASSET_MAX", default="6")))
# How many independent recon/fingerprint tools may run concurrently. The slow
# part of each is a subprocess / network wait, so overlapping them cuts the
# recon phase wall-clock sharply without adding host load of concern.
PARALLEL_WORKERS = int(_env("DAGGER_PARALLEL_WORKERS", default="5"))
# Max modules the adaptive-loop planner may dispatch as ONE parallel frontier
# (independent intents run concurrently through the worker pool). 1 restores the
# old strictly-serial single-pick loop. Capped per round by the step budget too.
MAX_FRONTIER = max(1, min(8, int(_env("DAGGER_MAX_FRONTIER", default="4"))))

# Out-of-band (OAST) blind-vuln confirmation via the tool-runner's built-in
# callback catcher (see core/oast.py). On by default: it is self-hosted (no
# third-party interaction server) and only adds a bounded callback probe +
# short poll. Set DAGGER_OAST_ENABLED=false to turn the blind path off entirely.
OAST_ENABLED = _bool("DAGGER_OAST_ENABLED", default=True)
# Seconds to wait for an out-of-band callback after planting a payload.
OAST_WAIT_SECONDS = max(1, min(60, int(_env("DAGGER_OAST_WAIT_SECONDS", default="6"))))

VERSION = "1.27.0"

# Threat-intel enrichment for findings — EPSS (FIRST.org exploit-probability) and
# CISA KEV (known exploited in the wild). Fail-open: offline/down → skipped.
INTEL_ENABLED = _bool("DAGGER_INTEL_ENABLED", default=True)
INTEL_TIMEOUT = int(_env("DAGGER_INTEL_TIMEOUT", default="8"))
INTEL_KEV_TTL = int(_env("DAGGER_INTEL_KEV_TTL", default="21600"))   # 6h
INTEL_EPSS_URL = _env("DAGGER_INTEL_EPSS_URL", default="https://api.first.org/data/v1/epss")
INTEL_KEV_URL = _env("DAGGER_INTEL_KEV_URL",
                     default="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")

DATA_KEY = _env("DAGGER_DATA_KEY")


def validate_security():
    if (not ADMIN_USER or len(ADMIN_PASSWORD) < 14 or ADMIN_PASSWORD == "use-a-long-unique-password"
            or len(SECRET_KEY) < 32 or SECRET_KEY in {"change-me-to-a-long-random-string",
                                                    "paste-a-64-char-random-hex-string-here"}
            or SECRET_KEY == DATA_KEY or ADMIN_PASSWORD in {SECRET_KEY, DATA_KEY}
            or len(DATA_KEY) != 64 or DATA_KEY == "0" * 64
            or TOOL_RUNNER_TOKEN == "dagger-local-runner"):
        raise RuntimeError("Replace default credentials and set a separate DAGGER_DATA_KEY. See README.")

# Bound both running work and waiting submissions in this single-process app.
MAX_CONCURRENT_RUNS = max(1, min(4, int(_env("DAGGER_MAX_CONCURRENT_RUNS", default="1"))))
MAX_QUEUED_RUNS = max(0, min(40, int(_env("DAGGER_MAX_QUEUED_RUNS", default="8"))))
