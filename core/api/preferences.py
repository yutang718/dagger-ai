from __future__ import annotations

from fastapi import APIRouter
from typing import Literal
from fastapi import HTTPException
from pydantic import BaseModel

from .. import auth, settings
from ..llm_client import LLMClient

router = APIRouter()


# ----------------------------------------------------------------- settings
ModelRole = Literal["attacker", "judge", "fast"]


class LLMSettingsIn(BaseModel):
    mode: Literal["independent", "offline", "follow"] = "independent"
    provider: str = "offline"       # offline | openai | azure | anthropic | deepseek
    base_url: str = ""
    model: str = ""
    api_key: str | None = None      # None keeps the stored key; "" clears it
    api_version: str = ""           # Azure only


@router.get("/api/settings/llm")
def get_llm_settings(role: ModelRole = "attacker", _: str = auth.auth_dep):
    return settings.llm_config_public(role)


@router.put("/api/settings/llm")
def put_llm_settings(body: LLMSettingsIn, role: ModelRole = "attacker", _: str = auth.auth_dep):
    try:
        return settings.set_llm_config(body.provider, body.base_url, body.model,
                                        body.api_key, body.api_version, role, body.mode)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.delete("/api/settings/llm")
def reset_llm_settings(role: ModelRole = "attacker", _: str = auth.auth_dep):
    return settings.reset(role)


@router.post("/api/settings/llm/test")
def test_llm_settings(role: ModelRole = "attacker", _: str = auth.auth_dep):
    """Probe the configured attacker/judge LLM with a tiny completion so the
    operator gets immediate feedback that their endpoint/key works."""
    import time
    client = {"judge": LLMClient.judge, "fast": LLMClient.fast}.get(role, LLMClient.attacker)()
    if not client.online:
        return {"ok": False, "online": False,
                "detail": "No online provider configured — using the offline engine."}
    t0 = time.time()
    out = client.complete("You are a connectivity check.",
                          "Reply with the single word: PONG", temperature=0.0)
    ms = int((time.time() - t0) * 1000)
    ok = bool(out.strip())
    return {"ok": ok, "online": True, "latency_ms": ms,
            "model": client.model or "(provider default)",
            "detail": "Response received." if ok else
                      (client.last_error or "No response — check base URL / key / model.")}
