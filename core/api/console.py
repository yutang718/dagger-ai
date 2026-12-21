from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import auth, config, settings, taxonomy, translations
from ..operator import MODULE_META, MODULES
from ..orchestrators import STRATEGIES
from ..probes import all_probes

router = APIRouter()


class LoginIn(BaseModel):
    user: str
    password: str


# ----------------------------------------------------------------- health/meta
@router.get("/api/health")
def health():
    return {"status": "ok", "version": config.VERSION}


@router.post("/api/login")
def do_login(body: LoginIn):
    token = auth.login(body.user, body.password)
    if not token:
        raise HTTPException(401, "invalid credentials")
    return {"token": token, "user": body.user}


@router.get("/api/meta")
def meta(_: str = auth.auth_dep):
    def _probe(p):
        zh = translations.PROBE_ZH.get(p.id, (p.name, p.description))
        return {"id": p.id, "name": p.name, "name_zh": zh[0], "category": p.category,
                "owasp": p.owasp, "owasp_label": taxonomy.owasp_label(p.owasp), "mitre": p.mitre,
                "mitre_label": taxonomy.mitre_label(p.mitre), "severity": p.severity,
                "requires_tools": p.requires_tools, "objective": p.objective,
                "description": p.description, "description_zh": zh[1]}
    llm = settings.llm_config_public()
    return {
        "probes": [_probe(p) for p in all_probes()],
        "strategies": STRATEGIES,
        "strategies_zh": translations.STRATEGY_ZH,
        "pentest_modules": [
            {"id": mid, "name": MODULE_META[mid][0], "name_zh": translations.MODULE_ZH.get(mid, MODULE_META[mid][0]),
             "tool": MODULE_META[mid][1], "phase": MODULES[mid][0]}
            for mid in MODULES
        ],
        "phases_zh": translations.PHASE_ZH,
        "owasp_llm": taxonomy.OWASP_LLM_2025,
        "owasp_llm_zh": translations.OWASP_LLM_ZH,
        "owasp_web": taxonomy.OWASP_WEB_2021,
        "owasp_web_zh": translations.OWASP_WEB_ZH,
        "mitre": taxonomy.MITRE,
        "severity_color": taxonomy.SEVERITY_COLOR,
        "severity_zh": translations.SEVERITY_ZH,
        "require_authorization": config.REQUIRE_AUTHORIZATION,
        "attacker_online": llm["online"],
        "llm": llm,
        "version": config.VERSION,
    }
