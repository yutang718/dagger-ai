from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import auth, risks, taxonomy
from ..db import get_session
from ..models import Campaign, Run, Target
from .runs import _run_brief

router = APIRouter()


# ----------------------------------------------------------------- dashboard
@router.get("/api/dashboard")
def dashboard(_: str = auth.auth_dep, db: Session = Depends(get_session)):
    from ..models import RiskEvent
    latest = {(e.target_id, e.risk_id): e for e in
              db.scalars(select(RiskEvent).order_by(RiskEvent.revision))}
    sev_totals = {s: 0 for s in taxonomy.SEVERITY_ORDER}
    llm_hits = {k: 0 for k in taxonomy.OWASP_LLM_2025}
    web_hits = {k: 0 for k in taxonomy.OWASP_WEB_2021}
    groups = risks.grouped_observations(db)
    active = 0
    for key, rows in groups.items():
        f = risks.representative(rows)
        if risks.current_status(rows, latest.get(key)) not in risks.CLOSED:
            active += 1
        sev_totals[f.severity] = sev_totals.get(f.severity, 0) + 1
        if f.owasp in llm_hits:
            llm_hits[f.owasp] += 1
        elif f.owasp in web_hits:
            web_hits[f.owasp] += 1
    # Aggregate LLM token usage + estimated cost across all runs.
    usage = {"calls": 0, "total_tokens": 0, "cost_usd": 0.0}
    for (summ,) in db.execute(select(Run.summary)):
        u = (summ or {}).get("usage") or {}
        usage["calls"] += u.get("calls", 0)
        usage["total_tokens"] += u.get("total_tokens", 0)
        usage["cost_usd"] += u.get("cost_usd", 0.0)
    usage["cost_usd"] = round(usage["cost_usd"], 4)
    return {
        "llm_usage": usage,
        "targets": db.scalar(select(func.count()).select_from(Target)),
        "campaigns": db.scalar(select(func.count()).select_from(Campaign)),
        "runs": db.scalar(select(func.count()).select_from(Run)),
        "findings": len(groups), "active_findings": active,
        "severity_totals": sev_totals,
        "owasp_llm_hits": llm_hits, "owasp_llm_labels": taxonomy.OWASP_LLM_2025,
        "owasp_web_hits": web_hits, "owasp_web_labels": taxonomy.OWASP_WEB_2021,
        "recent_runs": [_run_brief(r) for r in
                        db.scalars(select(Run).order_by(Run.id.desc()).limit(8))],
    }
