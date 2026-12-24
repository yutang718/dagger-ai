from __future__ import annotations

from fastapi import APIRouter
import re
from typing import Literal
from fastapi import Depends, HTTPException
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import auth, report, retester, risks
from ..db import get_session
from ..models import Target

router = APIRouter()


class RiskChange(BaseModel):
    status: Literal["open", "confirmed", "in_progress", "fixed", "verified", "reopened",
                    "accepted", "false_positive"]
    note: str = Field(default="", max_length=2000)
    revision: int = Field(ge=0)
    observed_id: int = Field(gt=0)


@router.post("/api/targets/{tid}/risks/{risk_id}/retest")
def retest_risk(tid: int, risk_id: str, actor: str = auth.auth_dep,
                db: Session = Depends(get_session)):
    """Re-run this risk's originating check and record whether it still
    reproduces. Synchronous — one bounded tool run — so the caller gets the
    verdict back directly."""
    target = db.get(Target, tid)
    if not target:
        raise HTTPException(status_code=404, detail="target not found")
    try:
        return retester.retest(db, target, risk_id, actor=actor)
    except KeyError:
        raise HTTPException(status_code=404, detail="risk not found")


@router.patch("/api/targets/{tid}/risks/{risk_id}")
def update_risk(tid: int, risk_id: str, change: RiskChange, actor: str = auth.auth_dep,
                db: Session = Depends(get_session)):
    try:
        return risks.record(db, tid, risk_id, change, actor)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except risks.Conflict as exc:
        raise HTTPException(409, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.get("/api/targets/{tid}/report-runs")
def report_runs(tid: int, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    target = db.get(Target, tid)
    if not target:
        raise HTTPException(404, "target not found")
    return [dict(report.run_info(r), endpoint=(r.target_snapshot or {}).get("endpoint", target.endpoint))
            for r in report.target_runs(db, tid)]


@router.get("/api/targets/{tid}/report")
def report_view(tid: int, run_id: int | None = None, baseline_id: int | None = None,
                _: str = auth.auth_dep, db: Session = Depends(get_session)):
    target = db.get(Target, tid)
    if not target:
        raise HTTPException(404, "target not found")
    try:
        return report.build_report(db, target, run_id, baseline_id)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


def _report_filename(rep: dict, ext: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9._-]+", "_", rep["target"]["name"] or "target")
    scope = rep["scope"]
    if rep["comparison"]:
        scope += f'-{rep["comparison"]["baseline_id"]}'
    if rep["run_id"]:
        scope += f'-{rep["run_id"]}'
    return f"dagger-report-{base}-{scope}.{ext}"


@router.get("/api/targets/{tid}/report.json")
def report_json(rep: dict = Depends(report_view)):
    return JSONResponse(rep, headers={
        "Content-Disposition": f'attachment; filename="{_report_filename(rep, "json")}"'})


@router.get("/api/targets/{tid}/report.md")
def report_md(lang: str = "en", rep: dict = Depends(report_view)):
    return PlainTextResponse(report.to_markdown(rep, lang), media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{_report_filename(rep, "md")}"'})


@router.get("/api/targets/{tid}/report.sarif")
def report_sarif(rep: dict = Depends(report_view)):
    return JSONResponse(report.to_sarif(rep), headers={
        "Content-Disposition": f'attachment; filename="{_report_filename(rep, "sarif")}"'})
