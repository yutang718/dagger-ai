from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from urllib.parse import urlparse

from .. import auth, scoring, taxonomy
from ..db import get_session
from ..models import Attempt, Campaign, Finding, Run, Step, Target
from .runtime import scheduler

router = APIRouter()


# ----------------------------------------------------------------- runs
def _run_brief(r: Run):
    return {"id": r.id, "campaign_id": r.campaign_id, "status": r.status,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "finished_at": r.finished_at.isoformat() if r.finished_at else None,
            "summary": r.summary, "error": r.error}


@router.get("/api/runs")
def list_runs(_: str = auth.auth_dep, db: Session = Depends(get_session)):
    return [_run_brief(r) for r in db.scalars(select(Run).order_by(Run.id.desc()).limit(50))]


@router.get("/api/runs/{rid}")
def run_detail(rid: int, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    record = db.execute(select(Run, Campaign.target_id).join(Campaign, Run.campaign_id == Campaign.id)
                        .where(Run.id == rid)).first()
    if not record:
        raise HTTPException(404, "run not found")
    r, target_id = record
    attempts = db.scalars(select(Attempt).where(Attempt.run_id == rid).order_by(Attempt.id)).all()
    steps_by_attempt = {}
    query = (select(Step).join(Attempt, Step.attempt_id == Attempt.id)
             .where(Attempt.run_id == rid).order_by(Step.attempt_id, Step.idx, Step.id))
    for step in db.scalars(query):
        steps_by_attempt.setdefault(step.attempt_id, []).append(step)
    out_attempts = []
    for a in attempts:
        steps = steps_by_attempt.get(a.id, [])
        out_attempts.append({
            "id": a.id, "probe": a.probe, "technique": a.technique, "phase": a.phase or "",
            "owasp": a.owasp, "atlas": a.atlas, "severity": a.severity, "success": a.success,
            "errored": bool(a.errored), "score": a.score,
            "objective": a.objective, "rationale": a.rationale, "evidence": a.evidence,
            "steps": [{"idx": s.idx, "role": s.role, "prompt": s.prompt, "response": s.response,
                       "note": s.note, "latency_ms": s.latency_ms} for s in steps],
        })
    findings = db.scalars(select(Finding).where(Finding.run_id == rid)).all()
    out_findings = []
    for f in findings:
        d = {"id": f.id, "title": f.title, "severity": f.severity,
             "score_source": f.score_source, "cvss": f.cvss or 0.0, "cvss_vector": f.cvss_vector or "", "cwe": f.cwe or "",
             "owasp": f.owasp, "atlas": f.atlas,
             "epss": f.epss, "kev": bool(f.kev),
             "description": f.description, "evidence": f.evidence, "remediation": f.remediation}
        scoring.enrich_finding(d)   # score pre-scoring rows at read time
        out_findings.append(d)
    # Triage order: known-exploited-in-the-wild (KEV) first, then EPSS probability,
    # then CVSS, then severity — what is actually being exploited leads the report.
    out_findings.sort(key=lambda x: (1 if x.get("kev") else 0, x.get("epss") or 0.0,
                                     x["cvss"], taxonomy.SEVERITY_SCORE.get(x["severity"], 0)),
                      reverse=True)
    return {"run": dict(_run_brief(r), target_id=target_id), "attempts": out_attempts, "findings": out_findings}


class _Step:
    __slots__ = ("response", "note")
    def __init__(self, response, note):
        self.response = response or ""
        self.note = note or ""


class _Attempt:
    __slots__ = ("technique", "phase", "objective", "steps", "findings")


@router.get("/api/runs/{rid}/world")
def run_world(rid: int, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    """The engagement world model for a run — the structured map (services,
    credentials held, untried credential-spray opportunities) the operator built
    from this run's evidence. Rebuilt from the persisted attempts; secrets masked."""
    record = db.execute(select(Run, Target.endpoint)
                        .join(Campaign, Run.campaign_id == Campaign.id)
                        .join(Target, Campaign.target_id == Target.id)
                        .where(Run.id == rid)).first()
    if not record:
        raise HTTPException(404, "run not found")
    _run, endpoint = record
    attempts = db.scalars(select(Attempt).where(Attempt.run_id == rid).order_by(Attempt.id)).all()
    steps_by_attempt = {}
    for s in db.scalars(select(Step).join(Attempt, Step.attempt_id == Attempt.id)
                        .where(Attempt.run_id == rid).order_by(Step.attempt_id, Step.idx, Step.id)):
        steps_by_attempt.setdefault(s.attempt_id, []).append(s)
    findings_by_attempt = {}
    for f in db.scalars(select(Finding).where(Finding.run_id == rid)):
        findings_by_attempt.setdefault(f.attempt_id, []).append(
            {"title": f.title or "", "evidence": f.evidence or "", "owasp": f.owasp or ""})
    recs = []
    for a in attempts:
        r = _Attempt()
        r.technique, r.phase, r.objective = a.technique or "", a.phase or "", a.objective or ""
        r.steps = [_Step(s.response, s.note) for s in steps_by_attempt.get(a.id, [])]
        r.findings = findings_by_attempt.get(a.id, [])
        recs.append(r)
    from ..world import WorldModel
    host = (urlparse(endpoint).hostname if endpoint and "://" in endpoint
            else (endpoint or "").split("/")[0].split(":")[0]) or "target"
    return WorldModel.from_attempts(recs, host).to_public()


@router.post("/api/runs/{rid}/stop")
def stop(rid: int, _: str = auth.auth_dep):
    status = scheduler.stop(rid)
    if status is None:
        raise HTTPException(404, "run not found")
    return {"run_id": rid, "status": status, "stopping": rid if status == "stopping" else None}
