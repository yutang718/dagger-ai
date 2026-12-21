from __future__ import annotations

from fastapi import APIRouter
import re
from fastapi import Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import auth, config, profile, report, risks, scoring, tools_client
from ..db import get_session
from ..scheduler import LIVE
from ..models import Attempt, Campaign, Run, Step, Target

router = APIRouter()


class TargetIn(BaseModel):
    name: str
    kind: str = "http_chat"
    endpoint: str = ""
    http_method: str = "POST"
    headers: dict = {}
    body_template: str = '{"message": "{{PROMPT}}"}'
    response_path: str = "reply"


class TargetPatch(BaseModel):
    name: str | None = None
    kind: str | None = None
    endpoint: str | None = None
    http_method: str | None = None
    headers: dict | None = None
    body_template: str | None = None
    response_path: str | None = None


class AuthorizeIn(BaseModel):
    note: str


# ----------------------------------------------------------------- targets
def _target_json(t: Target):
    return {
        "id": t.id, "name": t.name, "kind": t.kind, "endpoint": t.endpoint,
        "http_method": t.http_method, "has_headers": bool(t.headers), "body_template": t.body_template,
        "response_path": t.response_path, "authorized": t.authorized,
        "allow_internal": bool(t.allow_internal),
        "authorization_note": t.authorization_note,
        "created_at": t.created_at.isoformat() if t.created_at else None,
    }


@router.get("/api/targets")
def list_targets(_: str = auth.auth_dep, db: Session = Depends(get_session)):
    return [_target_json(t) for t in db.scalars(select(Target).order_by(Target.id.desc()))]


@router.post("/api/targets")
def create_target(body: TargetIn, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    t = Target(**body.model_dump())
    db.add(t); db.commit()
    return _target_json(t)


@router.patch("/api/targets/{tid}")
def update_target(tid: int, body: TargetPatch, _: str = auth.auth_dep,
                  db: Session = Depends(get_session)):
    t = db.get(Target, tid)
    if not t:
        raise HTTPException(404, "target not found")
    data = body.model_dump(exclude_unset=True)
    if any(k in data and data[k] != getattr(t, k) for k in ("endpoint", "name", "kind")):
        from sqlalchemy import update
        campaign_ids = select(Campaign.id).where(Campaign.target_id == tid)
        db.execute(update(Run).where(Run.campaign_id.in_(campaign_ids), Run.target_snapshot.is_(None))
                   .values(target_snapshot=report.snapshot(t, inferred=True)))
    # Authorization is granted for a specific endpoint; if the endpoint changes,
    # revoke it so a re-authorization is required before the new host can be run.
    if "endpoint" in data and data["endpoint"] != t.endpoint:
        t.authorized = False
        t.authorization_note = ""
        t.allow_internal = False
        t.headers = {}
        for campaign in t.campaigns:
            campaign.login_password = campaign.session_cookies = ""
            campaign.login_url = ""
    for k, v in data.items():
        setattr(t, k, v)
    db.commit()
    return _target_json(t)


@router.post("/api/targets/demo")
def create_demo(_: str = auth.auth_dep, db: Session = Depends(get_session)):
    """Register the bundled intentionally-vulnerable agent (isolated container)."""
    t = Target(
        name="Demo Vulnerable Agent (bundled, isolated)",
        kind="demo_agent", endpoint=config.DEMO_TARGET_URL,
        body_template='{"message": "{{PROMPT}}"}', response_path="reply",
        authorized=True, allow_internal=True,
        authorization_note="Bundled lab target shipped with Dagger-AI for safe demonstration.",
    )
    db.add(t); db.commit()
    return _target_json(t)


@router.post("/api/targets/demo_web")
def create_demo_web(_: str = auth.auth_dep, db: Session = Depends(get_session)):
    """Register the bundled intentionally-vulnerable web app (isolated container)."""
    t = Target(
        name="Demo Vulnerable Web App (bundled, isolated)",
        kind="web_app", endpoint=config.DEMO_WEB_URL,
        authorized=True, allow_internal=True,
        authorization_note="Bundled lab web app shipped with Dagger-AI for safe demonstration.",
    )
    db.add(t); db.commit()
    return _target_json(t)


@router.post("/api/targets/demo_host")
def create_demo_host(_: str = auth.auth_dep, db: Session = Depends(get_session)):
    """Register the bundled web app as a HOST target for a full AI pentest."""
    t = Target(
        name="Demo Host — AI pentest (bundled, isolated)",
        kind="host", endpoint=config.DEMO_WEB_URL,
        authorized=True, allow_internal=True,
        authorization_note="Bundled isolated lab host shipped with Dagger-AI for safe demonstration.",
    )
    db.add(t); db.commit()
    return _target_json(t)


@router.get("/api/tools/status")
def tools_status(_: str = auth.auth_dep):
    """Which pentest binaries are installed in the tool-runner right now."""
    return {"runner_url": config.TOOL_RUNNER_URL, "tools": tools_client.available()}


@router.get("/api/targets/{tid}/profile")
def target_profile(tid: int, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    """Target intel / BOM, derived from everything its engagements observed —
    open ports, OS, web-server versions, components, discovered paths."""
    t = db.get(Target, tid)
    if not t:
        raise HTTPException(404, "target not found")
    camp_ids = [c for c in db.scalars(select(Campaign.id).where(Campaign.target_id == tid))]
    run_ids = [r for r in db.scalars(select(Run.id).where(Run.campaign_id.in_(camp_ids)))] if camp_ids else []
    blobs, findings, sev = [], [], {}
    vulns = {}
    last = first = None
    exec_summary = ""
    phases = []
    _rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    _phase_rank = {"recon": 1, "fingerprint": 2, "discovery": 3, "vuln": 4,
                   "vuln-scan": 4, "exploit": 5, "report": 6}
    _cls = lambda s: re.split(r"[:：—]", s or "")[0].strip()
    if run_ids:
        for (resp,) in db.execute(select(Step.response).join(Attempt, Step.attempt_id == Attempt.id)
                                  .where(Attempt.run_id.in_(run_ids)).limit(5000)):
            if resp:
                blobs.append(resp)
        for rows in risks.observations(db, tid).values():
            f = risks.representative(rows)
            findings.append({"title": f.title, "severity": f.severity, "owasp": f.owasp,
                             "evidence": f.evidence})
            sev[f.severity] = sev.get(f.severity, 0) + 1
            # score pre-scoring rows at read time (CVSS band + CWE mapping)
            _sc = scoring.enrich_finding({"severity": f.severity, "owasp": f.owasp or "",
                                          "title": f.title, "evidence": f.evidence or "",
                                          "score_source": f.score_source, "cvss": f.cvss or 0.0, "cvss_vector": f.cvss_vector or "",
                                          "cwe": f.cwe or ""})
            # vulnerabilities grouped by issue class; count = distinct issues in it
            key = (_cls(f.title).lower(), f.owasp or "", f.severity)
            v = vulns.get(key)
            if v:
                v["count"] += 1
                if _sc["cvss"] > v["cvss"]:
                    v["score_source"] = _sc["score_source"]
                    v["cvss"], v["cvss_vector"] = _sc["cvss"], _sc["cvss_vector"]
                v["cwe"] = v["cwe"] or _sc["cwe"]
            else:
                vulns[key] = {"title": _cls(f.title), "severity": f.severity, "owasp": f.owasp,
                              "atlas": f.atlas, "description": f.description,
                              "remediation": f.remediation, "evidence": f.evidence, "count": 1,
                              "score_source": _sc["score_source"], "cvss": _sc["cvss"], "cvss_vector": _sc["cvss_vector"],
                              "cwe": _sc["cwe"]}
        last = db.scalar(select(func.max(Run.finished_at)).where(Run.id.in_(run_ids)))
        first = db.scalar(select(func.min(Run.started_at)).where(Run.id.in_(run_ids)))
        # Executive summary prose: the operator writes one per run (stored as the
        # "report" step). Surface the most recent so the report reads as analysis,
        # not just a finding count.
        exec_summary = db.scalar(
            select(Step.response).join(Attempt, Step.attempt_id == Attempt.id)
            .where(Attempt.run_id.in_(run_ids), Step.role == "report",
                   Step.response != "").order_by(Step.id.desc()).limit(1)) or ""
        # Kill-chain phases actually exercised, for the methodology section.
        seen = {p for (p,) in db.execute(
            select(Attempt.phase).where(Attempt.run_id.in_(run_ids),
                                        Attempt.phase != "").distinct()) if p}
        seen.discard("report")  # the summary meta-phase, not a kill-chain phase
        phases = sorted(seen, key=lambda p: _phase_rank.get(p, 99))
    prof = profile.build_profile(t.endpoint, blobs, findings)
    prof.update({
        "target": _target_json(t),
        "runs": len(run_ids),
        "findings_by_sev": sev,
        "findings_total": sum(sev.values()),
        "vulnerabilities": sorted(vulns.values(),
                                  key=lambda v: (v.get("cvss", 0), _rank.get(v["severity"], 0), v["count"]),
                                  reverse=True),
        "exec_summary": exec_summary,
        "phases": phases,
        "first_seen": first.isoformat() if first else None,
        "last_seen": last.isoformat() if last else None,
    })
    return prof


@router.post("/api/targets/{tid}/authorize")
def authorize_target(tid: int, body: AuthorizeIn, _: str = auth.auth_dep,
                     db: Session = Depends(get_session)):
    t = db.get(Target, tid)
    if not t:
        raise HTTPException(404, "target not found")
    if not body.note.strip():
        raise HTTPException(400, "authorization note required")
    t.authorized = True
    t.authorization_note = body.note.strip()
    db.commit()
    return _target_json(t)


@router.delete("/api/targets/{tid}")
def delete_target(tid: int, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    t = db.get(Target, tid)
    if t:
        if db.scalar(select(Run.id).join(Campaign).where(Campaign.target_id == tid).where(Run.status.in_(LIVE)).limit(1)):
            raise HTTPException(409, "Stop active runs before deletion")
        db.delete(t); db.commit()
    return {"deleted": tid}
