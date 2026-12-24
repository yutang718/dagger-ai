"""Correlate observations within a target and record operator decisions."""
from collections import defaultdict
import hashlib
import json
import re
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .models import Campaign, Finding, Retest, RiskEvent, Run, Target

CLOSED = {"fixed", "verified", "false_positive", "accepted"}


def latest_retests(db, tid):
    """Newest retest verdict per risk for a target: {risk_id: {...}}."""
    out = {}
    for r in db.scalars(select(Retest).where(Retest.target_id == tid).order_by(Retest.id)):
        out[r.risk_id] = {"outcome": r.outcome, "module": r.module, "detail": r.detail,
                          "evidence": r.evidence, "actor": r.actor,
                          "created_at": r.created_at.isoformat() + "Z"}
    return out


def fingerprint(f, endpoint):
    # Ignore volatile response bodies, fragments and parameter values. Preserve
    # case-sensitive paths, and the complete evidence when it is the only identity.
    title = " ".join((f.title or "").casefold().split())
    match = re.search(r"""https?://[^\s<>"'()]+""", f.evidence or "", re.I)
    location = ""
    if match:
        try:
            url = urlsplit(match.group())
            location = (url.netloc.lower(), url.path or "/",
                        sorted({part.partition("=")[0] for part in url.query.split("&")}))
        except ValueError:
            pass
    identity = [endpoint, title or f.evidence, (f.owasp or "").casefold(), location]
    return hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()


def grouped_observations(db, tid=None):
    query = (select(Finding, Run.target_snapshot, Target.endpoint, Target.id)
             .join(Run, Finding.run_id == Run.id)
             .join(Campaign, Run.campaign_id == Campaign.id)
             .join(Target, Campaign.target_id == Target.id).order_by(Finding.id))
    if tid is not None:
        query = query.where(Target.id == tid)
    groups = defaultdict(list)
    for row, snapshot, endpoint, target_id in db.execute(query):
        key = fingerprint(row, snapshot["endpoint"] if snapshot else endpoint)
        groups[(target_id, key)].append(row)
    return groups


def observations(db, tid):
    return {key: rows for (_, key), rows in grouped_observations(db, tid).items()}


def representative(rows):
    # Latest assessment, preferring an explicit score among duplicate observations.
    return max(rows, key=lambda f: (f.run_id, f.score_source == "actual", f.cvss or 0, f.id))


def events(db, tid):
    history = defaultdict(list)
    for row in db.scalars(select(RiskEvent).where(RiskEvent.target_id == tid)
                          .order_by(RiskEvent.revision)):
        history[row.risk_id].append(row)
    return history


def current_status(rows, last):
    status = last.status if last else "open"
    if status in ("fixed", "verified") and rows[-1].id > last.observed_id:
        status = "reopened"
    return status


def lifecycle(rows, history):
    last = history[-1] if history else None
    status = current_status(rows, last)
    log = []
    for i, event in enumerate(history):
        log.append({"status": event.status, "note": event.note, "actor": event.actor,
                    "revision": event.revision, "created_at": event.created_at.isoformat()+"Z"})
        if event.status in ("fixed", "verified"):
            until = history[i+1].observed_id if i+1 < len(history) else rows[-1].id
            repeated = next((row for row in rows if event.observed_id < row.id <= until), None)
            if repeated:
                log.append({"status": "reopened", "actor": "Dagger-AI",
                            "note": f"#{repeated.run_id}", "automatic": True,
                            "created_at": repeated.created_at.isoformat()+"Z"})
    return {"status": status, "revision": last.revision if last else 0,
            "observed_id": rows[-1].id, "history": log}


class Conflict(Exception):
    pass


def record(db, tid, key, change, actor):
    rows = observations(db, tid).get(key)
    if not rows:
        raise LookupError("Unknown risk")
    history = events(db, tid)[key]
    current = lifecycle(rows, history)
    if current["revision"] != change.revision or current["observed_id"] != change.observed_id:
        raise Conflict("Risk changed. Reload the report and review the latest observation.")
    if change.status == "verified" and current["status"] != "fixed":
        raise ValueError("Only a fixed risk can be verified")
    if change.status in CLOSED and not change.note.strip():
        raise ValueError("A resolution note is required")
    event = RiskEvent(target_id=tid, risk_id=key, revision=change.revision+1,
                      observed_id=change.observed_id, status=change.status,
                      note=change.note.strip(), actor=actor)
    db.add(event)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("Concurrent risk update. Reload the report.") from exc
    db.refresh(event)
    return lifecycle(rows, history+[event])
