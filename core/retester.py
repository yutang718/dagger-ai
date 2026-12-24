"""Finding retester (borrowed from ARTEX's retester role).

Re-runs ONE risk's originating tool module against its endpoint and classifies
the result — reproducible / not_reproduced / cannot_confirm — so a single
finding can be verified without re-running the whole campaign. The engagement
context (scope, and the originating campaign's login) is reconstructed so the
re-run is trustworthy: an authenticated finding is retested behind the same
login, not silently downgraded to an unauth scan.

Only findings tied to a single re-runnable tool module can be auto-retested
(the attempt's technique is "Run <module>"). Anything else — web-probe
injections, API-scan BOLA, multi-step chains — returns cannot_confirm with a
clear reason, rather than a misleading verdict.
"""
from __future__ import annotations

import re

from . import login, risks, scope as scopemod, tools_client
from .models import Attempt, Campaign, Retest, Run, Target

_MOD_RE = re.compile(r"Run\s+([a-z0-9_]+)", re.I)


class _FP:
    """Duck-typed finding for risks.fingerprint (title / evidence / owasp)."""
    def __init__(self, item):
        self.title = item.get("title", "")
        self.evidence = item.get("evidence", "")
        self.owasp = item.get("owasp", "")


def _endpoint_for(db, finding) -> str:
    run = db.get(Run, finding.run_id) if finding.run_id else None
    snap = getattr(run, "target_snapshot", None) if run else None
    if isinstance(snap, dict):
        return snap.get("endpoint") or ""
    return ""


def _module_for(db, finding) -> str:
    """Recover the module id that produced a finding, so its check can be re-run.

    Persisted attempts store the module's human LABEL as technique/probe
    (e.g. "Nuclei vulnerability scan"), not "Run <mod>", so reverse-map the label
    to a module id via MODULE_META. In-process web probes (idor, header audit,
    reflected-marker …) have no module entry and return "" → cannot_confirm."""
    if not finding.attempt_id:
        return ""
    att = db.get(Attempt, finding.attempt_id)
    if not att:
        return ""
    from . import operator
    tech = (att.technique or "").strip()
    m = _MOD_RE.match(tech)
    if m and m.group(1) in operator.MODULES:
        return m.group(1)
    label = tech or (att.probe or "").strip()
    for mid, meta in operator.MODULE_META.items():
        if meta[0] == label:
            return mid
    return ""


def retest(db, target: Target, risk_id: str, actor: str = "retester") -> dict:
    """Re-check one risk. Persists a Retest row and returns the verdict dict."""
    from . import operator

    groups = risks.observations(db, target.id)
    rows = groups.get(risk_id)
    if not rows:
        raise KeyError("unknown risk")
    f = risks.representative(rows)
    mod = _module_for(db, f)
    endpoint = _endpoint_for(db, f) or (target.endpoint or "")

    def _save(outcome: str, module: str, detail: str, evidence: str = "") -> dict:
        rec = Retest(target_id=target.id, risk_id=risk_id, outcome=outcome,
                     module=module or "", detail=(detail or "")[:2000],
                     evidence=(evidence or "")[:1000], actor=actor)
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return {"outcome": rec.outcome, "module": rec.module, "detail": rec.detail,
                "evidence": rec.evidence, "actor": rec.actor,
                "created_at": rec.created_at.isoformat() + "Z"}

    tool = operator.MODULES.get(mod, (None, None))[1] if mod else None
    if not mod or not tool or tool.startswith("__"):
        return _save("cannot_confirm", mod,
                     "This finding is not tied to a single re-runnable tool module "
                     "(e.g. a web-probe injection, an API-scan check, or a multi-step chain). "
                     "Re-run the campaign to re-verify it.")

    # Reconstruct the engagement context so the re-run is trustworthy.
    scopemod.current.set(scopemod.from_campaign(target.endpoint or "", ""))
    run = db.get(Run, f.run_id) if f.run_id else None
    camp = db.get(Campaign, run.campaign_id) if run and run.campaign_id else None
    cookies, authz = "", ""
    if camp and (getattr(camp, "login_mode", "") or "").strip():
        sess = login.derive_session(camp, bool(target.allow_internal),
                                    verify_url=target.endpoint or "")
        if not sess.get("ok"):
            return _save("cannot_confirm", mod,
                         "Could not re-authenticate, so this authenticated finding "
                         "cannot be retested reliably right now.")
        cookies = sess.get("cookies", "") or ""
        authz = sess.get("authz", "") or ""

    try:
        res = operator._gated_run(
            tool, endpoint, options={},
            allow_internal=bool(target.allow_internal),
            cookies=tools_client.cookie_header(cookies), auth_header=authz)
    except Exception as e:                       # tool-runner transport / unexpected
        return _save("cannot_confirm", mod, f"Retest run failed: {type(e).__name__}.")

    if res.get("gated"):
        why = "; ".join(res.get("observations", [])[:1]) or "gated by scope/policy"
        return _save("cannot_confirm", mod, f"Not executed — {why}.")
    if not res.get("available", True):
        return _save("cannot_confirm", mod, f"'{tool}' is unavailable in the tool-runner.")

    fresh = res.get("findings", []) or []
    for item in fresh:
        if risks.fingerprint(_FP(item), endpoint) == risk_id:
            return _save("reproducible", mod,
                         f"Still reproducible via {mod} on {endpoint}.",
                         item.get("evidence", ""))
    return _save("not_reproduced", mod,
                 f"{mod} ran against {endpoint} and this finding did not reproduce "
                 f"({len(fresh)} other finding(s) seen). Confirm the fix, then mark it fixed.")
