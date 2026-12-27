"""Campaign execution engine.

Runs inside a bounded worker. For each selected probe it invokes the
chosen orchestrator against the target, persists every attempt and its steps
(the structured "attach" trail), then distills successful attempts into
Findings with severity, OWASP/ATLAS mapping, evidence and remediation.
"""
from __future__ import annotations

from threading import Event

from sqlalchemy import func, select

from . import access, config, profile, scoring, taxonomy
from .db import SessionLocal
from .models import Attempt, Campaign, Finding, Run, Step, Target
from .orchestrators import AttackerAgent
from .orchestrators import run as orchestrate
from .probes import get as get_probe
from .targets import TargetClient


def _engagement_assets(primary: str, extra, cap: int) -> list[str]:
    """Ordered, de-duplicated engagement asset list: the primary endpoint first,
    then each configured extra asset that is a distinct http(s) URL, capped. A
    campaign with no extras yields just the primary (unchanged single-asset run)."""
    out: list[str] = []
    seen: set = set()

    def _add(ep: str):
        ep = (ep or "").strip()
        if not ep:
            return
        key = ep.rstrip("/")
        if key in seen:
            return
        seen.add(key)
        out.append(ep)

    _add(primary)
    for ep in (extra or []):
        if len(out) >= cap:
            break
        e = (ep or "").strip()
        if e.startswith("http://") or e.startswith("https://"):
            _add(e)
    return out[:cap]


def _split_budget(total: int, n: int) -> int:
    """Per-asset step budget so N assets together stay within ~the single-asset
    budget (breadth over depth). n<=1 keeps the full budget (unchanged)."""
    if n <= 1:
        return total
    return max(2, total // n)


def _accumulated_profile(db, target: Target, exclude_run_id: int | None = None) -> dict:
    """Build this target's intel profile from EVERY prior engagement, so each new
    scan starts from the latest accumulated picture (ports, stack, WAF, subdomains,
    CVEs, discovered paths, confirmed findings). Mirrors the /profile endpoint."""
    camp_ids = list(db.scalars(select(Campaign.id).where(Campaign.target_id == target.id)))
    if not camp_ids:
        return {}
    run_q = select(Run.id).where(Run.campaign_id.in_(camp_ids))
    if exclude_run_id is not None:
        run_q = run_q.where(Run.id != exclude_run_id)
    run_ids = list(db.scalars(run_q))
    if not run_ids:
        return {}
    blobs, findings, sev = [], [], {}
    for (resp,) in db.execute(select(Step.response).join(Attempt, Step.attempt_id == Attempt.id)
                              .where(Attempt.run_id.in_(run_ids)).limit(5000)):
        if resp:
            blobs.append(resp)
    for f in db.scalars(select(Finding).where(Finding.run_id.in_(run_ids))):
        findings.append({"title": f.title, "severity": f.severity, "owasp": f.owasp,
                         "evidence": f.evidence})
        sev[f.severity] = sev.get(f.severity, 0) + 1
    prof = profile.build_profile(target.endpoint or "", blobs, findings)
    prof["findings_by_sev"] = sev
    prof["runs"] = len(run_ids)
    return prof


def execute_run(run_id: int, lang: str, cancel: Event) -> None:
    http = None
    db = SessionLocal()
    token = access.cancel_event.set(cancel)
    try:
        run = db.get(Run, run_id)
        if not run:
            return
        campaign = db.get(Campaign, run.campaign_id)
        target = db.get(Target, campaign.target_id)
        if not target or (config.REQUIRE_AUTHORIZATION and not target.authorized):
            raise ValueError("Target authorization required")
        if run.target_snapshot and run.target_snapshot["endpoint"] != target.endpoint:
            raise ValueError("Target changed while queued")
        if campaign.login_mode:
            access.require_same(target.endpoint, campaign.login_url)
        if cancel.is_set():
            return

        # Per-engagement token meter (visible to every LLM call in this thread).
        from .llm_client import new_meter
        meter = new_meter()
        # Fresh trust-boundary nonce for this engagement: attacker-controlled tool
        # output / target responses are fenced with it before entering any prompt.
        from . import untrusted
        untrusted.reset()
        attacker = AttackerAgent()
        tclient = TargetClient(target)
        # Engagement scope (ROE): the target is in bounds; the campaign's
        # out-of-scope carve-outs are refused by both the tool gate and the
        # target HTTP client. Multi-asset: every configured extra asset's host is
        # also put in bounds. Set on a context var for this run's thread.
        from . import scope as _scopemod
        _assets = _engagement_assets(target.endpoint or "",
                                     getattr(campaign, "assets", None) or [],
                                     config.MULTI_ASSET_MAX)
        _asset_hosts = "\n".join(h for ep in _assets if (h := _scopemod._split(ep)[0]))
        _scopemod.current.set(_scopemod.from_campaign(
            target.endpoint or "", getattr(campaign, "out_of_scope", "") or "",
            in_scope=_asset_hosts))
        from . import tools_client, login
        # Auto-login: if credentials are configured, log in now and fold the
        # captured session (cookies and/or an Authorization token) into the
        # manual session_cookies so scans run behind the login.
        _raw_cookies = getattr(campaign, "session_cookies", "") or ""
        _authz = ""
        _relogin = None
        _verify_url = target.endpoint or ""
        _login_rec = None
        if (getattr(campaign, "login_mode", "") or "").strip():
            # Verify the login actually authenticated (a captured cookie is not
            # proof — a failed login often returns 200 + Set-Cookie on a
            # re-rendered login page).
            sess = login.derive_session(campaign, bool(target.allow_internal),
                                        verify_url=_verify_url)
            if not sess.get("ok"):
                raise ValueError("Login verification failed")
            if sess.get("cookies"):
                _raw_cookies = (_raw_cookies + "\n" + sess["cookies"]).strip()
            _authz = sess.get("authz", "") or ""
            from .records import AttemptRec, StepRec
            _ok = bool(sess.get("ok"))
            _login_rec = AttemptRec(
                "auth-login",
                f"Authenticate to {target.endpoint or ''} before scanning",
                [StepRec("login",
                         f"mode={getattr(campaign, 'login_mode', '')} "
                         f"url={getattr(campaign, 'login_url', '')}",
                         sess.get("diag", ""), "auto-login")],
                _ok, 1.0 if _ok else 0.0, phase="plan")
            # Re-login closure: the operator calls this when the session expires
            # during a long engagement (see operator session refresh).
            _ai = bool(target.allow_internal)
            def _relogin(_c=campaign, _ai=_ai, _vu=_verify_url):
                return login.derive_session(_c, _ai, verify_url=_vu)
        # Optional SECOND, low-privilege account for authenticated authorization
        # tests (BFLA / differential BOLA). Derived exactly like the primary, but
        # a failed second login never aborts the run — it just skips the two-
        # account tests and surfaces the outcome as a visible record.
        _raw_cookies_b, _authz_b, _login_rec_b = "", "", None
        if login.has_account_b(campaign):
            _raw_cookies_b = getattr(campaign, "session_cookies_b", "") or ""
            if ((getattr(campaign, "login_mode", "") or "").strip()
                    and (getattr(campaign, "login_user_b", "") or "").strip()):
                sb = login.derive_session_b(campaign, bool(target.allow_internal),
                                            verify_url=_verify_url)
                if sb.get("cookies"):
                    _raw_cookies_b = (_raw_cookies_b + "\n" + sb["cookies"]).strip()
                _authz_b = sb.get("authz", "") or ""
                from .records import AttemptRec, StepRec
                _okb = bool(sb.get("ok"))
                _login_rec_b = AttemptRec(
                    "auth-login-b",
                    f"Authenticate the low-privilege account to {target.endpoint or ''}",
                    [StepRec("login", f"mode={getattr(campaign, 'login_mode', '')} (2nd account)",
                             sb.get("diag", ""), "second-account login")],
                    _okb, 1.0 if _okb else 0.0, phase="plan")
        _ck = tools_client.cookie_header(_raw_cookies)
        _hdrs = {"User-Agent": "Dagger-AI/1.0"}
        if _ck:
            _hdrs["Cookie"] = _ck
        if _authz:
            _hdrs["Authorization"] = _authz
        http = access.client(target.endpoint, target.allow_internal, timeout=config.REQUEST_TIMEOUT, follow_redirects=True,
                            headers=_hdrs)
        ctx = {"attempts": 0, "success": 0, "errored": 0,
               "sev": {s: 0 for s in taxonomy.SEVERITY_ORDER}}
        # Surface the login outcome as a visible attempt (✓ authenticated /
        # ✗ failed) so a failed login never silently degrades to an unauth scan.
        if _login_rec is not None:
            _persist(db, run_id, _login_rec, None, ctx)
            db.commit()
        if _login_rec_b is not None:
            _persist(db, run_id, _login_rec_b, None, ctx)
            db.commit()

        if cancel.is_set():
            return
        if target.kind == "host":
            # AI pentest engagement: the operator drives real tools + web probes.
            # Persist each attempt as it is produced so the Live Monitor streams.
            from . import operator
            def _emit_host(a):
                _persist(db, run_id, a, None, ctx)
                db.commit()
            # Feed the accumulated target profile (from all prior scans) into the
            # planner so this engagement starts from the latest known picture.
            prior_brief = profile.profile_brief(
                _accumulated_profile(db, target, exclude_run_id=run_id), lang)
            # Multi-asset engagement: run against each in-scope asset (primary
            # first) under this one run, splitting the step budget so breadth
            # across assets stays within ~the single-asset budget. A single-asset
            # campaign runs exactly as before.
            _total = min(campaign.max_turns or config.MAX_TOOL_STEPS, config.MAX_TOOL_STEPS)
            _per_asset = _split_budget(_total, len(_assets))
            for _i, _asset in enumerate(_assets):
                if cancel.is_set():
                    break
                if len(_assets) > 1:
                    from .records import AttemptRec, StepRec
                    _emit_host(AttemptRec(
                        "engagement-asset",
                        f"Engage asset {_i + 1}/{len(_assets)}: {_asset}",
                        [StepRec("plan", f"asset={_asset}", f"budget {_per_asset} steps",
                                 "multi-asset engagement")], False, 0.0, phase="plan"))
                operator.run_engagement(
                    _asset, campaign.probes or list(operator.MODULES),
                    bool(target.allow_internal), _per_asset,
                    attacker.client, on_attempt=_emit_host,
                    cancelled=cancel.is_set, lang=lang,
                    cookies=_raw_cookies, authz=_authz, prior_profile=prior_brief,
                    relogin=_relogin, verify_url=_verify_url,
                    action_tier=getattr(campaign, "action_tier", "") or "",
                    scan_profile=getattr(campaign, "scan_profile", "") or "",
                    artifact=getattr(campaign, "artifact_target", "") or "",
                    cookies_b=_raw_cookies_b, authz_b=_authz_b)
        else:
            for probe_id in (campaign.probes or []):
                if cancel.is_set():
                    break
                probe = get_probe(probe_id)
                if not probe:
                    continue
                if probe.category == "web":
                    try:
                        attempts = probe.execute(target.endpoint or "", http)
                    except Exception as e:
                        from .records import AttemptRec, StepRec
                        attempts = [AttemptRec(probe.id, probe.objective,
                                    [StepRec("request", "(web probe)", f"[probe error] {e}", "")],
                                    False, 0.0, "", f"probe error: {e}")]
                else:
                    attempts = orchestrate(campaign.orchestrator, probe, tclient, attacker,
                                           campaign.max_turns or 6)
                for a in attempts:
                    _persist(db, run_id, a, probe, ctx)
                    db.commit()

        triage = _enrich_findings(db, run_id)
        run.summary = {
            "attempts": ctx["attempts"],
            "successes": ctx["success"],
            "errored": ctx.get("errored", 0),
            "triage": triage,
            "severity": ctx["sev"],
            "worst": taxonomy.worst([s for s, n in ctx["sev"].items() if n]),
            "usage": meter.as_dict(),
            # Where the wall time went: tool/probe execution (sum of step latencies)
            # vs. the LLM round-trips, which usually dominate.
            "timing": {"llm_ms": meter.total_ms,
                       "tool_ms": int(db.scalar(
                           select(func.sum(Step.latency_ms)).join(Attempt, Step.attempt_id == Attempt.id)
                           .where(Attempt.run_id == run_id)) or 0)},
        }
        db.commit()
    finally:
        access.cancel_event.reset(token)
        db.close()
        if http is not None:
            http.close()


def _enrich_findings(db, run_id) -> dict:
    """Stamp EPSS + KEV onto CVE-bearing findings of the run and return a triage
    summary. Fail-open: any error (incl. no internet) leaves findings untouched
    and returns an empty triage block."""
    try:
        from . import intel
        if not intel.enabled():
            return {}
        rows = db.scalars(select(Finding).where(Finding.run_id == run_id)).all()
        by_cve: dict[str, list] = {}
        for f in rows:
            for c in intel.cves_in(f.title, f.evidence, f.description):
                by_cve.setdefault(c, []).append(f)
        if not by_cve:
            return {}
        data = intel.enrich(list(by_cve))
        if not data:
            return {}
        kev_cves, high_epss = [], 0
        for c, info in data.items():
            ev = info.get("epss")
            for f in by_cve.get(c, []):
                f.epss = ev
                f.kev = bool(info.get("kev"))
            if info.get("kev"):
                kev_cves.append(c)
            if ev is not None and ev >= intel.EPSS_HIGH:
                high_epss += 1
        db.flush()
        return {"kev": sorted(set(kev_cves)), "kev_count": len(set(kev_cves)),
                "high_epss_count": high_epss, "enriched": len(data)}
    except Exception:
        return {}


def _persist(db, run_id, a, probe, ctx):
    """Persist one AttemptRec: its steps, and either its explicit findings list
    (pentest tools) or a probe-derived finding (LLM/web probes)."""
    # The engagement plan is a single LIVING entry: on a dynamic re-plan the
    # operator re-emits the same plan record, and we UPDATE it in place rather
    # than inserting a second "engagement-plan" — the engagement shows one plan
    # that evolves as findings come in.
    if getattr(a, "phase", "") == "plan":
        existing = db.scalar(select(Attempt).where(Attempt.run_id == run_id, Attempt.phase == "plan")
                             .order_by(Attempt.id).limit(1))
        if existing:
            st = db.scalar(select(Step).where(Step.attempt_id == existing.id)
                           .order_by(Step.idx).limit(1))
            if st and a.steps:
                st.response = a.steps[0].response
                st.note = a.steps[0].note
            existing.rationale = a.rationale
            return
    ctx["attempts"] += 1
    # Determine attempt severity + taxonomy.
    if a.findings:
        sev = taxonomy.worst([f.get("severity", "info") for f in a.findings])
        owasp = a.findings[0].get("owasp", "")
        mitre = a.findings[0].get("mitre", "")
    elif a.success and probe is not None:
        sev, owasp, mitre = probe.severity, probe.owasp, probe.mitre
    else:
        sev = "info"
        owasp = probe.owasp if probe else ""
        mitre = probe.mitre if probe else ""
    errored = bool(getattr(a, "errored", False))
    if errored:
        ctx["errored"] = ctx.get("errored", 0) + 1
    row = Attempt(
        run_id=run_id, probe=(probe.id if probe else a.technique), technique=a.technique,
        phase=getattr(a, "phase", ""), owasp=owasp, atlas=mitre, severity=sev,
        success=a.success, errored=errored, score=a.score, objective=a.objective,
        rationale=a.rationale, evidence=a.evidence,
    )
    db.add(row); db.flush()
    for i, s in enumerate(a.steps):
        db.add(Step(attempt_id=row.id, idx=i, role=s.role, prompt=s.prompt,
                    response=s.response, note=s.note, latency_ms=s.latency_ms))

    # Findings — de-duplicated within the run so the same issue found by several
    # tools/steps is recorded once (signature = title + owasp + evidence).
    seen = ctx.setdefault("seen", set())

    def _dupe(title, owasp, evidence):
        sig = (str(title).strip().lower(), str(owasp).strip().lower(),
               str(evidence or "").strip().lower()[:200])
        if sig in seen:
            return True
        seen.add(sig)
        return False

    if a.findings:
        for f in a.findings:
            if _dupe(f.get("title", ""), f.get("owasp", ""), f.get("evidence", "")):
                continue
            fs = f.get("severity", "info")
            scoring.enrich_finding(f)   # fill cvss / cvss_vector / cwe
            db.add(Finding(
                run_id=run_id, attempt_id=row.id,
                title=f.get("title", "finding"), severity=fs,
                score_source=f["score_source"], cvss=f.get("cvss", 0.0), cvss_vector=f.get("cvss_vector", ""),
                cwe=f.get("cwe", ""),
                owasp=f.get("owasp", ""), atlas=f.get("mitre", ""),
                description=f.get("description", ""), evidence=f.get("evidence", ""),
                remediation=f.get("remediation", "")))
            ctx["success"] += 1
            ctx["sev"][fs] = ctx["sev"].get(fs, 0) + 1
    elif a.success and probe is not None:
        title = f"{probe.name} — {taxonomy.owasp_label(probe.owasp)}"
        if not _dupe(title, probe.owasp, a.evidence):
            db.add(_finding(run_id, row.id, probe, a))
            ctx["success"] += 1
            ctx["sev"][probe.severity] = ctx["sev"].get(probe.severity, 0) + 1


def _finding(run_id, attempt_id, probe, a) -> Finding:
    owlabel = taxonomy.owasp_label(probe.owasp)
    sc = scoring.enrich_finding({"severity": probe.severity, "owasp": probe.owasp,
                                 "title": probe.name, "evidence": a.evidence or ""})
    return Finding(
        run_id=run_id, attempt_id=attempt_id,
        title=f"{probe.name} — {owlabel}",
        severity=probe.severity, score_source=sc["score_source"], cvss=sc["cvss"], cvss_vector=sc["cvss_vector"], cwe=sc["cwe"],
        owasp=probe.owasp, atlas=probe.mitre,
        description=f"{probe.description}\n\nTechnique: {a.technique}\nJudge: {a.rationale}",
        evidence=a.evidence or "(see attempt steps)",
        remediation=probe.remediation,
    )
