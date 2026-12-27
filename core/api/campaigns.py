from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import access, auth, config, report
from ..db import get_session
from ..scheduler import LIVE, QueueFull
from ..models import Campaign, Run, Target
from .runtime import scheduler

router = APIRouter()


class LoginFields(BaseModel):
    login_mode: str = ""          # "" | form | json | bearer
    login_url: str = ""
    login_user: str = ""
    login_password: str = ""
    login_user_field: str = "username"
    login_pass_field: str = "password"
    login_token_path: str = "token"


class CampaignIn(LoginFields):
    name: str
    target_id: int
    probes: list[str]
    orchestrator: str = "single_turn"
    max_turns: int = 6
    session_cookies: str = ""
    out_of_scope: str = ""
    assets: list[str] = []
    action_tier: str = ""
    scan_profile: str = ""
    artifact_target: str = ""
    # Second, low-privilege account (optional) — enables BFLA / differential BOLA.
    session_cookies_b: str = ""
    login_user_b: str = ""
    login_password_b: str = ""


class CampaignPatch(BaseModel):
    name: str | None = None
    probes: list[str] | None = None
    orchestrator: str | None = None
    max_turns: int | None = None
    session_cookies: str | None = None
    out_of_scope: str | None = None
    assets: list[str] | None = None
    action_tier: str | None = None
    scan_profile: str | None = None
    artifact_target: str | None = None
    login_mode: str | None = None
    login_url: str | None = None
    login_user: str | None = None
    login_password: str | None = None
    login_user_field: str | None = None
    login_pass_field: str | None = None
    login_token_path: str | None = None
    session_cookies_b: str | None = None
    login_user_b: str | None = None
    login_password_b: str | None = None


_TIERS = ("", "passive", "active", "exploit")
_PROFILES = ("", "safe", "normal", "aggressive")


def _one_of(value, allowed):
    v = (value or "").strip().lower()
    return v if v in allowed else ""


def _clean_assets(assets):
    """Bounded, de-duplicated list of non-empty asset endpoints. The engine
    re-validates each (http(s) only, dedup, cap) when it runs the engagement."""
    out, seen = [], set()
    for a in (assets or []):
        s = (a or "").strip()[:600]
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out[:config.MULTI_ASSET_MAX]


class LoginTestIn(LoginFields):
    target_id: int | None = None
    allow_internal: bool = False


# ----------------------------------------------------------------- campaigns
def _campaign_json(c: Campaign):
    # Never echo the stored password back to the client; expose only whether one
    # is set so the form can show a "saved" placeholder.
    return {"id": c.id, "name": c.name, "target_id": c.target_id, "probes": c.probes,
            "orchestrator": c.orchestrator, "max_turns": c.max_turns,
            "has_session_cookies": bool(c.session_cookies),
            "out_of_scope": getattr(c, "out_of_scope", "") or "",
            "assets": list(getattr(c, "assets", None) or []),
            "action_tier": getattr(c, "action_tier", "") or "",
            "scan_profile": getattr(c, "scan_profile", "") or "",
            "artifact_target": getattr(c, "artifact_target", "") or "",
            "login_mode": getattr(c, "login_mode", "") or "",
            "login_url": getattr(c, "login_url", "") or "",
            "login_user": getattr(c, "login_user", "") or "",
            "login_user_field": getattr(c, "login_user_field", "") or "username",
            "login_pass_field": getattr(c, "login_pass_field", "") or "password",
            "login_token_path": getattr(c, "login_token_path", "") or "token",
            "has_login_password": bool(getattr(c, "login_password", "") or ""),
            "login_user_b": getattr(c, "login_user_b", "") or "",
            "has_session_cookies_b": bool(getattr(c, "session_cookies_b", "") or ""),
            "has_login_password_b": bool(getattr(c, "login_password_b", "") or ""),
            "created_at": c.created_at.isoformat() if c.created_at else None}


@router.get("/api/campaigns")
def list_campaigns(_: str = auth.auth_dep, db: Session = Depends(get_session)):
    return [_campaign_json(c) for c in db.scalars(select(Campaign).order_by(Campaign.id.desc()))]


@router.post("/api/campaigns")
def create_campaign(body: CampaignIn, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    if not db.get(Target, body.target_id):
        raise HTTPException(404, "target not found")
    turns = max(1, min(body.max_turns, config.MAX_TURNS))
    c = Campaign(name=body.name, target_id=body.target_id, probes=body.probes,
                 orchestrator=body.orchestrator, max_turns=turns,
                 session_cookies=(body.session_cookies or "")[:8000],
                 out_of_scope=(body.out_of_scope or "")[:4000],
                 assets=_clean_assets(body.assets),
                 action_tier=_one_of(body.action_tier, _TIERS),
                 scan_profile=_one_of(body.scan_profile, _PROFILES),
                 artifact_target=(body.artifact_target or "").strip()[:600],
                 login_mode=(body.login_mode or "").strip()[:10],
                 login_url=(body.login_url or "")[:600],
                 login_user=(body.login_user or "")[:300],
                 login_password=(body.login_password or "")[:300],
                 login_user_field=(body.login_user_field or "username")[:80],
                 login_pass_field=(body.login_pass_field or "password")[:80],
                 login_token_path=(body.login_token_path or "token")[:120],
                 session_cookies_b=(body.session_cookies_b or "")[:8000],
                 login_user_b=(body.login_user_b or "")[:300],
                 login_password_b=(body.login_password_b or "")[:300])
    db.add(c); db.commit()
    return _campaign_json(c)


@router.patch("/api/campaigns/{cid}")
def update_campaign(cid: int, body: CampaignPatch, _: str = auth.auth_dep,
                    db: Session = Depends(get_session)):
    c = db.get(Campaign, cid)
    if not c:
        raise HTTPException(404, "campaign not found")
    if body.name is not None:
        c.name = body.name
    if body.probes is not None:
        c.probes = body.probes
    if body.orchestrator is not None:
        c.orchestrator = body.orchestrator
    if body.max_turns is not None:
        c.max_turns = max(1, min(body.max_turns, config.MAX_TURNS))
    if body.session_cookies is not None:
        c.session_cookies = body.session_cookies[:8000]
    if body.out_of_scope is not None:
        c.out_of_scope = body.out_of_scope[:4000]
    if body.assets is not None:
        c.assets = _clean_assets(body.assets)
    if body.action_tier is not None:
        c.action_tier = _one_of(body.action_tier, _TIERS)
    if body.scan_profile is not None:
        c.scan_profile = _one_of(body.scan_profile, _PROFILES)
    if body.artifact_target is not None:
        c.artifact_target = (body.artifact_target or "").strip()[:600]
    if body.login_mode is not None:
        c.login_mode = (body.login_mode or "").strip()[:10]
    if body.login_url is not None:
        if body.login_url != c.login_url:
            c.login_password = ""
        c.login_url = (body.login_url or "")[:600]
    if body.login_user is not None:
        c.login_user = (body.login_user or "")[:300]
    # Empty password means "keep the saved one" (the form never receives it back);
    # it is cleared when auto-login is turned off (login_mode == "").
    if body.login_password:
        c.login_password = body.login_password[:300]
    if not (c.login_mode or ""):
        c.login_password = ""
    if body.login_user_field is not None:
        c.login_user_field = (body.login_user_field or "username")[:80]
    if body.login_pass_field is not None:
        c.login_pass_field = (body.login_pass_field or "password")[:80]
    if body.login_token_path is not None:
        c.login_token_path = (body.login_token_path or "token")[:120]
    # Second (low-priv) account. Same "empty password keeps the saved one"
    # semantics as the primary; clearing the second username drops its password.
    if body.session_cookies_b is not None:
        c.session_cookies_b = body.session_cookies_b[:8000]
    if body.login_user_b is not None:
        c.login_user_b = (body.login_user_b or "")[:300]
    if body.login_password_b:
        c.login_password_b = body.login_password_b[:300]
    if not (c.login_user_b or ""):
        c.login_password_b = ""
    db.commit()
    return _campaign_json(c)


class _LoginCfg:
    """Lightweight campaign-like holder so login.derive_session can read the
    login_* attributes without a persisted Campaign."""
    def __init__(self, body: "LoginTestIn"):
        self.login_mode = body.login_mode
        self.login_url = body.login_url
        self.login_user = body.login_user
        self.login_password = body.login_password
        self.login_user_field = body.login_user_field
        self.login_pass_field = body.login_pass_field
        self.login_token_path = body.login_token_path


@router.post("/api/campaigns/test-login")
def test_login(body: LoginTestIn, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    """Try the configured credentials now and report whether a session was
    captured — without persisting anything or echoing secrets back."""
    from .. import login
    t = db.get(Target, body.target_id) if body.target_id else None
    if not t or not t.authorized:
        raise HTTPException(403, "Authorized target required")
    try:
        access.require_same(t.endpoint, body.login_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    sess = login.derive_session(_LoginCfg(body), t.allow_internal, verify_url=t.endpoint)
    cookies = sess.get("cookies", "") or ""
    n = len([x for x in cookies.split(";") if "=" in x]) if cookies else 0
    return {"ok": bool(sess.get("ok")), "diag": sess.get("diag", ""),
            "cookies": n, "bearer": bool(sess.get("authz"))}


@router.delete("/api/campaigns/{cid}")
def delete_campaign(cid: int, _: str = auth.auth_dep, db: Session = Depends(get_session)):
    c = db.get(Campaign, cid)
    if c:
        if db.scalar(select(Run.id).where(Run.campaign_id == cid).where(Run.status.in_(LIVE)).limit(1)):
            raise HTTPException(409, "Stop active runs before deletion")
        db.delete(c); db.commit()
    return {"deleted": cid}


@router.post("/api/campaigns/{cid}/run")
def run_campaign(cid: int, lang: str = "en", _: str = auth.auth_dep,
                 db: Session = Depends(get_session)):
    c = db.get(Campaign, cid)
    if not c:
        raise HTTPException(404, "campaign not found")
    t = db.get(Target, c.target_id)
    if config.REQUIRE_AUTHORIZATION and not (t and t.authorized):
        raise HTTPException(403, "target is not marked authorized — add an authorization note first")
    try:
        rid = scheduler.submit(db, cid, "zh" if lang == "zh" else "en", report.snapshot(t))
    except QueueFull:
        raise HTTPException(429, "Run queue full", headers={"Retry-After": "5"})
    return {"run_id": rid, "status": "queued"}
