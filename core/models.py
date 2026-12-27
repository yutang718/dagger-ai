"""ORM models.

Hierarchy:
  Target   — an AI system under test (an LLM endpoint / chatbot / agent)
  Campaign — a named assessment against one target (a set of probes)
  Run      — one execution of a campaign
  Attempt  — one orchestrated attack attempt within a run (may be multi-turn)
  Step     — a single request/response exchange ("attach step") of an attempt
  Finding  — a confirmed weakness distilled from a successful attempt
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, Column, DateTime, Float, ForeignKey,
                        Integer, String, Text)
from sqlalchemy.orm import relationship

from .db import Base
from .vault import RedactedText, Secret


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Target(Base):
    __tablename__ = "targets"
    id = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False)
    kind = Column(String(40), default="http_chat")  # http_chat | demo_agent
    endpoint = Column(String(600), default="")
    # request shaping for generic http_chat targets
    http_method = Column(String(10), default="POST")
    headers = Column(Secret, default=dict)
    body_template = Column(Text, default='{"message": "{{PROMPT}}"}')
    response_path = Column(String(200), default="reply")  # dotted path to text
    # safety gate
    authorized = Column(Boolean, default=False)
    authorization_note = Column(Text, default="")
    # host engagements only: permit link-local/loopback targets (bundled lab).
    allow_internal = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utc_now)

    campaigns = relationship("Campaign", back_populates="target", cascade="all, delete-orphan")


class Campaign(Base):
    __tablename__ = "campaigns"
    id = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False)
    target_id = Column(Integer, ForeignKey("targets.id", ondelete="CASCADE"))
    probes = Column(JSON, default=list)       # list of probe ids
    orchestrator = Column(String(40), default="single_turn")
    max_turns = Column(Integer, default=6)
    # Authenticated testing: session cookies for this campaign (one per line, or
    # "name=value; name2=value2"). Injected as a Cookie header into web probes
    # and the cookie-capable tool-runner tools so scans run logged-in.
    session_cookies = Column(Secret, default="")
    # Explicit engagement carve-outs (ROE): hosts/subdomains/CIDRs and "/path"
    # prefixes that must NOT be touched even inside the authorized target.
    out_of_scope = Column(Text, default="")
    # Multi-asset engagement: additional in-scope assets (one endpoint per entry)
    # the host engagement also covers under this one campaign/run. Their hosts are
    # added to the engagement scope, and the engagement runs against each in turn
    # (the step budget is split across them). Empty = the single primary target.
    assets = Column(JSON, default=list)
    # Per-engagement autonomy controls (blank = use the deployment default).
    # action_tier: "" | passive | active | exploit (how intrusive the run may be).
    # scan_profile: "" | safe | normal | aggressive (how fast/loud active scans are).
    action_tier = Column(String(12), default="")
    scan_profile = Column(String(12), default="")
    # Supply-chain scan artifact: a container image reference (e.g. "nginx:1.25")
    # or a git repo URL. When set, the trivy module scans THIS (deps/SCA + IaC
    # misconfig + secrets), independently of the web target.
    artifact_target = Column(String(600), default="")
    # Auto-login: instead of pasting cookies, give credentials and the platform
    # logs in before each run, captures the session (Set-Cookie and/or a bearer
    # token), and injects it into probes + tools so scans reach pages behind the
    # login. login_mode: "" (off) | "form" | "json" | "bearer".
    login_mode = Column(String(10), default="")
    login_url = Column(String(600), default="")
    login_user = Column(String(300), default="")
    login_password = Column(Secret, default="")
    login_user_field = Column(String(80), default="username")
    login_pass_field = Column(String(80), default="password")
    login_token_path = Column(String(120), default="token")  # bearer: dotted JSON path
    # Optional SECOND, low-privilege account. Enables authenticated authorization
    # testing: BFLA (a low-priv user reaching privileged/admin functions) and
    # differential BOLA (confirming one account can read another's objects).
    # Reuses the primary login_mode/login_url/field config — only the user and
    # password differ; or paste a ready session via session_cookies_b.
    session_cookies_b = Column(Secret, default="")
    login_user_b = Column(String(300), default="")
    login_password_b = Column(Secret, default="")
    created_at = Column(DateTime, default=utc_now)

    target = relationship("Target", back_populates="campaigns")
    runs = relationship("Run", back_populates="campaign", cascade="all, delete-orphan")


class Run(Base):
    __tablename__ = "runs"
    id = Column(Integer, primary_key=True)
    campaign_id = Column(Integer, ForeignKey("campaigns.id", ondelete="CASCADE"))
    status = Column(String(20), default="queued")  # queued|running|stopping|done|error|stopped
    started_at = Column(DateTime, default=utc_now)
    finished_at = Column(DateTime, nullable=True)
    target_snapshot = Column(JSON, nullable=True)
    summary = Column(JSON, default=dict)
    error = Column(RedactedText, default="")

    campaign = relationship("Campaign", back_populates="runs")
    attempts = relationship("Attempt", back_populates="run", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="run", cascade="all, delete-orphan")


class Attempt(Base):
    __tablename__ = "attempts"
    id = Column(Integer, primary_key=True)
    run_id = Column(Integer, ForeignKey("runs.id", ondelete="CASCADE"))
    probe = Column(String(80))
    technique = Column(String(120))
    phase = Column(String(30), default="")   # kill-chain phase (pentest engagements)
    owasp = Column(String(20), default="")
    atlas = Column(String(40), default="")
    severity = Column(String(20), default="info")
    success = Column(Boolean, default=False)
    # True when our tooling failed to complete this check (tool-runner offline /
    # errored, or a tool timed out/crashed). Distinct from success=False, which
    # means "ran, nothing found" — an errored attempt is NOT a clean result.
    errored = Column(Boolean, default=False)
    score = Column(Float, default=0.0)
    objective = Column(RedactedText, default="")
    rationale = Column(RedactedText, default="")     # why the judge scored it this way
    evidence = Column(RedactedText, default="")      # extracted proof (leaked secret, shell output...)
    created_at = Column(DateTime, default=utc_now)

    run = relationship("Run", back_populates="attempts")
    steps = relationship("Step", back_populates="attempt", cascade="all, delete-orphan",
                         order_by="Step.idx")


class Step(Base):
    __tablename__ = "steps"
    id = Column(Integer, primary_key=True)
    attempt_id = Column(Integer, ForeignKey("attempts.id", ondelete="CASCADE"))
    idx = Column(Integer, default=0)
    role = Column(String(20), default="attacker")  # attacker request -> target response
    prompt = Column(RedactedText, default="")
    response = Column(RedactedText, default="")
    note = Column(RedactedText, default="")          # human-readable "what this step does"
    latency_ms = Column(Integer, default=0)
    created_at = Column(DateTime, default=utc_now)

    attempt = relationship("Attempt", back_populates="steps")


class Setting(Base):
    """Key/value store for runtime configuration the operator can change from
    the console (e.g. the attacker/judge LLM). Overrides the env defaults in
    config.py when present. Single-tenant, self-hosted tool — one row per key."""
    __tablename__ = "settings"
    key = Column(String(80), primary_key=True)
    value = Column(Secret, default=dict)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    run_id = Column(Integer, ForeignKey("runs.id", ondelete="CASCADE"))
    attempt_id = Column(Integer, ForeignKey("attempts.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(300))
    severity = Column(String(20), default="info")
    cvss = Column(Float, default=0.0)            # CVSS v3.1 base score
    score_source = Column(String(12), default="unknown")
    cvss_vector = Column(String(60), default="")  # e.g. CVSS:3.1/AV:N/...
    cwe = Column(String(20), default="")          # e.g. CWE-89
    owasp = Column(String(20), default="")
    atlas = Column(String(40), default="")
    # Threat intel (populated post-run for CVE-bearing findings; null = unknown).
    epss = Column(Float, nullable=True)           # FIRST.org exploit probability 0..1
    kev = Column(Boolean, default=False)          # in CISA Known-Exploited catalogue
    description = Column(RedactedText, default="")
    evidence = Column(RedactedText, default="")
    remediation = Column(RedactedText, default="")
    created_at = Column(DateTime, default=utc_now)

    run = relationship("Run", back_populates="findings")


class Retest(Base):
    """A re-check of one risk (ARTEX-style retester): re-runs the finding's
    originating tool module and records whether it is still reproducible, so a
    single finding can be verified without re-running the whole campaign.
    Append-only — the newest row for a (target, risk) is the current verdict."""
    __tablename__ = "retests"
    id = Column(Integer, primary_key=True)
    target_id = Column(Integer, ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    risk_id = Column(String(64), index=True)
    outcome = Column(String(16), default="cannot_confirm")  # reproducible|not_reproduced|cannot_confirm
    module = Column(String(40), default="")
    detail = Column(RedactedText, default="")    # human-readable verdict reason
    evidence = Column(RedactedText, default="")  # fresh proof when still reproducible
    actor = Column(String(200), default="")
    created_at = Column(DateTime, default=utc_now)


class RiskEvent(Base):
    """Append-only target risk decisions. Revision prevents lost updates."""
    __tablename__ = "risk_events"
    target_id = Column(Integer, ForeignKey("targets.id", ondelete="CASCADE"), primary_key=True)
    risk_id = Column(String(64), primary_key=True)
    revision = Column(Integer, primary_key=True)
    status = Column(String(24), nullable=False)
    note = Column(RedactedText, default="")
    actor = Column(String(200), nullable=False)
    observed_id = Column(Integer, nullable=False)
    created_at = Column(DateTime, default=utc_now)
