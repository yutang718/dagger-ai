"""SQLite persistence (WAL + foreign keys), mirroring the robust setup used
in sibling projects: the DB lives on a bind-mounted host directory so it
survives container rebuilds, and a snapshot is taken before schema work.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime

from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker

from . import config

engine = create_engine(
    f"sqlite:///{config.DB_PATH}",
    connect_args={"check_same_thread": False},
    future=True, hide_parameters=True,
)


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_conn, _):
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA synchronous=NORMAL")
    cur.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)
Base = declarative_base()


def snapshot(tag: str = "startup") -> None:
    """Copy the DB file before structural changes; keep the most recent 20."""
    if not config.DB_PATH.exists():
        return
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    dst = config.SNAPSHOT_DIR / f"dagger-{ts}-{tag}.db"
    tmp = dst.with_suffix(".tmp")
    try:
        tmp.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(config.DB_PATH)) as src, closing(sqlite3.connect(tmp)) as out:
            src.backup(out)
            if out.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise RuntimeError("Database backup failed integrity check")
        tmp.replace(dst)
    finally:
        tmp.unlink(missing_ok=True)
    snaps = sorted(config.SNAPSHOT_DIR.glob("dagger-*.db"))
    for old in snaps[:-20]:
        old.unlink(missing_ok=True)


# Additive columns introduced after the first schema; added in place so existing
# databases upgrade without a rebuild (mirrors the auto-column approach we use
# elsewhere). {table: [(column, DDL type + default)]}.
_ADDITIVE = {
    "targets": [("allow_internal", "BOOLEAN DEFAULT 0")],
    "attempts": [("phase", "VARCHAR(30) DEFAULT ''"),
                 ("errored", "BOOLEAN DEFAULT 0")],
    "campaigns": [
        ("session_cookies", "TEXT DEFAULT ''"),
        ("login_mode", "VARCHAR(10) DEFAULT ''"),
        ("login_url", "VARCHAR(600) DEFAULT ''"),
        ("login_user", "VARCHAR(300) DEFAULT ''"),
        ("login_password", "VARCHAR(300) DEFAULT ''"),
        ("login_user_field", "VARCHAR(80) DEFAULT 'username'"),
        ("login_pass_field", "VARCHAR(80) DEFAULT 'password'"),
        ("login_token_path", "VARCHAR(120) DEFAULT 'token'"),
        ("out_of_scope", "TEXT DEFAULT ''"),
        ("assets", "JSON"),
        ("action_tier", "VARCHAR(12) DEFAULT ''"),
        ("scan_profile", "VARCHAR(12) DEFAULT ''"),
        ("artifact_target", "VARCHAR(600) DEFAULT ''"),
        ("session_cookies_b", "TEXT DEFAULT ''"),
        ("login_user_b", "VARCHAR(300) DEFAULT ''"),
        ("login_password_b", "VARCHAR(300) DEFAULT ''"),
    ],
    "runs": [("target_snapshot", "JSON")],
    "findings": [
        ("score_source", "VARCHAR(12) DEFAULT 'unknown'"),
        ("cvss", "FLOAT DEFAULT 0"),
        ("cvss_vector", "VARCHAR(60) DEFAULT ''"),
        ("cwe", "VARCHAR(20) DEFAULT ''"),
        ("epss", "FLOAT"),
        ("kev", "BOOLEAN DEFAULT 0"),
    ],
}


def _migrate(conn):
    from sqlalchemy import text
    for table, cols in _ADDITIVE.items():
        existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))}
        for name, ddl in cols:
            if name not in existing:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def init_db() -> None:
    from . import models  # noqa: F401  (register mappers)
    from . import vault
    vault.cipher()
    config.SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    snapshot("startup")
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        _migrate(conn)
        vault.migrate(conn)
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_attempts_run ON attempts(run_id)")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_steps_attempt_idx ON steps(attempt_id, idx)")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_findings_run ON findings(run_id)")


def get_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
