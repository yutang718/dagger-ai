"""Shared isolated API fixture for persistence and lifecycle tests."""
import os

import pytest
from fastapi.testclient import TestClient

from core import config, db, settings
from core.main import app


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "MAX_CONCURRENT_RUNS", 1)
    monkeypatch.setattr(config, "MAX_QUEUED_RUNS", 8)
    for key in ("ATTACKER", "JUDGE"):
        for field in settings._FIELDS:
            monkeypatch.setattr(config, f"{key}_{field.upper()}", "")
    monkeypatch.setattr(config, "ATTACKER_PROVIDER", "offline")
    monkeypatch.setattr(config, "DATA_KEY", os.urandom(32).hex())
    monkeypatch.setattr(config, "SECRET_KEY", os.urandom(32).hex())
    monkeypatch.setattr(config, "ADMIN_PASSWORD", os.urandom(16).hex())
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "db")
    monkeypatch.setattr(config, "SNAPSHOT_DIR", tmp_path)
    engine = db.create_engine(f"sqlite:///{config.DB_PATH}")
    db.event.listen(engine, "connect", db._sqlite_pragmas)
    monkeypatch.setattr(db, "engine", engine)
    old = db.SessionLocal.kw["bind"]
    db.SessionLocal.configure(bind=engine)
    try:
        with TestClient(app) as client:
            r = client.post("/api/login", json={"user": config.ADMIN_USER, "password": config.ADMIN_PASSWORD})
            client.headers["Authorization"] = "Bearer " + r.json()["token"]
            yield client
    finally:
        db.SessionLocal.configure(bind=old)
        engine.dispose()
