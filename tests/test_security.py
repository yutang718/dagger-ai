"""Temporary SQLite only. No model services or target network required."""
import os
import sqlite3
from types import SimpleNamespace

import httpx
import pytest
from cryptography.fernet import InvalidToken

from core import access, config, db, judge, vault
from core.llm_client import LLMClient
from core.models import Campaign, Target


URL = "/api/settings/llm"


def test_roles_and_key_binding(api, monkeypatch):
    data = dict(provider="openai", base_url="https://one.invalid", api_key="dummy", model="one")
    r = api.put(URL, json=data)
    assert r.status_code == 200 and "dummy" not in r.text
    assert LLMClient.judge().api_key == "dummy"
    data.pop("api_key")
    data["base_url"] = "https://two.invalid"
    assert api.put(URL, json=data).status_code == 400
    url = URL + "?role=judge"
    assert not api.put(url, json=data).json()["has_api_key"]
    assert LLMClient.judge().api_key == ""
    assert api.put(url, json=dict(data, api_key="private", model="two")).is_success
    assert LLMClient.judge().api_key == "private"
    assert LLMClient.attacker().api_key == "dummy"
    monkeypatch.setattr(LLMClient, "complete", lambda *a, **kw: "PONG")
    assert api.post(URL+"/test?role=judge").json()["model"] == "two"
    assert api.post(URL+"/test").json()["model"] == "one"
    assert api.put(url, json={"mode":"offline"}).json()["online"] is False
    assert not LLMClient.judge().online
    assert api.delete(url).json()["mode"] == "follow"
    assert api.put(URL, json=dict(data, api_key="")).is_success
    assert not LLMClient.attacker().api_key
    assert api.get(URL+"?role=other").status_code == 422


def test_env_judge(api, monkeypatch):
    monkeypatch.setattr(config, "ATTACKER_PROVIDER", "openai")
    monkeypatch.setattr(config, "ATTACKER_API_KEY", "dummy")
    monkeypatch.setattr(config, "JUDGE_BASE_URL", "https://two.invalid")
    assert not LLMClient.judge().api_key
    monkeypatch.setattr(config, "JUDGE_API_KEY", "second")
    assert LLMClient.judge().api_key == "second"
    assert api.put(URL+"?role=judge", json={"mode":"follow"}).is_success
    assert LLMClient.judge().api_key == "dummy"


def test_redaction_and_revocation(api):
    target = api.post("/api/targets", json=dict(name="t", endpoint="https://one.invalid",
                                               headers={"Authorization":"private"}))
    assert "private" not in target.text
    tid = target.json()["id"]
    path = f"/api/targets/{tid}"
    login = dict(target_id=tid, login_url="https://two.invalid")
    assert api.post("/api/campaigns/test-login", json=login).status_code == 403
    api.post(path+"/authorize", json={"note":"test"})
    assert api.post("/api/campaigns/test-login", json=login).status_code == 400
    r = api.post("/api/campaigns", json=dict(name="c",target_id=tid,probes=["sample"],
                                            session_cookies="private",login_password="private"))
    assert "private" not in r.text and r.json()["has_session_cookies"]
    with db.engine.connect() as conn:
        for val in conn.exec_driver_sql("select login_password,session_cookies from campaigns").one():
            assert val.startswith(vault.PREFIX) and "private" not in val
    assert not api.patch(path,json={"endpoint":"https://new.invalid"}).json()["authorized"]
    with db.SessionLocal() as session:
        assert not session.get(Target,tid).headers
        assert not session.get(Campaign,r.json()["id"]).session_cookies


def test_migration_snapshot_and_wrong_key(api, monkeypatch):
    with db.engine.begin() as conn:
        conn.exec_driver_sql("INSERT INTO settings(key,value) VALUES ('llm', ?)", ('{"api_key":"legacy"}',))
    db.init_db()
    assert LLMClient.attacker().api_key == "legacy"
    with db.engine.connect() as conn:
        assert "legacy" not in conn.exec_driver_sql("select value from settings").scalar()
    with sqlite3.connect(next(config.SNAPSHOT_DIR.glob("dagger*.db"))) as backup:
        assert "legacy" in backup.execute("select value from settings").fetchone()[0]
    monkeypatch.setattr(config, "DATA_KEY", os.urandom(32).hex())
    with pytest.raises(InvalidToken):
        db.init_db()


def test_redirect_and_private_address(monkeypatch):
    monkeypatch.setattr(access.socket,"getaddrinfo",lambda *a,**kw:[(0,0,0,"",("10.0.0.1",80))])
    seen = []
    def send(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"location":"https://two.invalid/"})
    for internal in (False,True):
        with access.client("https://one.invalid", internal, transport=httpx.MockTransport(send),
                           follow_redirects=True) as client, pytest.raises(httpx.RequestError):
            client.get("https://one.invalid")
    assert seen == ["one.invalid"]


@pytest.mark.parametrize("response", [[], {"success":"false","score":1},
                                      {"success":True,"score":2,"evidence":"x"},
                                      {"success":True,"score":1,"evidence":""}])
def test_invalid_judge(response):
    client = SimpleNamespace(online=True,complete_json=lambda *a:response)
    probe = SimpleNamespace(judge_offline=lambda x:"fallback")
    assert judge.judge(probe,"","",client) == "fallback"


def test_snapshot_includes_uncheckpointed_wal(api):
    with db.engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE wal_test(x)")
    with db.engine.connect() as conn:
        conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.exec_driver_sql("INSERT INTO wal_test VALUES (42)")
        conn.commit()
        assert config.DB_PATH.with_name("db-wal").stat().st_size
        db.snapshot()
        with sqlite3.connect(next(config.SNAPSHOT_DIR.glob("dagger*.db"))) as backup:
            assert backup.execute("SELECT x FROM wal_test").fetchone() == (42,)


def test_validation_redaction_and_auth(api, monkeypatch):
    from core import auth
    from collections import deque
    monkeypatch.setattr(auth, "_failures", deque())
    assert "secret-value" not in api.put(URL, json={"api_key":["secret-value"]}).text
    assert "secret-value" not in vault.RedactedText().process_bind_param(
        'Cookie: secret-value\nAuthorization: Bearer secret-value\n{"password":"secret-value"}', None)
    api.headers.pop("Authorization")
    assert api.get(URL).status_code == 401
    for _ in range(10):
        assert api.post("/api/login", json=dict(user="a",password="b")).status_code == 401
    assert api.post("/api/login", json=dict(user="a",password="b")).status_code == 429
    monkeypatch.setattr(config, "SECRET_KEY", "change-me-to-a-long-random-string")
    with pytest.raises(RuntimeError):
        config.validate_security()


def test_checked_address_is_pinned(monkeypatch):
    monkeypatch.setattr(access.socket,"getaddrinfo",lambda *a,**kw:[(0,0,0,"",("8.8.8.8",443))])
    def mocked(self, req):
        assert req.url.host == "8.8.8.8"
        assert req.headers["host"] == req.extensions["sni_hostname"] == "one.invalid"
        return httpx.Response(200)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", mocked)
    with access.client("https://one.invalid") as client:
        assert client.get("https://one.invalid").url.host == "one.invalid"


def test_private_runner_guard():
    from tool_runner.tools import is_internal_host
    for host in ["127.0.0.1", "::1", "169.254.169.254", "::ffff:127.0.0.1"]:
        assert is_internal_host(host, True)
    assert is_internal_host("192.168.1.1")
