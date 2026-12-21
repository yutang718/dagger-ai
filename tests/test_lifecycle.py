"""Resource limits and monitoring tests using local synthetic records only."""
from threading import Event

import pytest
from sqlalchemy import event

from core import config, db
from core.main import scheduler
from core.models import Attempt, Campaign, Run, Step, Target


@pytest.fixture
def campaign(api):
    with db.SessionLocal.begin() as session:
        target = Target(name="sample", authorized=True, endpoint="https://sample.invalid")
        row = Campaign(name="example", target=target, probes=[])
        session.add(row)
        session.flush()
        return row.id


def wait_idle():
    with scheduler.condition:
        assert scheduler.condition.wait_for(lambda: not scheduler.active and not scheduler.pending, 5)


def test_queue_limit_cancel_and_fifo(api, campaign, monkeypatch):
    gate, started = Event(), Event()
    seen = []

    def pending(rid, lang, cancel):
        seen.append(rid)
        started.set()
        assert gate.wait(5)

    monkeypatch.setattr(config, "MAX_QUEUED_RUNS", 2)
    monkeypatch.setattr(scheduler, "execute", pending)
    submit = f"/api/campaigns/{campaign}/run"
    try:
        first = api.post(submit).json()["run_id"]
        assert started.wait(3)
        second = api.post(submit).json()["run_id"]
        third = api.post(submit).json()["run_id"]
        assert api.post(submit).status_code == 429
        assert len(api.get("/api/runs").json()) == 3
        assert api.delete(f"/api/campaigns/{campaign}").status_code == 409
        assert api.delete("/api/targets/1").status_code == 409
        assert api.post(f"/api/runs/{second}/stop").json()["status"] == "stopped"
        fourth = api.post(submit).json()["run_id"]
        assert seen == [first]
        for _ in range(2):
            assert api.post(f"/api/runs/{first}/stop").json()["status"] == "stopping"
        assert scheduler.active[first].is_set()
        assert api.get(f"/api/runs/{first}").json()["run"]["finished_at"] is None
    finally:
        gate.set()
        wait_idle()
    assert seen == [first, third, fourth]
    runs = {r["id"]:r for r in api.get("/api/runs").json()}
    assert all(r["finished_at"] for r in runs.values())
    assert [runs[k]["status"] for k in (first,second,third,fourth)] == ["stopped","stopped","done","done"]
    assert api.post(f"/api/runs/{third}/stop").json()["status"] == "done"
    assert api.post("/api/runs/999/stop").status_code == 404


def test_error_releases_capacity(api, campaign, monkeypatch):
    def fail(*args):
        raise RuntimeError("private")
    monkeypatch.setattr(scheduler,"execute",fail)
    monkeypatch.setattr(config,"MAX_QUEUED_RUNS",0)
    for _ in range(2):
        rid = api.post(f"/api/campaigns/{campaign}/run").json()["run_id"]
        wait_idle()
        run = api.get(f"/api/runs/{rid}").json()["run"]
        assert run["status"] == "error" and run["error"] == "RuntimeError"


def test_empty_run_real_worker(api, campaign):
    rid = api.post(f"/api/campaigns/{campaign}/run").json()["run_id"]
    wait_idle()
    result = api.get(f"/api/runs/{rid}").json()["run"]
    assert result["status"] == "done"
    assert result["summary"]["attempts"] == 0


def test_restart_marks_orphans(api, campaign):
    scheduler.shutdown()
    with db.SessionLocal.begin() as session:
        session.add_all(Run(campaign_id=campaign,status=s) for s in ("queued","running","stopping","done"))
    scheduler.start()
    runs = api.get("/api/runs").json()
    assert [r["status"] for r in runs] == ["done","stopped","stopped","stopped"]
    assert all(r["finished_at"] for r in runs[1:])


@pytest.mark.parametrize("count", [0,1,501])
def test_constant_detail_queries(api, campaign, count):
    with db.SessionLocal.begin() as session:
        run = Run(campaign_id=campaign, status="done", summary={"attempts":count})
        session.add(run)
        session.flush()
        rid = run.id
        for i in range(count):
            session.add(Attempt(run_id=rid, steps=[Step(idx=idx, prompt=str(i)) for idx in (1,0)]))
    queries = []
    def track(conn,cursor,sql,*args):
        if sql.lstrip().upper().startswith("SELECT"):
            queries.append(sql)
    event.listen(db.engine,"before_cursor_execute",track)
    try:
        detail = api.get(f"/api/runs/{rid}").json()
    finally:
        event.remove(db.engine,"before_cursor_execute",track)
    assert len(queries) == 4
    assert len(detail["attempts"]) == count == detail["run"]["summary"]["attempts"]
    for i,attempt in enumerate(detail["attempts"]):
        assert [(s["idx"],s["prompt"]) for s in attempt["steps"]] == [(0,str(i)),(1,str(i))]


def test_simultaneous_submissions_are_bounded(api, campaign, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Lock
    scheduler.shutdown()
    monkeypatch.setattr(config, "MAX_CONCURRENT_RUNS", 2)
    monkeypatch.setattr(config, "MAX_QUEUED_RUNS", 1)
    release, both_running = Event(), Event()
    arrivals, lock, entered = Barrier(8), Lock(), []

    def block(rid, lang, cancel):
        with lock:
            entered.append(rid)
            if len(entered) == 2:
                both_running.set()
        assert release.wait(8)

    def submit(_):
        arrivals.wait(5)
        return api.post(f"/api/campaigns/{campaign}/run").status_code

    monkeypatch.setattr(scheduler, "execute", block)
    scheduler.start()
    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            codes = list(pool.map(submit, range(8)))
        assert sorted(codes) == [200]*3 + [429]*5
        assert both_running.wait(3)
        with scheduler.condition:
            assert len(scheduler.active) == 2 and len(scheduler.pending) == 1
    finally:
        release.set()
        wait_idle()
    assert len(set(entered)) == 3


def test_stop_wins_over_late_error(api, campaign, monkeypatch):
    started = Event()

    def interrupted(rid, lang, cancel):
        started.set()
        assert cancel.wait(5)
        raise RuntimeError("interrupted")

    monkeypatch.setattr(scheduler, "execute", interrupted)
    rid = api.post(f"/api/campaigns/{campaign}/run").json()["run_id"]
    assert started.wait(3)
    api.post(f"/api/runs/{rid}/stop")
    wait_idle()
    run = api.get(f"/api/runs/{rid}").json()["run"]
    assert run["status"] == "stopped" and not run["error"]


def test_shutdown_cancels_pending_before_dispatch(api, campaign, monkeypatch):
    started, seen = Event(), []

    def wait_cancel(rid, lang, cancel):
        seen.append(rid)
        started.set()
        assert cancel.wait(5)

    monkeypatch.setattr(scheduler, "execute", wait_cancel)
    path = f"/api/campaigns/{campaign}/run"
    first = api.post(path).json()["run_id"]
    assert started.wait(3)
    api.post(path)
    scheduler.shutdown()
    assert seen == [first]
    assert not scheduler.active and not scheduler.pending
    assert all(not w.is_alive() for w in scheduler.workers)
    runs = api.get("/api/runs").json()
    assert len(runs) == 2
    assert all(r["status"] == "stopped" and r["finished_at"] for r in runs)


def test_cancel_blocks_followup_http():
    import httpx
    from core import access

    cancel = Event()
    token = access.cancel_event.set(cancel)
    try:
        with access.client("https://one.invalid", transport=httpx.MockTransport(
                lambda request: pytest.fail("unexpected request"))) as client:
            cancel.set()
            with pytest.raises(httpx.RequestError, match="cancelled"):
                client.get("https://one.invalid")
    finally:
        access.cancel_event.reset(token)
