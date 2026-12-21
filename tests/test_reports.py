"""Read-only report scopes, decision history and export consistency."""
from types import SimpleNamespace

import pytest
from sqlalchemy import event

from core import config, db, scoring
from core.models import Attempt, Campaign, Finding, Run, Step, Target


def observation(session, rid, title, evidence="", score=None, severity="high"):
    attempt = Attempt(run_id=rid, steps=[Step(idx=0, prompt="example", response="sample")])
    values = scoring.enrich_finding(dict(title=title, evidence=evidence, cvss=score, severity=severity))
    session.add(attempt)
    session.flush()
    session.add(Finding(run_id=rid, attempt_id=attempt.id, **values))


@pytest.fixture
def reports(api):
    with db.SessionLocal.begin() as session:
        target = Target(name="目标 A", endpoint="https://a.invalid")
        campaign = Campaign(name="A", target=target)
        other = Campaign(name="B", target=Target(name="B"))
        runs = [Run(status="done", campaign=campaign) for _ in range(2)]
        runs += [Run(status="stopped", campaign=campaign), Run(status="done", campaign=other)]
        session.add_all(runs)
        session.flush()
        a, b, partial, foreign = [r.id for r in runs]
        observation(session,a,"Shared","https://a.invalid/path?p=1 response A",6.1)
        observation(session,a,"Only before")
        observation(session,b,"Shared","https://a.invalid/path?p=2 response B",8.4)
        observation(session,b,"Only after")
        observation(session,foreign,"Foreign")
        url=f"/api/targets/{target.id}"
        return SimpleNamespace(url=url,a=a,b=b,partial=partial,foreign=foreign,cid=campaign.id)


def by_title(rep,title):
    return next(f for f in rep["findings"] if f["title"]==title)


def test_scopes_and_exports(api,reports):
    r=reports
    url=r.url+"/report"
    history=api.get(url).json()
    assert history["scope"]=="history" and history["summary"]["total"]==3
    assert history["runs"]==3 and history["partial"]
    shared=by_title(history,"Shared")
    assert [o["run_id"] for o in shared["observations"]]==[r.b,r.a]
    assert shared["count"]==2 and shared["score_source"]=="actual"
    assert shared["cvss"]==8.4 and shared["reproduction"][0]["response"]=="sample"
    single=api.get(url,params={"run_id":r.a}).json()
    assert single["runs"]==1 and single["scope"]=="single"
    assert by_title(single,"Shared")["cvss"]==6.1
    assert by_title(single,"Shared")["risk_id"]==shared["risk_id"]
    assert len(single["findings"])==2
    params={"run_id":r.b,"baseline_id":r.a}
    rep=api.get(url+".json",params=params).json()
    assert rep["comparison"]["counts"]==dict(new=1,persistent=1,not_seen=1)
    assert rep["summary"]["total"]==2
    assert rep["comparison"]["not_seen"][0]["status"]=="open"
    assert by_title(rep,"Shared")["baseline"]["cvss"]==6.1
    assert by_title(rep,"Only after")["score_source"]=="estimated"
    md=api.get(url+".md",params=dict(params,lang="zh")).text
    assert all(x in md for x in ("未再检出","Only before","工具提供","估算","6.1","8.4"))
    sarif=api.get(url+".sarif",params=params).json()["runs"][0]
    assert sarif["properties"]["scope"]=="compare"
    assert len(sarif["results"])==2
    assert {v["properties"]["score_source"] for v in sarif["results"]}=={"estimated","actual"}
    assert "Foreign" not in str(rep)


def test_scope_guards_and_auth(api,reports):
    r=reports
    url=r.url+"/report"
    for ids,code in [
            (dict(run_id=r.foreign),404), (dict(run_id=r.b,baseline_id=r.foreign),404),
            (dict(run_id=r.partial,baseline_id=r.a),400), (dict(baseline_id=r.a),400),
            (dict(run_id=r.b,baseline_id=r.b),400), (dict(run_id=r.a,baseline_id=r.b),400)]:
        assert api.get(url,params=ids).status_code==code
    assert api.get(url,params=dict(run_id=r.partial)).json()["partial"]
    assert {i["id"] for i in api.get(url+"-runs").json()}=={r.a,r.b,r.partial}
    api.headers.pop("Authorization")
    assert api.get(url).status_code==401
    assert api.patch(r.url+"/risks/missing",json={}).status_code==401


def test_lifecycle_conflicts_and_recurrence(api,reports):
    r=reports
    def report():
        return api.get(r.url+"/report").json()
    f=by_title(report(),"Shared")
    url=r.url+"/risks/"+f["risk_id"]
    body=dict(status="verified",observed_id=f["observed_id"],revision=0,note="test")
    assert api.patch(url,json=body).status_code==400
    assert api.patch(url,json=dict(body,status="fixed",note=" ")).status_code==400
    assert api.patch(url,json=dict(body,status="bogus")).status_code==422
    assert api.patch(url,json=dict(body,status="confirmed")).status_code==200
    assert api.patch(url,json=dict(body,status="fixed")).status_code==409
    for rev,status in enumerate(("in_progress","fixed","verified"),1):
        res=api.patch(url,json=dict(body,status=status,revision=rev))
        assert res.status_code==200
    assert report()["summary"]["active"]==2
    current=by_title(report(),"Shared")
    assert current["status"]=="verified" and len(current["history"])==4
    with db.SessionLocal.begin() as session:
        fresh=Run(campaign_id=r.cid,status="done")
        session.add(fresh)
        session.flush()
        observation(session,fresh.id,"Shared","https://a.invalid/path?p=3",8.4)
    reopened=by_title(report(),"Shared")
    assert reopened["status"]=="reopened"
    assert reopened["history"][-1]["automatic"] is True
    assert report()["summary"]["active"]==3
    assert api.patch(url,json=dict(body,revision=4,status="fixed")).status_code==409


@pytest.mark.parametrize("score,expected,source",[
    (None,7.5,"estimated"),("bad",7.5,"estimated"),(0,0,"actual"),
    (7.5,7.5,"actual"),(-1,7.5,"estimated"),(12,7.5,"estimated"),("8.2",8.2,"actual")])
def test_provenance(score,expected,source):
    f=scoring.enrich_finding(dict(cvss=score,severity="high"))
    assert f["score_source"]==source and f["cvss"]==expected
    assert scoring.enrich_finding(f.copy())==f


def test_legacy_score_and_locations(api,reports):
    with db.SessionLocal.begin() as session:
        for path in ("one","two"):
            session.add(Finding(title="Same",run_id=reports.b,cvss=7.5,severity="high",
                                evidence=f"https://a.invalid/{path}"))
    rep=api.get(reports.url+"/report").json()
    items=[f for f in rep["findings"] if f["title"]=="Same"]
    assert len(items)==2
    assert all(f["score_source"]=="unknown" for f in items)


def test_unlimited_run_picker_and_batch_queries(api,reports):
    with db.SessionLocal.begin() as session:
        session.add_all(Run(campaign_id=reports.cid,status="done") for _ in range(55))
        for i in range(60):
            observation(session,reports.a,f"Unique {i}")
    assert len(api.get(reports.url+"/report-runs").json())==58
    queries=[]
    def count(conn,cursor,sql,*_):
        queries.append(sql)
    event.listen(db.engine,"before_cursor_execute",count)
    try:
        rep=api.get(reports.url+"/report",params={"run_id":reports.a}).json()
    finally:
        event.remove(db.engine,"before_cursor_execute",count)
    assert len(rep["findings"])==62 and len(queries)<10


def test_endpoint_edits_do_not_merge_risks(api,reports):
    r=reports
    old=api.get(r.url+"/report",params={"run_id":r.a}).json()
    assert api.patch(r.url,json={"name":"updated","endpoint":"https://new.invalid"}).is_success
    original=api.get(r.url+"/report",params={"run_id":r.a}).json()
    assert original["target"]==old["target"]
    with db.SessionLocal.begin() as session:
        fresh=Run(campaign_id=r.cid,status="done")
        session.add(fresh)
        session.flush()
        observation(session,fresh.id,"Only before")
    hist=api.get(r.url+"/report").json()
    assert len({x["risk_id"] for x in hist["findings"] if x["title"]=="Only before"})==2
    assert api.get(r.url+"/report",params={"run_id":fresh.id,"baseline_id":r.a}).status_code==400


def test_dashboard_history_and_false_positive(api,reports):
    url=reports.url+"/report"
    risk=by_title(api.get(url).json(),"Only before")
    stats=api.get("/api/dashboard").json()
    assert stats["active_findings"]==stats["findings"]==4
    data=dict(revision=0,observed_id=risk["observed_id"],status="false_positive",
              note="Review complete. Cookie: should-be-hidden")
    res=api.patch(reports.url+"/risks/"+risk["risk_id"],json=data)
    assert res.is_success and "should-be-hidden" not in res.text
    stats=api.get("/api/dashboard").json()
    assert stats["active_findings"]==3 and stats["findings"]==4
    report=api.get(url).json()
    assert report["summary"]["total"]==3 and report["summary"]["active"]==2
    assert by_title(report,"Only before")["history"][0]["actor"]==config.ADMIN_USER


def test_migrate_old_report_columns(api,reports):
    with db.engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE findings DROP COLUMN score_source")
        conn.exec_driver_sql("ALTER TABLE runs DROP COLUMN target_snapshot")
        conn.exec_driver_sql("DROP TABLE risk_events")
    db.init_db()
    db.init_db()
    history=api.get(reports.url+"/report").json()
    assert history["inferred_scope"] is True
    assert by_title(history,"Shared")["score_source"]=="unknown"
    assert all(f["status"]=="open" for f in history["findings"])
