"""Public HTTP contract recorded before the router split."""
import re

from fastapi.routing import APIRoute

from core.api import campaigns, console, dashboard, preferences, reports, runs, targets
from core.api.runtime import scheduler
from core.main import app

EXPECTED = set("""\
GET /api/campaigns
POST /api/campaigns
POST /api/campaigns/test-login
DELETE /api/campaigns/{cid}
PATCH /api/campaigns/{cid}
POST /api/campaigns/{cid}/run
GET /api/dashboard
GET /api/health
POST /api/login
GET /api/meta
GET /api/runs
GET /api/runs/{rid}
POST /api/runs/{rid}/stop
DELETE /api/settings/llm
GET /api/settings/llm
PUT /api/settings/llm
POST /api/settings/llm/test
GET /api/targets
POST /api/targets
POST /api/targets/demo
POST /api/targets/demo_host
POST /api/targets/demo_web
DELETE /api/targets/{tid}
PATCH /api/targets/{tid}
POST /api/targets/{tid}/authorize
GET /api/targets/{tid}/profile
GET /api/targets/{tid}/report
GET /api/targets/{tid}/report-runs
GET /api/targets/{tid}/report.json
GET /api/targets/{tid}/report.md
GET /api/targets/{tid}/report.sarif
PATCH /api/targets/{tid}/risks/{risk_id}
GET /api/tools/status
""".splitlines())


def test_route_assembly():
    routes = [route for route in app.routes if isinstance(route, APIRoute)
              and route.path.startswith("/api/")]
    registered = [f"{method} {r.path}" for r in routes for method in r.methods]
    assert set(registered) == EXPECTED
    assert len(registered) == len(EXPECTED)
    assert {r.endpoint.__module__ for r in routes} == {
        m.__name__ for m in (campaigns, console, dashboard, preferences, reports, runs, targets)
    }
    assert campaigns.scheduler is runs.scheduler is scheduler


def test_public_and_protected_endpoints(api):
    assert api.get("/api/meta").is_success
    api.headers.pop("Authorization")
    assert api.get("/api/health").is_success
    for entry in EXPECTED - {"GET /api/health", "POST /api/login"}:
        method, path = entry.split()
        url = re.sub(r"\{[^}]+\}", "1", path)
        assert api.request(method, url, json={}).status_code == 401, entry


def test_console_entry_and_module_tree(api):
    index = api.get("/").text
    assert api.get("/client-side-route").text == index
    assert api.get("/api/not-a-route").status_code == 404
    assert index.count('type="module"') == 1
    assert 'type="module" src="/static/app.js' in index
    seen = set()

    def visit(name, stack):
        assert name not in stack, stack + [name]
        if name in seen:
            return
        response = api.get("/static/" + name)
        assert response.status_code == 200
        assert "javascript" in response.headers["content-type"]
        seen.add(name)
        for dep in re.findall(r'from "\./([\w-]+\.js)"', response.text):
            visit(dep, stack + [name])

    visit("app.js", [])
    assert {"runs.js", "navigation.js", "settings.js", "reports.js", "monitor.js"} <= seen
