"""The action-tier ceiling must cover the in-process web/API probes too — they
previously bypassed it — and unclassified capabilities must fail safe."""
from core import policy, operator


# ----------------------------------------------- classification
def test_unlisted_tool_fails_safe_to_exploit():
    assert policy.tool_tier("some-brand-new-tool") == "exploit"


def test_known_tool_tiers_unchanged():
    assert policy.tool_tier("nmap") == "active"
    assert policy.tool_tier("subfinder") == "passive"
    assert policy.tool_tier("sqlmap") == "exploit"


def test_new_web_tools_registered():
    assert policy.tool_tier("trivy") == "active"
    assert policy.tool_tier("xsstrike") == "exploit"
    assert policy.tool_tier("sstimap") == "exploit"


def test_probe_tier_exploit_default_and_downgrades():
    assert policy.probe_tier("sql_injection") == "exploit"
    assert policy.probe_tier("ssrf") == "exploit"
    assert policy.probe_tier("auth_failures") == "exploit"
    assert policy.probe_tier("security_misconfiguration") == "active"
    assert policy.probe_tier("cors_misconfig") == "active"
    assert policy.probe_tier("brand_new_probe") == "exploit"      # fail-safe


def test_allowed_rank():
    assert policy.allowed("active", "exploit")
    assert not policy.allowed("exploit", "active")
    assert policy.allowed("passive", "passive")
    assert not policy.allowed("active", "passive")


# ----------------------------------------------- in-process web probes
def test_web_probes_all_gated_under_passive_without_network(monkeypatch):
    # With every probe gated, no socket must be opened: make access.client raise.
    def _boom(*a, **k):
        raise AssertionError("opened a connection while every probe was policy-gated")
    monkeypatch.setattr(operator.access, "client", _boom)
    tok = policy.current_tier.set("passive")
    try:
        out = operator._web_probe_attempts("http://127.0.0.1:1/", "en")
    finally:
        policy.current_tier.reset(tok)
    assert out, "the gated probes should still be reported"
    assert all(not a.success for a in out)
    assert all("policy-gated" in a.rationale for a in out)
    assert all("No findings" not in a.rationale for a in out)


def test_web_probe_gating_matches_tier_decision():
    # Under an 'active' ceiling, exactly the exploit-tier probes are withheld.
    web = [p for p in operator.all_probes() if getattr(p, "category", "") == "web"]
    gated = {p.id for p in web if not policy.allowed(policy.probe_tier(p.id), "active")}
    assert {"sql_injection", "ssrf", "command_injection", "ssti"} <= gated
    assert gated.isdisjoint({"security_misconfiguration", "cors_misconfig",
                             "vulnerable_components", "open_redirect"})


# ----------------------------------------------- api_scan dispatch gate
def test_api_scan_gated_under_passive():
    tok = policy.current_tier.set("passive")
    try:
        out, hits = operator._run_module("api_scan", "http://127.0.0.1:1/", "h", False, "")
    finally:
        policy.current_tier.reset(tok)
    assert hits == 0 and len(out) == 1
    assert not out[0].success and "policy-gated" in out[0].rationale


# ----------------------------------------------- gated TOOL result honesty
def test_gated_tool_result_is_labelled_gated_not_clean():
    res = {"tool": "sqlmap", "available": True, "command": "sqlmap (policy-gated)",
           "stdout": "", "findings": [], "duration_ms": 0, "gated": True}
    a = operator._attempt_from_tool("vuln_sqlmap", "exploit", res, "en")
    assert not a.success
    assert "policy-gated" in a.rationale and "No findings" not in a.rationale
