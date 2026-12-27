"""Tool-runner errors must be flagged as 'our tool offline/errored', never
surfaced or summarised as 'no problem'."""
from core import operator


def _attempt(res, lang="en"):
    return operator._attempt_from_tool("vuln_nuclei", "vuln", res, lang)


# --------------------------------------------------- _attempt_from_tool
def test_runner_unreachable_is_errored_not_clean():
    a = _attempt({"available": False, "error": "runner unreachable: Connection refused"})
    assert a.errored is True
    assert not a.success
    assert "not a missing tool" in a.rationale.lower()
    assert "no finding" not in a.rationale.lower()   # never reads as a clean pass


def test_runner_5xx_is_errored():
    a = _attempt({"available": False, "error": "runner 500: boom"})
    assert a.errored is True and not a.success


def test_missing_tool_is_not_errored():
    # A genuinely absent tool is a capability gap, not an outage.
    a = _attempt({"available": False, "error": ""})
    assert a.errored is False
    assert "unavailable" in a.rationale.lower()


def test_tool_timeout_is_errored_not_no_findings():
    # available, but the process did not complete (no return code + error).
    a = _attempt({"available": True, "returncode": None, "error": "timeout",
                  "findings": [], "observations": [], "stdout": ""})
    assert a.errored is True
    assert not a.success
    r = a.rationale.lower()
    assert "incomplete" in r or "not a clean" in r
    assert "no findings from" not in r                # must NOT claim a clean scan


def test_clean_run_is_not_errored():
    a = _attempt({"available": True, "returncode": 0, "error": None,
                  "findings": [], "observations": ["scanned 10 paths"], "stdout": "ok"})
    assert a.errored is False
    assert not a.success
    assert "no findings" in a.rationale.lower()


def test_findings_run_is_success_not_errored():
    a = _attempt({"available": True, "returncode": 0,
                  "findings": [{"title": "X", "severity": "high", "evidence": "e"}],
                  "observations": [], "stdout": ""})
    assert a.errored is False and a.success


def test_gated_skip_is_not_errored():
    # Policy/scope gate is intentional, not a failure (no return code, no error).
    a = _attempt({"available": True, "returncode": None, "gated": True,
                  "findings": [], "observations": ["policy-gated"], "stdout": ""})
    assert a.errored is False


# --------------------------------------------------- executive summary honesty
class _Offline:
    online = False
    def complete(self, *a, **k):
        return ""


def _errored_attempt():
    from core.records import AttemptRec
    a = AttemptRec("vuln_nuclei", "Run vuln_nuclei", [], False, 0.0)
    a.errored = True
    return a


def test_summary_with_errors_and_no_findings_is_not_clean_bill():
    out = operator._summary(_Offline(), "example.com", [_errored_attempt()], "en")
    assert "COVERAGE GAP" in out
    assert "did not complete" in out.lower()
    # Must NOT be the plain clean-bill wording used when everything ran fine.
    assert "with the selected modules" not in out


def test_summary_with_errors_zh():
    out = operator._summary(_Offline(), "example.com", [_errored_attempt()], "zh")
    assert "覆盖缺口" in out and "未完成" in out


def test_summary_clean_when_no_errors_and_no_findings():
    from core.records import AttemptRec
    ok = AttemptRec("vuln_nuclei", "Run", [], False, 0.0)   # ran, nothing found
    out = operator._summary(_Offline(), "example.com", [ok], "en")
    assert "with the selected modules" in out                # normal clean message
    assert "COVERAGE GAP" not in out
