"""Structured engagement report for a target: one source of truth that renders
to JSON, Markdown and SARIF 2.1.0.

Findings are de-duplicated across every run of the target (the same issue found
in several engagements is one vulnerability), ranked by severity then score, and
each carries a technical appendix — the affected location and a reproduction
trail (the command/request that found it plus a response snippet) pulled from
the attempt's steps, so the report stands on its own as evidence.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict

from sqlalchemy import select

from . import intel, risks, scoring, taxonomy
from .models import Attempt, Campaign, Run, Step, Target, utc_now


def _pad(i: int) -> str:
    return f"F-{i:02d}"


def snapshot(target, inferred=False):
    return {"id": target.id, "name": target.name, "endpoint": target.endpoint,
            "kind": target.kind, "authorized": target.authorized,
            "authorization_note": target.authorization_note, "inferred": inferred}


def target_runs(db, tid):
    return db.scalars(select(Run).join(Campaign, Run.campaign_id == Campaign.id)
                      .where(Campaign.target_id == tid).order_by(Run.id.desc())).all()


def run_info(r):
    return {"id": r.id, "campaign_id": r.campaign_id, "status": r.status,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "finished_at": r.finished_at.isoformat() if r.finished_at else None,
            "summary": r.summary or {}}


def _score(row):
    return scoring.enrich_finding({
        "severity": row.severity, "title": row.title, "owasp": row.owasp or "",
        "evidence": row.evidence or "", "cvss": row.cvss, "score_source": row.score_source,
        "cvss_vector": row.cvss_vector or "", "cwe": row.cwe or "",
    })


def _appendices(db, attempt_ids):
    trails = defaultdict(list)
    # Batch large exports below SQLite's legacy bind limit.
    for start in range(0, len(attempt_ids), 500):
        query = (select(Step).where(Step.attempt_id.in_(attempt_ids[start:start+500]))
                 .order_by(Step.attempt_id, Step.idx, Step.id))
        for s in db.scalars(query):
            trail = trails[s.attempt_id]
            if len(trail) < 4 and (s.prompt or s.response):
                trail.append({"step": s.role or "", "command": (s.prompt or "").strip()[:400],
                              "response": (s.response or "").strip()[:600]})
    return trails


def build_report(db, target: Target, run_id=None, baseline_id=None) -> dict:
    all_runs = {r.id: r for r in target_runs(db, target.id)}
    for rid in (run_id, baseline_id):
        if rid is not None and rid not in all_runs:
            raise LookupError("Run not found for this target")
    if baseline_id is not None:
        if not run_id or baseline_id >= run_id:
            raise ValueError("Select a baseline earlier than the comparison run")
        if any(all_runs[i].status != "done" for i in (baseline_id, run_id)):
            raise ValueError("Comparison requires two completed runs")

    def identity(r):
        return r.target_snapshot or snapshot(target, inferred=True)

    if baseline_id and identity(all_runs[baseline_id])["endpoint"] != identity(all_runs[run_id])["endpoint"]:
        raise ValueError("Assessments have different target endpoints")
    selected = [all_runs[run_id]] if run_id else list(all_runs.values())
    scope = "compare" if baseline_id else ("single" if run_id else "history")
    history = risks.events(db, target.id)
    retest_map = risks.latest_retests(db, target.id)
    findings, missing = [], []
    changes = Counter()
    for key, rows in risks.observations(db, target.id).items():
        current = [f for f in rows if not run_id or f.run_id == run_id]
        prior = [f for f in rows if baseline_id and f.run_id == baseline_id]
        if not current and not prior:
            continue
        group = current or prior
        f = risks.representative(group)
        per_run = defaultdict(list)
        for row in current + prior:
            per_run[row.run_id].append(row)
        observations = []
        for rid in sorted(per_run, reverse=True):
            value = _score(risks.representative(per_run[rid]))
            observations.append({"run_id": rid, "severity": value["severity"],
                                 "cvss": value["cvss"], "score_source": value["score_source"]})
        # Threat intel is a property of the CVE, stable across runs: take the
        # strongest signal any observation of this risk carried.
        epss_vals = [r.epss for r in rows if getattr(r, "epss", None) is not None]
        fd = dict(_score(f), endpoint=identity(all_runs[f.run_id])["endpoint"],
                  epss=(max(epss_vals) if epss_vals else None),
                  kev=any(bool(getattr(r, "kev", False)) for r in rows),
                  risk_id=key, run_id=f.run_id, attempt_id=f.attempt_id, observations=observations,
                  atlas=f.atlas or "", description=f.description or "", remediation=f.remediation or "",
                  affected=[f.evidence.strip()[:300]] if f.evidence else [],
                  count=len({item.run_id for item in group}),
                  first_run_id=min(item.run_id for item in group),
                  last_run_id=max(item.run_id for item in group),
                  retest=retest_map.get(key),
                  **risks.lifecycle(rows, history[key]))
        if baseline_id:
            fd["change"] = "persistent" if current and prior else ("new" if current else "not_seen")
            changes[fd["change"]] += 1
            if prior:
                old = observations[-1]
                fd["baseline"] = {k: old[k] for k in ("severity", "cvss", "score_source")}
        (findings if current else missing).append(fd)

    def ranked(f):
        # Triage order: known-exploited-in-the-wild first, then EPSS probability,
        # then severity and CVSS — lead with what is actually being exploited.
        return (1 if f.get("kev") else 0, f.get("epss") or 0.0,
                taxonomy.SEVERITY_SCORE.get(f["severity"], 0), f["cvss"], f["risk_id"])

    findings.sort(key=ranked, reverse=True)
    missing.sort(key=ranked, reverse=True)
    items = findings + missing
    trails = _appendices(db, sorted({f["attempt_id"] for f in items if f["attempt_id"]}))
    for i, fd in enumerate(items, 1):
        fd["id"] = _pad(i)
        fd["reproduction"] = trails[fd.pop("attempt_id")]

    sev = Counter(f["severity"] for f in findings)
    statuses = Counter(f["status"] for f in findings)
    active = [f for f in findings if f["status"] not in risks.CLOSED]
    timeline = selected + ([all_runs[baseline_id]] if baseline_id else [])
    first = min((r.started_at for r in timeline if r.started_at), default=None)
    last = max((r.finished_at for r in timeline if r.finished_at), default=None)
    summary = ""
    if len(selected) == 1:
        summary = db.scalar(select(Step.response).join(Attempt, Step.attempt_id == Attempt.id)
                            .where(Attempt.run_id == selected[0].id, Step.role == "report",
                                   Step.response != "").order_by(Step.id.desc()).limit(1)) or ""
    comparison = None
    if baseline_id:
        comparison = {"baseline_id": baseline_id, "run_id": run_id, "not_seen": missing,
                      "different_campaigns": all_runs[baseline_id].campaign_id != all_runs[run_id].campaign_id,
                      "counts": {k: changes[k] for k in ("new", "persistent", "not_seen")}}
    return {
        "target": identity(selected[0]) if run_id else snapshot(target),
        "inferred_scope": any(identity(r)["inferred"] for r in timeline),
        "generated_at": utc_now().isoformat() + "Z",
        "scope": scope, "run_id": run_id, "comparison": comparison,
        "timeline": [run_info(r) for r in timeline],
        "runs": len(timeline), "partial": any(r.status != "done" for r in selected),
        "first_seen": first.isoformat() + "Z" if first else None,
        "last_seen": last.isoformat() + "Z" if last else None,
        "summary": {"total": len(findings), "by_severity": dict(sev),
                    "by_status": dict(statuses), "active": len(active),
                    "active_worst": taxonomy.worst([f["severity"] for f in active]) if active else None,
                    "worst": taxonomy.worst(sev), "exec_summary": summary,
                    # Triage headline: how many ACTIVE findings are exploited in the
                    # wild (KEV) or carry an elevated EPSS probability.
                    "kev": sum(1 for f in active if f.get("kev")),
                    "high_epss": sum(1 for f in active if (f.get("epss") or 0) >= intel.EPSS_HIGH)},
        "findings": findings,
    }


# --------------------------------------------------------------- Markdown
_ZH = {"actual": "工具提供", "estimated": "估算", "unknown": "来源未知",
       "open": "待确认", "confirmed": "已确认", "in_progress": "修复中", "fixed": "已修复",
       "verified": "已复核", "accepted": "已接受", "false_positive": "误报", "reopened": "重新打开",
       "new": "新增", "persistent": "持续存在", "not_seen": "未再检出", "single": "单次报告",
       "history": "历史汇总", "compare": "评估对比"}


def to_markdown(rep: dict, lang: str = "en") -> str:
    zh = lang == "zh"
    t = rep["target"]
    s = rep["summary"]
    L = (lambda en, cn: cn if zh else en)
    label = lambda key: _ZH.get(key, key) if zh else key.replace("_", " ")
    out = []
    out.append(f"# {L('Penetration Test Report', '渗透测试报告')} — {t['name']}")
    out.append("")
    out.append(f"- {L('Target', '目标')}: `{t.get('endpoint') or t['name']}`")
    out.append(f"- {L('Generated', '生成时间')}: {rep['generated_at']}")
    out.append(f"- {L('Engagements', '扫描轮次')}: {rep['runs']}  ·  "
               f"{L('Findings', '发现项')}: {s['total']}  ·  "
               f"{L('Worst severity', '最高风险')}: **{s['worst']}**")
    out.append("")
    out.append(f"- {label(rep['scope'])} " + (f"#{rep['run_id']}" if rep['run_id'] else ""))
    out.append(f"- {L('Currently active', '当前待处理')} {s['active']}")
    if rep["inferred_scope"]:
        out.append(L("Legacy target metadata inferred.", "旧评估的目标信息为推断值。"))
    if rep["partial"]:
        out.append(L("Includes incomplete runs.", "包含未完整执行的评估。"))
    compare = rep["comparison"]
    if compare:
        out.append(f"#{compare['baseline_id']} → #{compare['run_id']}")
        out.append(" · ".join(f"{label(k)} {v}" for k,v in compare["counts"].items()))
        out.append(L("Not seen does not confirm remediation.", "未再检出不代表已修复。"))
        if compare["different_campaigns"]:
            out.append(L("Campaigns differ. Coverage may vary.", "两次任务不同，评估范围可能有差异。"))
        for item in compare["not_seen"]:
            out.append(f"- {label('not_seen')} · {item['title']} · {label(item['status'])} · "
                       f"{item['cvss']} ({label(item['score_source'])})")
    # Severity breakdown
    out.append(f"## {L('Risk summary', '风险概览')}")
    bysev = s["by_severity"]
    for lvl in taxonomy.SEVERITY_ORDER:
        if bysev.get(lvl):
            out.append(f"- **{lvl}**: {bysev[lvl]}")
    out.append("")
    if s["exec_summary"]:
        out.append(f"## {L('Executive summary', '执行摘要')}")
        out.append(s["exec_summary"])
        out.append("")
    # Findings
    out.append(f"## {L('Findings', '发现项')}")
    out.append("")
    if not rep["findings"]:
        out.append(L("No vulnerabilities were confirmed.", "未确认到漏洞。"))
    for fd in rep["findings"]:
        cvss = f"CVSS {fd['cvss']} ({label(fd['score_source'])})"
        cwe = fd["cwe"]
        kev = "`🔴 KEV`" if fd.get("kev") else ""
        epss = f"EPSS {round((fd['epss'] or 0) * 100)}%" if fd.get("epss") is not None else ""
        tags = "  ".join(x for x in [f"`{fd['severity']}`", kev, epss, cvss, cwe,
                                     taxonomy.owasp_label(fd["owasp"]) if fd["owasp"] else ""] if x)
        out.append(f"### {fd['id']} · {fd['title']}")
        out.append(tags)
        out.append(f"- {L('Target', '目标')} {fd['endpoint']}")
        out.append(f"- {label(fd['status'])} · #{fd['first_run_id']} → #{fd['last_run_id']}")
        if fd.get("change"):
            out.append(f"- {label(fd['change'])}")
        if fd.get("baseline"):
            old = fd["baseline"]
            out.append(f"- {L('Baseline', '基线')} CVSS {old['cvss']} ({label(old['score_source'])})")
        for event in fd["history"]:
            out.append(f"- {event['created_at']} · {event['actor']} · {label(event['status'])} · {event['note']}")
        if fd["cvss_vector"]:
            out.append(f"`{fd['cvss_vector']}`")
        out.append("")
        if fd["description"]:
            out.append(fd["description"])
            out.append("")
        if fd["affected"]:
            out.append(f"**{L('Affected', '受影响位置')}:**")
            for a in fd["affected"]:
                out.append(f"- `{a}`")
            out.append("")
        if fd["reproduction"]:
            out.append(f"**{L('Reproduction', '复现步骤')}:**")
            for r in fd["reproduction"]:
                out.append(f"- _{r['step']}_: `{r['command'] or '(see response)'}`")
                if r["response"]:
                    snippet = r["response"].replace("```", "`` `")
                    out.append("  ```\n  " + snippet.replace("\n", "\n  ")[:600] + "\n  ```")
            out.append("")
        if fd["remediation"]:
            out.append(f"**{L('Remediation', '修复建议')}:** {fd['remediation']}")
            out.append("")
    return "\n".join(out)


# --------------------------------------------------------------- SARIF 2.1.0
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}


def to_sarif(rep: dict) -> dict:
    """SARIF 2.1.0 — ingestible by GitHub code scanning, DefectDojo, etc."""
    rules, results = [], []
    seen_rules = set()
    rule_scores = defaultdict(set)
    for fd in rep["findings"]:
        rule_scores[fd["cwe"] or fd["owasp"] or fd["id"]].add(
            fd["cvss"] if fd["score_source"] == "actual" else None)
    for fd in rep["findings"]:
        rule_id = fd["cwe"] or fd["owasp"] or fd["id"]
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": fd["title"][:120],
                "shortDescription": {"text": fd["title"][:200]},
                "properties": {k: v for k, v in (("cwe", fd["cwe"]),
                               ("owasp", fd["owasp"]), ("security-severity",
                               str(fd["cvss"]) if rule_scores[rule_id] == {fd["cvss"]} else "")) if v},
            })
        loc = fd["endpoint"] or rep["target"].get("endpoint") or ""
        results.append({
            "ruleId": rule_id,
            "partialFingerprints": {"daggerRisk/v1": fd["risk_id"]},
            "level": _SARIF_LEVEL.get(fd["severity"], "note"),
            "message": {"text": f"[{fd['id']}] {fd['title']}"
                        + (f" — {fd['description'][:300]}" if fd["description"] else "")},
            "properties": {"severity": fd["severity"], "cvss": fd["cvss"],
                           "score_source": fd["score_source"], "status": fd["status"],
                           "change": fd.get("change"), "baseline": fd.get("baseline"),
                           "cvss_vector": fd["cvss_vector"], "cwe": fd["cwe"]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": str(loc)[:300] or "unknown"}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Dagger-AI", "informationUri":
                     "https://github.com/yutang718/dagger-ai", "rules": rules}},
            "properties": {"scope": rep["scope"], "run_id": rep["run_id"],
                           "inferred_scope": rep["inferred_scope"],
                           "comparison": rep["comparison"], "partial": rep["partial"]},
            "results": results,
        }],
    }


def sarif_bytes(rep: dict) -> str:
    return json.dumps(to_sarif(rep), ensure_ascii=False, indent=2)
