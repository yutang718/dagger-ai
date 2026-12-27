import { esc, S, riskText, main, t, fmtDate, statusLabel, $, mdToHtml, sevLabel, cvssChip, toast } from "./shared.js";
import { reportState, openReport } from "./navigation.js";
import { api } from "./api.js";
import { runsTable, bindRunRows } from "./runs.js";
import { downloadReport, printReport } from "./exports.js";
import { openDrawer, closeDrawer } from "./drawer.js";

/* Report workspace. The API owns scope, matching and current risk decisions. */

const riskStatuses = ["open","confirmed","in_progress","fixed","verified","reopened","accepted","false_positive"];

const reportOption = (value,label,selected) =>
  `<option value="${esc(value)}" ${selected===value?"selected":""}>${esc(label)}</option>`;

/* Threat-intel chips — the core triage signal: exploited-in-the-wild (CISA KEV)
   and EPSS exploitation probability. */
const kevBadge = f => f.kev ? `<span class="badge kev" title="CISA KEV">KEV</span>` : "";
const epssChip = f => (f.epss!=null)
  ? `<span class="epss" title="EPSS — ${riskText("epssHint")}">EPSS ${(f.epss*100).toFixed(f.epss<0.1?1:0)}%</span>` : "";



function reportQuery(){
  const {mode,run,base}=reportState;
  const q = new URLSearchParams();
  if(mode!=="history") q.set("run_id",run);
  if(mode==="compare") q.set("baseline_id",base);
  return q.toString();
}

async function viewReports(){
  const s=reportState, version=++s.version;
  const stale=()=>version!==s.version || S.view!=="reports";
  const R=riskText;
  main().innerHTML=`<h1>${t("nav.reports")}</h1><div class="panel">…</div>`;
  try{
    const targets=await api("/targets");
    if(stale()) return;
    if(!targets.length){
      main().innerHTML=`<h1>${t("nav.reports")}</h1><div class="panel empty">${R("noTarget")}</div>`;
      return;
    }
    if(!targets.some(x=>x.id===s.tid)) s.tid=targets[0].id;
    const runs=await api(`/targets/${s.tid}/report-runs`);
    if(stale()) return;
    const done=runs.filter(r=>r.status==="done");
    const compare=s.mode==="compare";
    const oldest=new Map();
    for(const run of done) oldest.set(run.endpoint,run.id);
    const choices=compare?done.filter(r=>r.id!==oldest.get(r.endpoint)):runs;
    if(!choices.some(r=>r.id===s.run)) s.run=choices[0]?.id||0;
    const endpoint=choices.find(r=>r.id===s.run)?.endpoint;
    const previous=done.filter(r=>r.id<s.run && r.endpoint===endpoint);
    if(!previous.some(r=>r.id===s.base)) s.base=previous[0]?.id||0;
    const options=(list,value)=>list.map(r=>reportOption(r.id,
      `#${r.id} · ${fmtDate(r.started_at)} · ${statusLabel(r.status)}`,value)).join("");
    main().innerHTML=`<div class="spread"><h1>${t("nav.reports")}</h1></div>
      <div class="panel report-controls">
        <label class="rt-target">${t("col.target")}<select id="report-target" aria-label="${t("col.target")}">${targets.map(x=>reportOption(x.id,x.name,s.tid)).join("")}</select></label>
        <div class="report-tabs">${["history","single","compare"].map(k=>
          `<button class="sm ${s.mode===k?"":"ghost"}" aria-pressed="${s.mode===k}" data-mode="${k}">${R(k)}</button>`).join("")}</div>
        ${compare&&previous.length?`<label>${R("baseline")}<select id="report-base">${options(previous,s.base)}</select></label>`:""}
        ${s.mode!=="history"&&choices.length?`<label>${R("current")}<select id="report-run">${options(choices,s.run)}</select></label>`:""}
      </div><div id="report-content" aria-live="polite"></div>`;
    const reload=change=>{Object.assign(s,change); return viewReports();};
    $("#report-target").onchange=e=>reload({tid:+e.target.value,run:0,base:0});
    main().querySelectorAll("[data-mode]").forEach(b=>b.onclick=()=>reload({mode:b.dataset.mode}));
    if($("#report-run")) $("#report-run").onchange=e=>reload({run:+e.target.value,base:0});
    if($("#report-base")) $("#report-base").onchange=e=>reload({base:+e.target.value});
    if(!runs.length || (compare && !previous.length)){
      $("#report-content").innerHTML=`<div class="empty panel">${R(compare?"needTwo":"noRuns")}</div>`;
      return;
    }
    const query=reportQuery();
    const rep=await api(`/targets/${s.tid}/report?${query}`);
    if(!stale()) renderReport(rep,query);
  }catch(e){
    if(!stale()) ( $("#report-content") || main() ).textContent=e.message;
  }
}

function renderReport(rep,query){
  const R=riskText, c=rep.comparison, summary=rep.summary;
  const all=[...rep.findings,...(c?.not_seen||[])];
  const metrics=c?[["total",summary.total],...Object.entries(c.counts)]:
    [["total",summary.total],["active",summary.active],["fixed",summary.by_status.fixed||0],["verified",summary.by_status.verified||0]];
  const filter=(id,keys,first)=>`<select aria-label="${R(first)}" id="${id}">${reportOption("",R(first),"")}
    ${keys.map(k=>reportOption(k,R(k))).join("")}</select>`;
  const kevN=summary.kev||0, hiEpss=summary.high_epss||0;
  const triageBar = (kevN||hiEpss)?`<div class="triage-bar">
      ${kevN?`<span class="badge kev">🔴 ${R("kevExploited")} ×${kevN}</span>`:""}
      ${hiEpss?`<span class="badge epss-hi">⚠ ${R("highEpss")} ×${hiEpss}</span>`:""}
      <span class="no">${R("triageHint")}</span></div>`:"";
  $("#report-content").innerHTML=`
    <div class="report-metrics">${metrics.map(([key,value])=>`<div class="panel"><span>${R(key)}</span><b>${value}</b></div>`).join("")}</div>
    ${triageBar}
    ${rep.inferred_scope?`<p class="note">${R("inferred")}</p>`:""}
    ${rep.partial?`<p class="warn">${R("partial")}</p>`:""}
    ${c?`<p class="note">#${c.baseline_id} → #${c.run_id} · ${R("caution")} ${c.different_campaigns?R("different"):""}</p>`:""}
    <div class="panel report-list">
      <div class="spread"><h2>${t("report.findings")}</h2><div class="row">
        ${["md","json","sarif"].map(k=>`<button class="ghost sm" data-format="${k}">${k==="md"?"Markdown":k.toUpperCase()}</button>`).join("")}
        <button class="sm" id="report-print">${t("report.print")}</button></div></div>
      <p class="no">${R("stateHint")}</p>
      <div class="report-controls">
        <input id="risk-search" type="search" placeholder="${R("search")}" aria-label="${R("search")}">
        ${filter("risk-state",riskStatuses,"allStates")}
        ${c?filter("risk-change",Object.keys(c.counts),"allChanges"):""}
        ${filter("risk-score",["actual","estimated","unknown"],"allScores")}
      </div>
      <div id="risk-rows" class="scrollbox"></div></div>
      ${summary.exec_summary?`<details class="panel"><summary>${t("report.summary")}</summary>${mdToHtml(summary.exec_summary)}</details>`:""}
      <div class="panel"><h2>${t("report.timeline")}</h2><div class="scrollbox">${runsTable(rep.timeline,()=>rep.target.name)}</div></div>`;
  bindRunRows();
  main().querySelectorAll("[data-format]").forEach(b=>b.onclick=()=>downloadReport(rep.target.id,b.dataset.format,query));
  $("#report-print").onclick=()=>printReport(rep);
  function paint(){
    const search=$("#risk-search").value.trim().toLowerCase();
    const state=$("#risk-state").value, change=$("#risk-change")?.value, score=$("#risk-score").value;
    const rows=all.filter(f=>(!state||f.status===state)&&(!score||f.score_source===score)&&
      (!change||change===f.change)&&[f.title,f.cwe,f.owasp,f.risk_id].join(" ").toLowerCase().includes(search));
    $("#risk-rows").innerHTML=rows.length?`<table><thead><tr>
      <th>${t("report.findings")}</th><th>${R("score")}</th>${c?`<th>${R("change")}</th>`:""}
      <th>${R("state")}</th><th>${R("observed")}</th></tr></thead>
      <tbody>${rows.map((f,i)=>`<tr class="rowlink sev-row-${esc(f.severity)}" data-risk="${i}">
        <td><button class="risk-link">${esc(f.title)}</button><div class="risk-sub"><span class="badge sev-${esc(f.severity)}">${esc(sevLabel(f.severity))}</span>${f.kev?" "+kevBadge(f):""} · ${esc(f.cwe||f.owasp||f.id)}</div></td>
        <td>${f.baseline&&f.change==="persistent"?cvssChip(f.baseline)+" → ":""}${cvssChip(f)}${epssChip(f)}</td>
        ${c?`<td><span class="risk-change ${f.change}">${R(f.change)}</span></td>`:""}
        <td><span class="tag">${R(f.status)}</span></td>
        <td class="mono">#${f.first_run_id}${f.count>1?" → #"+f.last_run_id+" (×"+f.count+")":""}</td>
      </tr>`).join("")}</tbody></table>`:`<div class="empty">${R("empty")}</div>`;
    main().querySelectorAll("[data-risk]").forEach(row=>row.onclick=()=>riskDrawer(rep,rows[+row.dataset.risk]));
  }
  main().querySelectorAll("#report-content input,#report-content select").forEach(el=>el.oninput=paint);
  paint();
}

function retestHtml(rt){
  if(!rt) return "";
  const cls={reproducible:"sev-high",not_reproduced:"sev-low",cannot_confirm:"sev-info"}[rt.outcome]||"sev-info";
  return `<div class="risk-entry"><span class="badge ${cls}">${riskText("rt_"+rt.outcome)}</span>${
    rt.module?` · <span class="mono">${esc(rt.module)}</span>`:""} · ${esc(new Date(rt.created_at).toLocaleString())}
    ${rt.detail?`<p>${esc(rt.detail)}</p>`:""}${rt.evidence?`<pre class="evidence">${esc(rt.evidence)}</pre>`:""}</div>`;
}

function riskDrawer(rep,f){
  const R=riskText;
  openDrawer(`<button class="close-x ghost" data-close-drawer>×</button>
    <h2>${esc(f.title)}</h2><div class="row">${kevBadge(f)}${epssChip(f)}${cvssChip(f)} ${esc(sevLabel(f.severity))} · #${f.run_id} · ${R(f.status)}</div>
    <p class="no mono">${esc(f.endpoint)} · ${esc(f.risk_id.slice(0,16))}</p>
    ${f.description?`<p>${esc(f.description)}</p>`:""}
    <form id="risk-edit">
      <label>${R("state")}<select name="status">${riskStatuses.filter(k=>k!=="verified"||["fixed","verified"].includes(f.status))
      .map(k=>reportOption(k,R(k),f.status)).join("")}</select></label>
      <label>${R("note")}<textarea name="note" rows="3" maxlength="2000" placeholder="${R("noteHint")}"></textarea></label>
      <p class="no">${R("stateHint")}</p>
      <button type="submit">${R("save")}</button> <span role="alert" class="err"></span>
    </form>
    <div class="retest-box">
      <button class="ghost sm" id="retest-btn">${R("retest")}</button>
      <span class="no" style="font-size:12px">${R("retestHint")}</span>
      <div id="retest-out">${retestHtml(f.retest)}</div>
    </div>
    <h3>${R("observed")}</h3>
    <div class="scrollbox">${(f.observations||[]).map(item=>`<div class="risk-observation">
      <button class="ghost sm" data-observation="${item.run_id}">#${item.run_id}</button>
      ${esc(sevLabel(item.severity))} ${cvssChip(item)}</div>`).join("")}</div>
    <h3>${R("log")}</h3>
    ${f.history.slice().reverse().map(e=>`<div class="risk-entry"><b>${R(e.status)}</b> · ${esc(e.actor)} · ${esc(new Date(e.created_at).toLocaleString())}
      <p>${esc(e.note)}</p></div>`).join("")||`<p class="no">${R("noLog")}</p>`}
    ${f.evidence?`<h3>${t("finding.evidence")}</h3><pre class="evidence">${esc(f.evidence)}</pre>`:""}
    ${f.remediation?`<h3>${t("finding.remediation")}</h3><p>${esc(f.remediation)}</p>`:""}`);
  $("#drawer-body").querySelectorAll("[data-observation]").forEach(button=>{
    button.onclick=()=>openReport(rep.target.id,button.dataset.observation);
  });
  const rbtn=$("#retest-btn");
  if(rbtn) rbtn.onclick=async()=>{
    rbtn.disabled=true; const label=rbtn.textContent; rbtn.textContent=riskText("retesting");
    try{
      const v=await api(`/targets/${rep.target.id}/risks/${f.risk_id}/retest`,{method:"POST"});
      const out=$("#retest-out"); if(out) out.innerHTML=retestHtml(v);
      f.retest=v;
    }catch(error){ toast(error.message||"retest failed"); }
    finally{ rbtn.disabled=false; rbtn.textContent=label; }
  };
  const form=$("#risk-edit");
  const required=()=>{ form.elements.note.required=["fixed","verified","accepted","false_positive"].includes(form.elements.status.value); };
  form.elements.status.onchange=required;
  required();
  form.onsubmit=async e=>{
    e.preventDefault();
    const button=form.querySelector("button");
    button.disabled=true;
    try{
      await api(`/targets/${rep.target.id}/risks/${f.risk_id}`,{method:"PATCH",body:JSON.stringify({
        revision:f.revision,observed_id:f.observed_id,status:form.elements.status.value,note:form.elements.note.value.trim()
      })});
      if($("#risk-edit")===form && S.view==="reports"){ closeDrawer(); toast(R("saved")); await viewReports(); }
    }catch(error){
      button.disabled=false;
      form.querySelector("[role=alert]").textContent=error.status===409?R("conflict"):error.message;
    }
  };
}

export { viewReports };
