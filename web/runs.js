import { api, cancelPolling } from "./api.js";
import { main, t, esc, statusLabel, sevLabel, fmtDate, S, riskText, $, toast, phaseLabel, mdToHtml, sevScore, cvssChip, cweChip } from "./shared.js";
import { pollRun, isLiveRun } from "./polling.js";
import { usageInline, timingInline } from "./usage.js";
import { openReport, show } from "./navigation.js";
import { techLabel, openAttempt, openFinding, aiBadge, kindBadge, resultLabel } from "./details.js";

/* ---------- runs ---------- */
async function viewRuns(){
  const [rs, cs, ts] = await Promise.all([api("/runs"), api("/campaigns"), api("/targets")]);
  const cmap = Object.fromEntries(cs.map(c=>[c.id,c])), tmap = Object.fromEntries(ts.map(x=>[x.id,x]));
  const tgtName = r => { const c = cmap[r.campaign_id]; const tg = c && tmap[c.target_id]; return tg ? tg.name : "—"; };
  main().innerHTML = `<h1>${t("runs.title")}</h1><p class="lead">${t("runs.lead")}</p>
    <div class="panel">${runsTable(rs, tgtName)}</div>`;
  bindRunRows();
}
function runsTable(rs, tgtName){
  if(!rs||!rs.length) return `<div class="empty">${t("runs.empty")}</div>`;
  const tn = tgtName || (()=>"—");
  return `<table><thead><tr><th>${t("col.run")}</th><th>${t("col.target")}</th><th>${t("col.status")}</th><th>${t("col.attempts")}</th>
    <th>${t("col.successes")}</th><th>${t("col.worst")}</th><th>${t("col.tokens")}</th><th>${t("col.cost")}</th>
    <th>${t("col.started")}</th></tr></thead><tbody>
    ${rs.map(r=>{const s=r.summary||{};const u=s.usage||{};return `<tr data-run="${r.id}" class="rowlink">
      <td><b>#${r.id}</b></td>
      <td>${esc(tn(r))}</td>
      <td><span class="status ${r.status}">${r.status==="running"?'<span class="spin"></span> ':''}${statusLabel(r.status)}</span></td>
      <td class="num">${s.attempts??"—"}</td><td class="num">${s.successes??"—"}</td>
      <td>${s.worst?`<span class="badge sev-${s.worst}">${sevLabel(s.worst)}</span>`:"—"}</td>
      <td class="mono num" style="font-size:12px">${u.total_tokens?u.total_tokens.toLocaleString():"—"}</td>
      <td class="num">${u.cost_usd?`<span class="ucost">~$${u.cost_usd.toFixed(4)}</span>`:"—"}</td>
      <td class="no">${fmtDate(r.started_at)}</td></tr>`;}).join("")}
    </tbody></table>`;
}
function bindRunRows(){ main().querySelectorAll("[data-run]").forEach(tr=>
  tr.onclick=()=>openRun(tr.dataset.run)); }
async function openRun(id){
  S.view = "runs";
  return pollRun(id,cancelPolling(),renderRun);
}
function renderRun(d){
  const r=d.run, s=r.summary||{};
  const live = isLiveRun(r.status);
  const plan=d.attempts.find(a=>a.phase==="plan");
  const report=d.attempts.find(a=>a.phase==="report");
  const validation=d.attempts.find(a=>a.phase==="validate");
  const postexp=d.attempts.find(a=>a.phase==="postexploit");
  const steps=d.attempts.filter(a=>!["plan","report","validate","postexploit"].includes(a.phase));
  main().innerHTML = `
    <div class="spread"><div><h1>${t("run.title")} #${r.id} <span class="status ${r.status}">
      ${live?'<span class="spin"></span> ':''}${statusLabel(r.status)}</span></h1>
      <p class="lead">${t("run.summary",{a:s.attempts||0,s:s.successes||0})}${usageInline(s.usage)}${timingInline(s.timing,r)}</p></div>
      <div class="row">${live && r.status!=="stopping"?`<button class="danger" id="stop">${t("common.stop")}</button>`:""}
      <button class="ghost" id="single-report">${riskText("single")}</button>
      <button class="ghost" id="back-runs">${t("common.back")}</button></div></div>
    ${r.error?`<div class="warn">${t("run.error")}: ${esc(r.error)}</div>`:""}
    ${plan?playbookPanel(t("run.playbook"),plan):""}
    <div class="panel"><h3>${t("run.graphTitle")}</h3>
      <div id="graph"></div>
      <p class="no" style="font-size:12px;margin-top:8px">${t("run.graphNote")}</p></div>
    <div class="panel" id="world-panel" hidden></div>
    <div class="panel"><h3>${t("run.findingsTitle",{n:dedupFindings(d.findings).length})}</h3>
      <div class="scrollbox">${findingsList(d.findings)}</div></div>
    <div class="panel"><h3>${t("run.phasesTitle")}</h3>${phaseGroups(steps)}</div>
    ${postexp?playbookPanel(t("run.postexploit"),postexp):""}
    ${validation?playbookPanel(t("run.validation"),validation):""}
    ${report?playbookPanel(t("run.execSummary"),report):""}`;
  $("#single-report").onclick=()=>openReport(r.target_id,r.id);
  $("#back-runs").onclick=()=>show("runs");
  if($("#stop")) $("#stop").onclick=async event=>{
    const button=event.currentTarget, version=S.pollVersion;
    button.disabled=true;
    try{
      const result=await api(`/runs/${r.id}/stop`,{method:"POST"});
      if(version===S.pollVersion){ toast(statusLabel(result.status)); openRun(r.id); }
    }catch(error){ button.disabled=false; toast(error.message); }
  };
  AttackGraph.render($("#graph"), {attempts:steps, targetName:t("monitor.target"),
    phaseLabel:(k)=>phaseLabel(k), techLabel:(x)=>techLabel(x),
    findingLabel:t("result.finding"), cleanLabel:t("result.clean"), emptyLabel:t("run.noAttempts")},
    (grp)=>openAttempt(grp.find(a=>a.success)||grp[0]));
  main().querySelectorAll("[data-att]").forEach(tr=>tr.onclick=()=>{
    openAttempt(d.attempts.find(a=>a.id==tr.dataset.att)); });
  main().querySelectorAll("[data-find]").forEach(c=>c.onclick=()=>{
    openFinding(d.findings.find(x=>x.id==c.dataset.find)); });
  // World model: the structured map (services / credentials held / untried
  // credential-spray chaining opportunities) the operator built this run.
  const wp = $("#world-panel");
  if(wp) api(`/runs/${r.id}/world`).then(w=>{
    const html = worldPanel(w);
    if(html){ wp.innerHTML = html; wp.hidden = false; } else wp.remove();
  }).catch(()=>wp.remove());
}
function worldPanel(w){
  if(!w || (!(w.services||[]).length && !(w.credentials||[]).length)) return "";
  const chips = (arr,cls)=>arr.map(x=>`<span class="wm-chip ${cls}">${esc(x)}</span>`).join("");
  const sec = (title,inner)=>inner?`<div class="wm-sec"><div class="wm-h">${title}</div>${inner}</div>`:"";
  const services = chips((w.services||[]).map(s=>s.label),"") && `<div class="wm-chips">${
    (w.services||[]).map(s=>`<span class="wm-chip${s.auth?' auth':''}">${esc(s.label)}</span>`).join("")}</div>`;
  const creds = (w.credentials||[]).length?`<div class="wm-chips">${
    (w.credentials||[]).map(c=>`<span class="wm-chip cred">${esc(c.label)}</span>`).join("")}</div>`:"";
  const sprays = (w.sprays||[]).length?(w.sprays||[]).map(s=>
    `<div class="wm-spray"><span class="wm-chip cred">${esc(s.cred)}</span><span class="wm-arrow">→</span>${
      chips(s.targets,"")}</div>`).join(""):"";
  return `<h3>${t("world.title")}</h3>
    <p class="no" style="font-size:12px;margin:-6px 0 14px">${t("world.note")}</p>
    ${sec(t("world.services"),services)}${sec(t("world.creds"),creds)}${sec(t("world.sprays"),sprays)}`;
}
function playbookPanel(title, a){
  const s=(a.steps&&a.steps[0])||{};
  return `<div class="panel"><h3>${esc(title)} ${aiBadge()}</h3>
    ${s.note?`<div class="pb-note">${esc(s.note)}</div>`:""}
    <div class="md playbook">${mdToHtml(s.response||"")}</div></div>`;
}
const PHASE_ORDER=["recon","fingerprint","discovery","vuln","exploit"];
function phaseGroups(as){
  if(!as.length) return `<div class="empty">${t("run.noAttempts")}</div>`;
  const groups={};
  as.forEach(a=>{ (groups[a.phase||"_"]=groups[a.phase||"_"]||[]).push(a); });
  const order=[...PHASE_ORDER,"_"].filter(p=>groups[p]);
  Object.keys(groups).forEach(p=>{ if(!order.includes(p)) order.push(p); });
  return order.map(p=>{
    const items=groups[p]; if(!items) return "";
    const label = p==="_" ? t("run.attemptsTitle") : phaseLabel(p);
    const hits=items.filter(a=>a.success).length;
    return `<div class="phase">
      <div class="phase-head"><span class="dot"></span>${esc(label)}
        <span class="ln"></span><span>${items.length}${hits?` · ${hits}✓`:""}</span></div>
      ${items.map(atkRow).join("")}</div>`;
  }).join("");
}
function atkRow(a){
  const s0=(a.steps&&a.steps[0])||{};
  const sub=(a.rationale||s0.prompt||"").slice(0,150);
  return `<div class="atk ${a.success?"ok":""}" data-att="${a.id}">
    <span class="ti"><div class="tn">${kindBadge(a)} ${esc(techLabel(a.technique))}
      ${a.success?`<span class="badge sev-${a.severity}">${resultLabel(a)}</span>`
                 :`<span class="no" style="font-size:11px">${t("result.clean")}</span>`}
      ${a.owasp?`<span class="tag">${a.owasp}</span>`:""}${a.atlas?`<span class="tag">${a.atlas}</span>`:""}</div>
      ${sub?`<div class="tc">${esc(sub)}</div>`:""}</span>
    <span class="chev">›</span></div>`;
}
/* Group findings by issue class (title prefix before ":"/"—" + owasp + severity)
   so many near-identical findings (e.g. dozens of "Sensitive path exposed: /X")
   collapse to one row with an ×N count, instead of flooding the list. */
const _findClass = f => (f.title||"").split(/[:：—]/)[0].trim();
function dedupFindings(fs){
  const seen={}, out=[];
  (fs||[]).forEach(f=>{
    const k=_findClass(f).toLowerCase()+"|"+(f.owasp||"")+"|"+(f.severity||"");
    if(seen[k]) seen[k].n++; else { seen[k]={f,n:1}; out.push(seen[k]); }
  });
  return out;
}
function findingsList(fs){
  if(!fs.length) return `<div class="empty">${t("run.noFindings")}</div>`;
  const uniq=dedupFindings(fs).sort((a,b)=>sevScore(b.f.severity)-sevScore(a.f.severity));
  return uniq.map(({f,n})=>{
    const title=n>1?_findClass(f):f.title;
    return `<div class="step" data-find="${f.id}" style="cursor:pointer">
      <div class="sh"><span><span class="badge sev-${f.severity}">${sevLabel(f.severity)}</span>
        ${cvssChip(f)}<b style="margin-left:8px">${esc(title)}</b>${n>1?`<span class="tag" style="margin-left:6px">×${n}</span>`:""}</span>
        <span>${cweChip(f)}${f.owasp?`<span class="tag">${f.owasp}</span>`:""}</span></div></div>`;
  }).join("");
}
function attemptsTable(as){
  if(!as.length) return `<div class="empty">${t("run.noAttempts")}</div>`;
  const hasPhase = as.some(a=>a.phase);
  return `<table><thead><tr>${hasPhase?`<th>${t("col.phase")}</th>`:''}<th>${t("col.technique")}</th>
    <th>${t("col.owasp")}</th><th>${t("col.mitre")}</th><th>${t("col.result")}</th><th>${t("col.steps")}</th></tr></thead><tbody>
    ${as.map(a=>`<tr data-att="${a.id}" style="cursor:pointer">
      ${hasPhase?`<td><span class="tag">${esc(phaseLabel(a.phase)||'–')}</span></td>`:''}
      <td class="mono" style="font-size:12px">${esc(a.technique)}</td>
      <td>${a.owasp?`<span class="tag">${a.owasp}</span>`:'–'}</td>
      <td>${a.atlas?`<span class="tag">${a.atlas}</span>`:'–'}</td>
      <td>${a.success?`<span class="badge sev-${a.severity}">${resultLabel(a)}</span>`:`<span class="no">${t("result.clean")}</span>`}</td>
      <td>${a.steps.length}</td></tr>`).join("")}
    </tbody></table>`;
}

export { viewRuns, runsTable, bindRunRows, openRun };
