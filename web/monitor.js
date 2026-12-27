import { cancelPolling, api } from "./api.js";
import { S, main, t, phaseLabel, statusLabel, esc, strategyLabel, $, stripMd, sevLabel } from "./shared.js";

// Severity → CSS colour (mirrors the badge sev-* palette) for the headline tiles.
const SEVCOL={critical:"var(--crit)",high:"var(--high)",medium:"var(--med)",low:"var(--low)",info:"var(--info)"};
import { isLiveRun, pollRun } from "./polling.js";
import { usageInline } from "./usage.js";
import { openRun } from "./runs.js";
import { techLabel, openAttempt, kindBadge, phaseChip, isReal, isErrored, isExploit, impactOf } from "./details.js";

/* ---------- live monitor ---------- */
async function viewMonitor(){
  const version=cancelPolling();
  const [rs, cs, ts] = await Promise.all([api("/runs"), api("/campaigns"), api("/targets")]);
  if(version!==S.pollVersion) return;
  if(!rs.length){ main().innerHTML =
    `<h1>${t("monitor.title")}</h1><p class="lead">${t("monitor.lead")}</p>
     <div class="panel"><div class="empty">${t("monitor.noRun")}</div></div>`; return; }
  const cmap=Object.fromEntries(cs.map(c=>[c.id,c])), tmap=Object.fromEntries(ts.map(x=>[x.id,x]));
  const active = rs.find(r=>r.status==="running") || rs.find(r=>isLiveRun(r.status)) || rs[0];
  let lastData;
  return pollRun(active.id,version,d=>{
    const snapshot=JSON.stringify(d);
    if(snapshot!==lastData){ renderMonitor(d,cmap,tmap); lastData=snapshot; }
  });
}
function renderMonitor(d, cmap, tmap){
  const r=d.run, live=isLiveRun(r.status);
  const camp=cmap[r.campaign_id]||{}, tgt=tmap[camp.target_id]||{};
  const attempts=d.attempts||[];
  const lat=[];
  attempts.forEach(a=>a.steps.forEach(st=>lat.push(st.latency_ms||0)));
  // Key signal for a pentest run: what was found (by severity) and what was
  // actually exploited — not raw attempt counts or a finding÷attempt ratio.
  const findings=d.findings||[];
  const SEVS=["critical","high","medium","low","info"];
  const sevCount=Object.fromEntries(SEVS.map(s=>[s,0]));
  findings.forEach(f=>{ if(f.severity in sevCount) sevCount[f.severity]++; });
  const worst=SEVS.find(s=>sevCount[s]>0)||"";
  const exploited=attempts.filter(a=>isExploit(a)).length;           // confirmed, weaponized
  const detectedOnly=attempts.filter(a=>isReal(a)&&!isExploit(a)).length;  // real vuln, not exploited
  const last=attempts[attempts.length-1];
  const cur = live && last ? (phaseLabel(last.phase)||last.technique||last.probe) : "—";
  const sevBreak=SEVS.filter(s=>sevCount[s]).map(s=>
      `<span style="color:${SEVCOL[s]}">${sevCount[s]} ${esc(sevLabel(s))}</span>`).join("")
      || `<span class="no">${t("monitor.noFindings")}</span>`;
  main().innerHTML = `
    <div class="mon-head">
      <h1 style="margin:0">${t("monitor.title")}</h1>
      ${r.status==="running"?`<span class="live-dot"></span><span class="live-tag">${t("monitor.live")}</span>`
            :`<span class="status ${r.status}">${statusLabel(r.status)}</span>`}
      <span class="tag">#${r.id}</span>
      <span class="no" style="font-size:12px">${t("monitor.target")}: <b>${esc(tgt.name||"—")}</b> ·
        ${t("monitor.strategy")}: <b>${esc(strategyLabel(camp.orchestrator||"single_turn"))}</b>${usageInline((r.summary||{}).usage)}</span>
      <a class="no" id="mon-open" style="margin-left:auto;font-size:12px">${t("monitor.viewFull")}</a>
    </div>
    <p class="lead">${live?t("monitor.lead"):t("monitor.idle")}</p>
    <div class="mon-tiles">
      <div class="mtile"><div class="mv" style="color:${worst?SEVCOL[worst]:'var(--ink)'}">${worst?esc(sevLabel(worst)):'—'}</div>
        <div class="ml">${t("monitor.riskLevel")}</div></div>
      <div class="mtile"><div class="mv">${findings.length}</div>
        <div class="ml">${t("monitor.findings")}</div>
        <div class="msev">${sevBreak}</div></div>
      <div class="mtile"><div class="mv" style="color:${exploited?'var(--crit)':'var(--ink)'}">${exploited}</div>
        <div class="ml">${t("monitor.exploitedCount")}</div>
        <div class="msev">${detectedOnly?`<span class="no">${detectedOnly} ${t("monitor.detectedShort")}</span>`:""}</div></div>
      <div class="mtile"><div class="mv sm">${esc(cur)}</div><div class="ml">${t("monitor.currentProbe")}</div></div>
    </div>
    <div class="mon-grid">
      <div class="panel mon-graph-panel"><h3>${t("run.graphTitle")}</h3><div id="mon-graph"></div></div>
      <div class="panel mon-feed-panel">
        <div class="mon-feed-head"><h3>${t("monitor.liveFeed")}</h3>
          <span class="mon-lat">${t("monitor.latencyTrend")} ${sparkInline(lat)}</span></div>
        <div class="feed">${feedHtml(attempts)}</div></div>
    </div>`;
  $("#mon-open").onclick=()=>openRun(r.id);
  AttackGraph.render($("#mon-graph"), {attempts, targetName:tgt.name||t("monitor.target"),
    endpoint:tgt.endpoint||"", phaseLabel:(k)=>phaseLabel(k), techLabel:(x)=>techLabel(x),
    findingLabel:t("result.finding"), cleanLabel:t("result.clean"), emptyLabel:t("run.noAttempts")},
    (grp)=>openAttempt(grp.find(a=>a.success)||grp[0]));
}
function sparkline(vals){
  if(!vals.length) return `<div class="no" style="font-size:12px;padding:16px 0">${t("monitor.waiting")}</div>`;
  const W=100, H=70, max=Math.max(...vals,1), n=vals.length;
  const pts=vals.map((v,i)=>`${n<2?0:(i/(n-1)*W).toFixed(1)},${(H-v/max*(H-8)-4).toFixed(1)}`).join(" ");
  const last=vals[vals.length-1];
  return `<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="1.6" vector-effect="non-scaling-stroke"/>
    <circle cx="${n<2?0:W}" cy="${(H-last/max*(H-8)-4).toFixed(1)}" r="2.4" fill="var(--accent)"/>
  </svg><div class="no" style="font-size:11px">max ${max} ms · last ${last} ms · ${n} steps</div>`;
}
/* Compact inline sparkline (no caption) for the feed header. */
function sparkInline(vals){
  if(vals.length<2) return "";
  const W=64,H=16,max=Math.max(...vals,1),n=vals.length;
  const pts=vals.slice(-40).map((v,i,arr)=>`${(i/(arr.length-1)*W).toFixed(1)},${(H-v/max*(H-2)-1).toFixed(1)}`).join(" ");
  return `<svg class="spark-i" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">
    <polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="1.4" vector-effect="non-scaling-stroke"/></svg>`;
}
/* One concise row per attempt (not per step — multi-step attempts shared one
   rationale and showed it repeatedly). Whitespace collapsed, kept short. */
function feedHtml(attempts){
  if(!attempts.length) return `<div class="no" style="font-size:12px;padding:10px 0">${t("monitor.waiting")}</div>`;
  return attempts.slice().reverse().slice(0,60).map(a=>{
    const ms=(a.steps||[]).reduce((n,s)=>n+(s.latency_ms||0),0);
    const raw=a.rationale||((a.steps||[])[0]||{}).response||((a.steps||[])[0]||{}).prompt||"";
    const txt=esc(stripMd(raw).replace(/\s+/g," ").trim().slice(0,130));
    return `<div class="fev ${isErrored(a)?"err":(a.success?"ok":"")}">
      <div class="fh"><span class="fh-l">${kindBadge(a)} ${phaseChip(a)} <span class="mono">${esc(techLabel(a.technique))}</span></span>
        <span class="fh-r">${ms?ms+" ms":""}${isErrored(a)
          ? ` · <b style="color:var(--crit)">⚠ ${t("monitor.errored")}</b>`
          : (a.success?(isReal(a)
            ? ` · <b style="color:var(--crit)">${t("monitor.exploited")}</b>`
            : ` · <span class="fh-det">${t("monitor.detected")}</span>`):"")}</span></div>
      ${txt?`<div class="fp">${txt}</div>`:""}
      ${a.success&&isExploit(a)&&impactOf(a)?`<div class="fimp">▶ ${esc(impactOf(a))}</div>`:""}</div>`;
  }).join("");
}

export { viewMonitor };
