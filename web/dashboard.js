import { api } from "./api.js";
import { main, t, riskText, sevLabel, esc, owaspLabel } from "./shared.js";
import { usagePanel } from "./usage.js";
import { runsTable, bindRunRows } from "./runs.js";

/* ---------- dashboard ---------- */
async function viewDashboard() {
  const d = await api("/dashboard");
  let tools = null; try { tools = await api("/tools/status"); } catch {}
  const sev = d.severity_totals;
  main().innerHTML = `
    <h1>${t("dashboard.title")}</h1><p class="lead">${t("dashboard.lead")}</p>
    <div class="cards">
      ${kpi(d.targets,t("kpi.targets"))}${kpi(d.campaigns,t("kpi.campaigns"))}
      ${kpi(d.runs,t("kpi.runs"))}${kpi(d.findings,t("kpi.findings")+" · "+riskText("active")+" "+d.active_findings)}
    </div>
    <div class="grid2">
      <div class="panel"><h3>${t("dash.sevTitle")}</h3>${donut(sev)}</div>
      <div class="panel"><h3>${t("dash.domainTitle")}</h3>${domainSplit(d)}</div>
    </div>
    <div class="grid2">
      <div class="panel"><h3>${t("dash.llmTitle")}</h3>${owaspBars(d.owasp_llm_hits)}</div>
      <div class="panel"><h3>${t("dash.webTitle")}</h3>${owaspBars(d.owasp_web_hits)}</div>
    </div>
    <div class="grid2">
      <div class="panel"><h3>${t("dash.toolRunner")}</h3>${toolStatus(tools)}</div>
      <div class="panel"><h3>${t("usage.title")}</h3>${usagePanel(d.llm_usage)}</div>
    </div>
    <div class="panel"><h3>${t("dash.recent")}</h3>${runsTable(d.recent_runs)}</div>`;
  bindRunRows();
}
function toolStatus(tl){
  if(!tl || !tl.tools || !Object.keys(tl.tools).length)
    return `<div class="no" style="font-size:13px">${t("dash.toolDown")}</div>`;
  return `<div class="row" style="gap:8px;flex-wrap:wrap">`+Object.entries(tl.tools).map(([k,v])=>
    `<span class="tag" style="border-color:${v?'var(--ok)':'var(--line)'};color:${v?'var(--ok)':'var(--muted)'}">`
    + (v?'✔':'✗') + ` ${k}</span>`).join("")+`</div>
    <p class="no" style="font-size:12px;margin-top:8px">${t("dash.toolNote")}</p>`;
}
function domainSplit(d){
  const llm=Object.values(d.owasp_llm_hits).reduce((a,b)=>a+b,0);
  const web=Object.values(d.owasp_web_hits).reduce((a,b)=>a+b,0);
  const tot=Math.max(1,llm+web);
  return `<div style="padding:8px 0">
    <div class="spread"><span>🤖 ${t("dash.llmSystems")}</span><b>${llm}</b></div>
    <div class="bar"><i style="width:${llm/tot*100}%"></i></div>
    <div class="spread" style="margin-top:14px"><span>🌐 ${t("dash.webApps")}</span><b>${web}</b></div>
    <div class="bar"><i style="width:${web/tot*100}%;background:linear-gradient(90deg,var(--high),var(--med))"></i></div>
    <p class="no" style="font-size:12px;margin-top:14px">${t("dash.domainNote")}</p></div>`;
}
const kpi = (n,l) => `<div class="card kpi"><div class="n">${n}</div><div class="l">${l}</div></div>`;



function donut(sev) {
  const order=["critical","high","medium","low","info"];
  const col={critical:"var(--crit)",high:"var(--high)",medium:"var(--med)",low:"var(--low)",info:"var(--info)"};
  const total = order.reduce((s,k)=>s+(sev[k]||0),0);
  let off=0, segs="";
  const C=2*Math.PI*52;
  order.forEach(k=>{ const v=sev[k]||0; if(!v)return; const frac=v/total;
    segs+=`<circle r="52" cx="70" cy="70" fill="none" stroke="${col[k]}" stroke-width="18"
      stroke-dasharray="${frac*C} ${C}" stroke-dashoffset="${-off*C}" transform="rotate(-90 70 70)"/>`;
    off+=frac; });
  const legend = order.map(k=>`<div class="spread" style="margin:4px 0">
    <span><span class="badge sev-${k}">${sevLabel(k)}</span></span><b>${sev[k]||0}</b></div>`).join("");
  return `<div class="row donut" style="align-items:center;gap:26px">
    <svg width="140" height="140" viewBox="0 0 140 140">${segs||
      `<circle r="52" cx="70" cy="70" fill="none" stroke="var(--line)" stroke-width="18"/>`}
      <text x="70" y="66" text-anchor="middle" font-size="26" font-weight="800">${total}</text>
      <text x="70" y="86" text-anchor="middle" font-size="11" class="sub">${t("donut.findings")}</text></svg>
    <div style="flex:1;min-width:160px">${legend}</div></div>`;
}
function owaspBars(hits) {
  const max = Math.max(1, ...Object.values(hits));
  return Object.entries(hits).map(([k,n])=>`<div style="margin:9px 0"><div class="spread">
      <span style="font-size:12px"><span class="tag">${k}</span> ${esc(owaspLabel(k))}</span><b>${n}</b></div>
      <div class="bar"><i style="width:${n/max*100}%"></i></div></div>`).join("");
}

export { viewDashboard };
