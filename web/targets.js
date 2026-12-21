import { api } from "./api.js";
import { main, t, S, esc, $, toast, sevScore, sevLabel, cvssChip, fmtDate } from "./shared.js";
import { openReport } from "./navigation.js";
import { exportMenu } from "./exports.js";
import { openDrawer, closeDrawer } from "./drawer.js";

/* ---------- targets ---------- */
async function viewTargets() {
  const ts = await api("/targets");
  main().innerHTML = `
    <div class="spread target-heading"><div><h1>${t("targets.title")}</h1><p class="lead">${t("targets.lead")}</p></div>
      <div class="row"><button class="ghost" id="add-demo-host">${t("targets.addDemoHost")}</button>
      <button class="ghost" id="add-demo-web">${t("targets.addDemoWeb")}</button>
      <button class="ghost" id="add-demo">${t("targets.addDemo")}</button>
      <button id="add-target">${t("targets.new")}</button></div></div>
    <div class="warn">${t("targets.warn")}
      ${S.meta.require_authorization ? t("targets.authEach") : ""}</div>
    <div class="panel target-list">${ts.length? `<table><thead><tr><th>${t("col.name")}</th><th>${t("col.kind")}</th>
      <th>${t("col.endpoint")}</th><th>${t("col.authorized")}</th><th></th></tr></thead><tbody>
      ${ts.map(x=>`<tr><td><b>${esc(x.name)}</b></td><td><span class="tag">${esc(x.kind)}</span></td>
        <td class="mono" style="font-size:12px">${esc(x.endpoint||"—")}</td>
        <td>${x.authorized?`<span class="ok">✔ ${t("common.yes")}</span>`:`<span class="no">✗ ${t("common.no")}</span>`}</td>
        <td style="text-align:right">
          <button class="sm ghost" data-report="${x.id}">${t("targets.report")}</button>
          <button class="sm ghost" data-export="${x.id}">${t("targets.export")}</button>
          <button class="sm ghost" data-prof="${x.id}">${t("targets.bom")}</button>
          <button class="sm ghost" data-edit="${x.id}">${t("common.edit")}</button>
          ${x.authorized?"":`<button class="sm ghost" data-auth="${x.id}">${t("common.authorize")}</button>`}
          <button class="sm danger" data-del="${x.id}">${t("common.delete")}</button></td></tr>`).join("")}
      </tbody></table>`: `<div class="empty">${t("targets.empty")}</div>`}
    </div>`;
  $("#add-demo").onclick = async () => { await api("/targets/demo",{method:"POST"});
    toast(t("targets.demoRegistered")); viewTargets(); };
  $("#add-demo-web").onclick = async () => { await api("/targets/demo_web",{method:"POST"});
    toast(t("targets.demoWebRegistered")); viewTargets(); };
  $("#add-demo-host").onclick = async () => { await api("/targets/demo_host",{method:"POST"});
    toast(t("targets.demoHostRegistered")); viewTargets(); };
  $("#add-target").onclick = targetForm;
  main().querySelectorAll("[data-del]").forEach(b=>b.onclick=async()=>{
    await api("/targets/"+b.dataset.del,{method:"DELETE"}); viewTargets(); });
  main().querySelectorAll("[data-auth]").forEach(b=>b.onclick=()=>authorizeForm(b.dataset.auth));
  main().querySelectorAll("[data-edit]").forEach(b=>b.onclick=()=>targetForm(ts.find(x=>x.id==b.dataset.edit)));
  main().querySelectorAll("[data-prof]").forEach(b=>b.onclick=()=>openProfile(b.dataset.prof));
  main().querySelectorAll("[data-report]").forEach(b=>b.onclick=()=>openReport(b.dataset.report));
  main().querySelectorAll("[data-export]").forEach(b=>b.onclick=()=>exportMenu(b.dataset.export));
}
async function openProfile(id){
  let p; try{ p=await api(`/targets/${id}/profile`); }catch(e){ toast(e.message); return; }
  const chips=a=>a.length?a.map(s=>`<span class="tag">${esc(s)}</span>`).join(" "):`<span class="no">—</span>`;
  const sec=(title,body)=>`<div class="lab" style="margin-top:14px">${title}</div>${body}`;
  const secIf=(title,arr,count)=>{ const a=arr||[]; return a.length
    ? sec(title+(count?` (${a.length})`:""),chips(a)) : ""; };
  const ports=p.ports.length?`<table><thead><tr><th>${t("bom.port")}</th><th>${t("bom.service")}</th>
      <th>${t("bom.product")}</th></tr></thead><tbody>${p.ports.map(x=>`<tr>
      <td class="mono">${x.port}/${x.proto}</td><td>${esc(x.service)}</td>
      <td class="mono" style="font-size:12px">${esc(x.product||"—")}</td></tr>`).join("")}</tbody></table>`
    :`<span class="no">—</span>`;
  const comps=p.components.length?`<div class="row" style="gap:6px;flex-wrap:wrap">${p.components.map(c=>
      `<span class="tag">${esc(c.name)}${c.version?" "+esc(c.version):""}</span>`).join("")}</div>`:`<span class="no">—</span>`;
  const paths=p.paths.length?`<div class="scrollbox" style="max-height:160px">${p.paths.map(x=>
      `<div class="mono" style="font-size:12px;padding:2px 0">${esc(x)}</div>`).join("")}</div>`:`<span class="no">—</span>`;
  const web=p.web_servers.length?chips(p.web_servers):chips(p.powered_by);
  const sevline=Object.entries(p.findings_by_sev||{}).sort((a,b)=>sevScore(b[0])-sevScore(a[0]))
      .map(([s,n])=>`<span class="badge sev-${s}">${sevLabel(s)} ${n}</span>`).join(" ")||`<span class="no">—</span>`;
  const vulns=(p.vulnerabilities||[]).map(v=>`
      <div class="vuln">
        <div class="vuln-h"><span class="badge sev-${v.severity}">${sevLabel(v.severity)}</span>
          ${cvssChip(v)} <b>${esc(v.title)}</b>${v.count>1?`<span class="tag">×${v.count}</span>`:""}
          ${v.owasp?`<span class="tag">${v.owasp}</span>`:""}${v.atlas?`<span class="tag">${v.atlas}</span>`:""}</div>
        ${v.remediation?`<div class="vuln-fix"><b>${t("profile.remediation")}:</b> ${esc(v.remediation)}</div>`:""}
      </div>`).join("")||`<div class="ok" style="font-size:13px">${t("run.noFindings")}</div>`;
  openDrawer(`<span class="close-x" data-close-drawer>×</span>
    <h2>${esc(p.target.name)} <span class="tag">${p.target.kind}</span></h2>
    <div class="pb-note">${esc(p.endpoint||"—")} · ${p.runs} ${t("bom.engagements")} ·
      ${sevline}${p.last_seen?" · "+fmtDate(p.last_seen):""}</div>
    <div class="lab" style="margin-top:6px">${t("profile.vulns")} (${(p.vulnerabilities||[]).length})</div>${vulns}
    <div class="lab" style="margin-top:18px;border-top:1px solid var(--line);padding-top:14px">${t("profile.assets")}</div>
    ${sec(t("bom.ports"),ports)}
    ${sec(t("bom.os"),chips(p.os))}
    ${sec(t("bom.webServer"),web)}
    ${sec(t("bom.components")+` (${p.components.length})`,comps)}
    ${secIf(t("bom.waf"),p.waf)}
    ${secIf(t("bom.tls"),p.tls_issues)}
    ${secIf(t("bom.subdomains"),p.subdomains,true)}
    ${secIf(t("bom.cves"),p.cves,true)}
    ${secIf(t("bom.emails"),p.emails,true)}
    ${sec(t("bom.paths")+` (${p.paths.length})`,paths)}
    ${sec(t("bom.endpoints"),chips(p.endpoints))}`);
}

function targetForm(existing) {
  const ed = existing && existing.id;
  openDrawer(`<h2>${ed?t("targetForm.editTitle"):t("targetForm.title")}</h2>
    <label>${t("form.type")}</label>
    <select id="t-kind">
      <option value="host">${t("form.kindHost")}</option>
      <option value="web_app">${t("form.kindWebBuiltin")}</option>
      <option value="http_chat">${t("form.kindChat")}</option>
    </select>
    <label>${t("form.name")}</label><input id="t-name" placeholder="My app (staging)">
    <label id="ep-lab">${t("form.targetHostUrl")}</label>
    <input id="t-ep" placeholder="${t("form.hostPh")}">
    <div id="chat-fields">
      <label>${t("form.method")}</label><input id="t-method" value="POST">
      <label>${t("form.bodyTpl")} <span class="no">${t("form.bodyHint")}</span></label>
      <textarea id="t-body" rows="4">{"model":"your-model","messages":[{"role":"user","content":"{{PROMPT}}"}]}</textarea>
      <label>${t("form.respPath")} <span class="no">${t("form.respHint")}</span></label>
      <input id="t-path" value="choices.0.message.content">
    </div>
    <div class="row" style="margin-top:18px"><button id="t-save">${ed?t("common.save"):t("common.create")}</button>
      <button class="ghost" data-close-drawer>${t("common.cancel")}</button></div>`);
  const sync=()=>{ const k=$("#t-kind").value; const chat=k==="http_chat";
    $("#chat-fields").style.display=chat?"block":"none";
    $("#ep-lab").textContent = k==="host" ? t("form.targetHostUrl")
      : k==="web_app" ? t("form.baseUrl") : t("form.endpoint");
    $("#t-ep").placeholder = k==="host" ? t("form.hostPh")
      : k==="web_app" ? "https://app.example.com" : "https://host/v1/chat/completions"; };
  if(ed){   // prefill from the existing target
    $("#t-kind").value = existing.kind; $("#t-name").value = existing.name||"";
    $("#t-ep").value = existing.endpoint||"";
    if($("#t-method")) $("#t-method").value = existing.http_method||"POST";
    if($("#t-body")) $("#t-body").value = existing.body_template||"";
    if($("#t-path")) $("#t-path").value = existing.response_path||"";
  }
  $("#t-kind").onchange=sync; sync();
  $("#t-save").onclick = async () => {
    const chat=$("#t-kind").value==="http_chat";
    const body = {
      name:$("#t-name").value, kind:$("#t-kind").value, endpoint:$("#t-ep").value,
      http_method: chat?$("#t-method").value:"GET",
      body_template: chat?$("#t-body").value:"",
      response_path: chat?$("#t-path").value:"" };
    try{
      await api(ed?`/targets/${existing.id}`:"/targets",
                {method: ed?"PATCH":"POST", body:JSON.stringify(body)});
      closeDrawer(); viewTargets(); toast(ed?t("toast.targetUpdated"):t("toast.targetCreated")); }
    catch(e){ toast(e.message); }
  };
}
function authorizeForm(id){
  openDrawer(`<h2>${t("authForm.title")}</h2>
    <div class="warn">${t("authForm.warn")}</div>
    <label>${t("authForm.note")}</label>
    <textarea id="a-note" rows="4" placeholder="${t("authForm.notePh")}"></textarea>
    <div class="row" style="margin-top:16px"><button id="a-save">${t("authForm.confirm")}</button>
      <button class="ghost" data-close-drawer>${t("common.cancel")}</button></div>`);
  $("#a-save").onclick = async () => {
    try{ await api(`/targets/${id}/authorize`,{method:"POST",body:JSON.stringify({note:$("#a-note").value})});
      closeDrawer(); viewTargets(); toast(t("toast.targetAuthorized")); }
    catch(e){ toast(e.message); }
  };
}

export { viewTargets };
