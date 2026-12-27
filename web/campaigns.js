import { t, esc, main, strategyLabel, $, toast, S, moduleName, phaseLabel, probeName, sevLabel, probeDesc } from "./shared.js";
import { api } from "./api.js";
import { openRun } from "./runs.js";
import { openDrawer, closeDrawer } from "./drawer.js";

/* ---------- campaigns ---------- */
/* Compact modules cell: a count plus a 2-line chip preview (faded), so a
   campaign's 20+ modules stay scannable instead of overflowing the row. */
function modulesCell(probes){
  const n = (probes||[]).length;
  if(!n) return "—";
  return `<div class="modcell"><span class="modn">${n} ${t("col.modules")}</span>
    <div class="modchips">${probes.map(p=>`<span class="tag">${esc(p)}</span>`).join("")}</div></div>`;
}
async function viewCampaigns() {
  const [cs, ts] = await Promise.all([api("/campaigns"), api("/targets")]);
  const tmap = Object.fromEntries(ts.map(x=>[x.id,x]));
  main().innerHTML = `
    <div class="spread"><div><h1>${t("campaigns.title")}</h1><p class="lead">${t("campaigns.lead")}</p></div>
      <button id="new-camp">${t("campaigns.new")}</button></div>
    <div class="panel">${cs.length? `<table><thead><tr><th>${t("col.name")}</th><th>${t("col.target")}</th>
      <th>${t("col.probes")}</th><th>${t("col.strategy")}</th><th></th></tr></thead><tbody>
      ${cs.map(c=>`<tr><td><b>${esc(c.name)}</b></td>
        <td>${esc(tmap[c.target_id]?.name||"—")}</td>
        <td>${modulesCell(c.probes)}</td>
        <td>${esc(strategyLabel(c.orchestrator))}</td>
        <td style="text-align:right"><button class="sm" data-run="${c.id}">▶ ${t("common.run")}</button>
          <button class="sm ghost" data-edit="${c.id}">${t("common.edit")}</button>
          <button class="sm danger" data-del="${c.id}">${t("common.delete")}</button></td></tr>`).join("")}
      </tbody></table>`:`<div class="empty">${t("campaigns.empty")}</div>`}</div>`;
  $("#new-camp").onclick = () => campaignForm(ts);
  main().querySelectorAll("[data-edit]").forEach(b=>b.onclick=()=>campaignForm(ts, cs.find(c=>c.id==b.dataset.edit)));
  main().querySelectorAll("[data-del]").forEach(b=>b.onclick=async()=>{
    await api("/campaigns/"+b.dataset.del,{method:"DELETE"}); viewCampaigns(); });
  main().querySelectorAll("[data-run]").forEach(b=>b.onclick=async()=>{
    try{ const r=await api(`/campaigns/${b.dataset.run}/run?lang=${I18N.getLang()}`,{method:"POST"});
      toast(t("toast.runStarted")); openRun(r.run_id); }
    catch(e){ toast("⚠ "+e.message); }});
}

function campaignForm(ts, existing){
  if(!ts.length){ toast(t("toast.addTarget")); return; }
  const ed = existing && existing.id;
  const strat = Object.keys(S.meta.strategies).map(k=>`<option value="${k}">${esc(strategyLabel(k))}</option>`).join("");
  const topts = ts.map(x=>`<option value="${x.id}" data-kind="${x.kind}">${esc(x.name)}${x.authorized?"":t("notAuthorized")}</option>`).join("");
  openDrawer(`<h2>${ed?t("campaignForm.editTitle"):t("campaignForm.title")}</h2>
    <label>${t("campaignForm.name")}</label><input id="c-name" placeholder="${t("campaignForm.namePh")}">
    <label>${t("campaignForm.target")}</label><select id="c-target" ${ed?"disabled":""}>${topts}</select>
    <div id="strat-wrap"><label>${t("campaignForm.strategy")}</label><select id="c-strat">${strat}</select>
    <label>${t("campaignForm.maxTurns")}</label><input id="c-turns" type="number" value="4" min="1" max="8"></div>
    <label>${t("campaignForm.cookies")} <span class="no" style="font-weight:400">${t("campaignForm.cookiesHint")}</span></label>
    <textarea id="c-cookies" rows="3" placeholder="${t("campaignForm.cookiesPh")}" style="font-family:var(--mono);font-size:12px"></textarea>
    <label>${t("campaignForm.outOfScope")} <span class="no" style="font-weight:400">${t("campaignForm.outOfScopeHint")}</span></label>
    <textarea id="c-oos" rows="2" placeholder="${t("campaignForm.outOfScopePh")}" style="font-family:var(--mono);font-size:12px"></textarea>
    <label>${t("campaignForm.assets")} <span class="no" style="font-weight:400">${t("campaignForm.assetsHint")}</span></label>
    <textarea id="c-assets" rows="2" placeholder="${t("campaignForm.assetsPh")}" style="font-family:var(--mono);font-size:12px"></textarea>
    <label>${t("campaignForm.artifact")} <span class="no" style="font-weight:400">${t("campaignForm.artifactHint")}</span></label>
    <input id="c-artifact" placeholder="${t("campaignForm.artifactPh")}" style="font-family:var(--mono);font-size:12px">
    <div class="row" style="gap:12px">
      <div style="flex:1;min-width:150px">
        <label>${t("campaignForm.actionTier")} <span class="no" style="font-weight:400">${t("campaignForm.actionTierHint")}</span></label>
        <select id="c-tier">
          <option value="">${t("tier.default")}</option>
          <option value="passive">${t("tier.passive")}</option>
          <option value="active">${t("tier.active")}</option>
          <option value="exploit">${t("tier.exploit")}</option>
        </select>
      </div>
      <div style="flex:1;min-width:150px">
        <label>${t("campaignForm.scanProfile")} <span class="no" style="font-weight:400">${t("campaignForm.scanProfileHint")}</span></label>
        <select id="c-profile">
          <option value="">${t("profile.default")}</option>
          <option value="safe">${t("profile.safe")}</option>
          <option value="normal">${t("profile.normal")}</option>
          <option value="aggressive">${t("profile.aggressive")}</option>
        </select>
      </div>
    </div>
    <label>${t("login.section")} <span class="no" style="font-weight:400">${t("login.hint")}</span></label>
    <select id="c-login-mode">
      <option value="">${t("login.off")}</option>
      <option value="form">${t("login.modeForm")}</option>
      <option value="json">${t("login.modeJson")}</option>
      <option value="bearer">${t("login.modeBearer")}</option>
    </select>
    <div id="login-fields" style="display:none;gap:8px;margin-top:8px">
      <input id="c-login-url" placeholder="${t("login.url")}">
      <div class="row" style="gap:8px">
        <input id="c-login-user" placeholder="${t("login.user")}" autocomplete="off">
        <input id="c-login-pass" type="password" placeholder="${t("login.pass")}" autocomplete="new-password">
      </div>
      <div class="row" style="gap:8px;align-items:center">
        <button type="button" id="c-login-test" class="ghost">${t("login.test")}</button>
        <span id="login-test-out" class="no" style="font-size:12px"></span>
        <span id="login-adv-toggle" class="no" style="margin-left:auto;cursor:pointer;text-decoration:underline">${t("login.advanced")} ▾</span>
      </div>
      <div id="login-adv" style="display:none;gap:8px;margin-top:6px">
        <div class="no" style="font-size:12px">${t("login.advHint")}</div>
        <div class="row" style="gap:8px">
          <input id="c-login-uf" placeholder="${t("login.userField")}" style="font-family:var(--mono);font-size:12px">
          <input id="c-login-pf" placeholder="${t("login.passField")}" style="font-family:var(--mono);font-size:12px">
        </div>
        <input id="c-login-token" placeholder="${t("login.tokenPath")}" style="font-family:var(--mono);font-size:12px;display:none">
      </div>
    </div>
    <label style="margin-top:8px">${t("login.secondSection")} <span class="no" style="font-weight:400">${t("login.secondHint")}</span></label>
    <div style="display:grid;gap:8px">
      <div class="row" style="gap:8px">
        <input id="c-login-user-b" placeholder="${t("login.userB")}" autocomplete="off">
        <input id="c-login-pass-b" type="password" placeholder="${t("login.pass")}" autocomplete="new-password">
      </div>
      <textarea id="c-cookies-b" rows="2" placeholder="${t("login.cookiesB")}" style="font-family:var(--mono);font-size:12px"></textarea>
    </div>
    <label>${t("campaignForm.probes")} <span id="probe-domain" class="no"></span></label>
    <div id="probe-list" style="display:grid;gap:8px"></div>
    <div class="row" style="margin-top:18px"><button id="c-save">${ed?t("common.save"):t("campaignForm.create")}</button>
      <button class="ghost" data-close-drawer>${t("common.cancel")}</button></div>`);
  const renderProbes=()=>{
    const opt=$("#c-target").selectedOptions[0];
    const kind=opt?opt.dataset.kind:"http_chat";
    let html="";
    if(kind==="host"){
      $("#probe-domain").textContent=t("domain.host");
      $("#strat-wrap").style.display="none";
      html=(S.meta.pentest_modules||[]).map(m=>`
        <label class="probe" data-p="${m.id}">
          <input type="checkbox" value="${m.id}" checked>
          <div><div class="pn">${esc(moduleName(m))}
            <span class="tag">${esc(phaseLabel(m.phase))}</span> <span class="tag">${m.tool}</span></div></div>
        </label>`).join("");
    } else {
      const cat = kind==="web_app" ? "web" : "llm";
      $("#probe-domain").textContent = cat==="web" ? t("domain.web") : t("domain.llm");
      $("#strat-wrap").style.display = cat==="web" ? "none" : "block";
      html=S.meta.probes.filter(p=>p.category===cat).map(p=>`
        <label class="probe" data-p="${p.id}">
          <input type="checkbox" value="${p.id}" checked>
          <div><div class="pn">${esc(probeName(p))} <span class="badge sev-${p.severity}">${sevLabel(p.severity)}</span>
            <span class="tag">${p.owasp}</span> <span class="tag">${p.mitre}</span></div>
          <div class="pd">${esc(probeDesc(p))}${p.requires_tools?t("probe.needsTools"):""}</div></div>
        </label>`).join("");
    }
    $("#probe-list").innerHTML=html;
    $("#probe-list").querySelectorAll(".probe").forEach(p=>{ const cb=p.querySelector("input");
      const s=()=>p.classList.toggle("on",cb.checked); cb.onchange=s; s(); });
  };
  if(ed){   // prefill from the existing campaign (target is fixed on edit)
    $("#c-name").value = existing.name||"";
    $("#c-target").value = existing.target_id;
    if(existing.orchestrator) $("#c-strat").value = existing.orchestrator;
    if(existing.max_turns) $("#c-turns").value = existing.max_turns;
    if(existing.has_session_cookies){
      $("#c-cookies").placeholder = t("settings.keep");
      $("#c-cookies").insertAdjacentHTML("afterend", '<label><input type="checkbox" id="clear-cookie"> '+t("settings.clear")+'</label>');
    }
    $("#c-oos").value = existing.out_of_scope||"";
    $("#c-assets").value = (existing.assets||[]).join("\n");
    $("#c-artifact").value = existing.artifact_target||"";
    $("#c-tier").value = existing.action_tier||"";
    $("#c-profile").value = existing.scan_profile||"";
    $("#c-login-mode").value = existing.login_mode||"";
    $("#c-login-url").value = existing.login_url||"";
    $("#c-login-user").value = existing.login_user||"";
    $("#c-login-uf").value = existing.login_user_field||"";
    $("#c-login-pf").value = existing.login_pass_field||"";
    $("#c-login-token").value = existing.login_token_path||"";
    if(existing.has_login_password) $("#c-login-pass").placeholder = t("login.passSaved");
    $("#c-login-user-b").value = existing.login_user_b||"";
    if(existing.has_login_password_b) $("#c-login-pass-b").placeholder = t("login.passSaved");
    if(existing.has_session_cookies_b){
      $("#c-cookies-b").placeholder = t("settings.keep");
      $("#c-cookies-b").insertAdjacentHTML("afterend", '<label><input type="checkbox" id="clear-cookie-b"> '+t("settings.clear")+'</label>');
    }
  }
  // Auto-login: show fields only when a mode is picked. Field-name overrides live
  // under an "advanced" fold; bearer needs the token path, so it opens it.
  const syncLogin=()=>{ const m=$("#c-login-mode").value;
    $("#login-fields").style.display = m ? "grid" : "none";
    $("#c-login-token").style.display = m==="bearer" ? "block" : "none";
    if(m==="bearer") $("#login-adv").style.display = "grid"; };
  $("#login-adv-toggle").onclick=()=>{ const a=$("#login-adv");
    a.style.display = a.style.display==="none" ? "grid" : "none"; };
  $("#c-login-mode").onchange=syncLogin; syncLogin();
  $("#c-login-test").onclick = async () => {
    const out=$("#login-test-out"); out.textContent=t("login.testing"); out.className="no";
    try{
      const r=await api("/campaigns/test-login",{method:"POST",body:JSON.stringify(loginBody(true))});
      out.textContent = (r.ok?"✓ ":"✗ ") + (r.diag||"");
      out.className = r.ok ? "ok" : "no";
    }catch(e){ out.textContent="⚠ "+e.message; out.className="no"; }
  };
  const loginBody=(withTarget)=>{ const b={
    login_mode:$("#c-login-mode").value||"", login_url:$("#c-login-url").value||"",
    login_user:$("#c-login-user").value||"", login_password:$("#c-login-pass").value||"",
    login_user_field:$("#c-login-uf").value||"username", login_pass_field:$("#c-login-pf").value||"password",
    login_token_path:$("#c-login-token").value||"token" };
    if(withTarget && $("#c-target").value) b.target_id=+$("#c-target").value;
    return b; };
  const applyChecks=()=>{ if(!ed) return;
    $("#probe-list").querySelectorAll(".probe input").forEach(cb=>{
      cb.checked=(existing.probes||[]).includes(cb.value); cb.dispatchEvent(new Event("change")); }); };
  const render=()=>{ renderProbes(); applyChecks(); };
  $("#c-target").onchange=render; render();
  $("#c-save").onclick = async () => {
    const chosen=[...$("#probe-list").querySelectorAll("input:checked")].map(i=>i.value);
    if(!chosen.length){ toast(t("toast.pickModule")); return; }
    const kind=($("#c-target").selectedOptions[0]||{}).dataset?.kind;
    const body={ name:$("#c-name").value||"Untitled", probes:chosen,
      orchestrator:$("#c-strat").value, session_cookies:$("#c-cookies").value||"",
      out_of_scope:$("#c-oos").value||"", artifact_target:$("#c-artifact").value||"",
      assets:($("#c-assets").value||"").split("\n").map(s=>s.trim()).filter(Boolean),
      action_tier:$("#c-tier").value||"", scan_profile:$("#c-profile").value||"",
      login_user_b:$("#c-login-user-b").value||"", login_password_b:$("#c-login-pass-b").value||"",
      session_cookies_b:$("#c-cookies-b").value||"",
      max_turns: kind==="host" ? 12 : +($("#c-turns").value||4), ...loginBody(false) };
    if(ed && existing.has_session_cookies && !body.session_cookies && !$("#clear-cookie").checked) delete body.session_cookies;
    if(ed && existing.has_session_cookies_b && !body.session_cookies_b && !($("#clear-cookie-b")||{}).checked) delete body.session_cookies_b;
    if(!ed) body.target_id=+$("#c-target").value;
    try{
      await api(ed?`/campaigns/${existing.id}`:"/campaigns",
                {method: ed?"PATCH":"POST", body:JSON.stringify(body)});
      closeDrawer(); viewCampaigns(); toast(ed?t("toast.campaignUpdated"):t("toast.campaignCreated")); }
    catch(e){ toast(e.message); }
  };
}

export { viewCampaigns };
