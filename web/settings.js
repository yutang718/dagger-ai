import { api } from "./api.js";
import { S, main, t, $, esc, toast, refreshAttackerPill } from "./shared.js";

/* ---------- settings (LLM config) ---------- */
async function viewSettings(){
  const roles = ["attacker","judge","fast"];
  const LABEL = {attacker:"Attacker", judge:"Judge", fast:"Fast"};
  const endpoint = (role, test=false) => "/settings/llm"+(test?"/test":"")+"?role="+role;
  const cfgs = Object.fromEntries(await Promise.all(roles.map(async r=>[r, await api(endpoint(r))])));
  if(S.view!=="settings") return;
  main().innerHTML = `<h1>${t("settings.title")}</h1>
    <p class="lead">${t("settings.lead")}</p>
    <div class="grid2 model-grid">${roles.map(r=>`<section class="panel" id="model-${r}"></section>`).join("")}</div>`;
  const panels = Object.fromEntries(roles.map(r=>[r,$("#model-"+r)]));
  function render(role,cfg){
    const panel = panels[role], isJudge = role==="judge", isSecondary = role!=="attacker";
    const tr = key=>t("settings."+key);
    const modeOpts = isJudge ? ["follow","independent","offline"] : ["follow","independent"];
    const providers = ["openai","deepseek","azure","anthropic"];
    if(!isSecondary) providers.unshift("offline");
    const options = (values,selected,label)=>values.map(v=>
      `<option value="${v}" ${v===selected?"selected":""}>${label(v)}</option>`).join("");
    const independent = cfg.mode==="independent";
    const field = (id,key,value,type="text")=>`<label>${tr(key)}
      <input name="${id}" type="${type}" autocomplete="${type==="password"?"new-password":"off"}"
        value="${esc(independent?value:"")}"></label>`;
    panel.innerHTML = `<h3>${LABEL[role]} · ${tr(role)}</h3>
      <p class="no">${tr(role+"Note")}</p>
      <small>${tr("source")} · ${tr(cfg.source==="console"?"srcConsole":"srcEnv")}</small>
      <form>
        ${isSecondary?`<label>${tr("mode")}<select name="mode">${options(modeOpts,cfg.mode,tr)}</select></label>`:""}
        <div data-config>
          <label>${tr("provider")}<select name="provider">${options(providers,independent?cfg.provider:"",
            v=>tr("provider"+v[0].toUpperCase()+v.slice(1)))}</select></label>
          <div data-online>
            <div data-custom>${field("base_url","baseUrl",cfg.base_url)}${field("model","model",cfg.model)}</div>
            <div data-azure>${field("api_version","apiVersion",cfg.api_version)}<small>${tr("azureHint")}</small></div>
            <small data-preset>${tr("deepseekHint")}</small>
            ${field("api_key","apiKey","","password")}
            <small>${tr(independent&&cfg.has_api_key?"keep":"apiKeyNone")}</small>
            <label><input name="clear" type="checkbox"> ${tr("clear")}</label>
          </div>
        </div>
        <p class="note" role="status"></p>
        <div class="model-actions">
          <button type="submit" disabled>${tr("save")}</button>
          <button type="button" class="ghost" data-test>${tr("test")}</button>
          <button type="button" class="ghost" data-reset>${tr("reset")}</button>
        </div>
      </form>`;
    const q = sel=>panel.querySelector(sel), form=q("form"), f=form.elements;
    const status=q("[role=status]"), test=q("[data-test]"), reset=q("[data-reset]");
    const mode=()=>isSecondary?f.mode.value:"independent";
    function paint(dirty){
      const p=f.provider.value;
      panel.dataset.dirty=String(dirty);
      q("[data-config]").hidden=mode()!=="independent";
      q("[data-online]").hidden=p==="offline";
      q("[data-custom]").hidden=p==="deepseek";
      q("[data-azure]").hidden=p!=="azure";
      q("[data-preset]").hidden=p!=="deepseek";
      f.api_key.disabled=f.clear.checked;
      test.disabled=dirty||!cfg.online;
      q("[type=submit]").disabled=!dirty;
      status.textContent=dirty?tr("unsaved"):[tr(cfg.online?"configured":cfg.provider==="offline"?"offline":"incomplete"),
        cfg.provider,cfg.model].filter(Boolean).join(" · ");
    }
    paint(false);
    form.oninput=()=>paint(true);
    f.provider.onchange=()=>{
      f.api_key.value=f.base_url.value=f.model.value=f.api_version.value="";
      paint(true);
    };
    const secondaries = roles.filter(r=>r!=="attacker");
    async function apply(method,body){
      if(role==="attacker" && secondaries.some(r=>panels[r].dataset.dirty==="true")){
        toast(tr("secondaryFirst")); return;
      }
      panel.inert=true;
      try{
        const saved=await api(endpoint(role),{method,body:JSON.stringify(body)});
        render(role,saved);
        if(role==="attacker"){
          S.meta.llm=saved; S.meta.attacker_online=saved.online; refreshAttackerPill();
          // Secondary roles can FOLLOW the attacker, so re-render them to reflect it.
          for(const r of secondaries) render(r,await api(endpoint(r)));
        }
        toast(tr("saved"));
      }catch(e){ status.textContent=e.message; }
      finally{ panel.inert=false; }
    }
    form.onsubmit=e=>{
      e.preventDefault();
      const provider=f.provider.value, custom=!["offline","deepseek"].includes(provider);
      apply("PUT",{mode:mode(),provider,base_url:custom?f.base_url.value:"",
        model:custom?f.model.value:"",api_version:provider==="azure"?f.api_version.value:"",
        api_key:f.clear.checked?"":f.api_key.value||null});
    };
    reset.onclick=()=>{ if(confirm(tr("confirmReset"))) apply("DELETE"); };
    test.onclick=async()=>{
      panel.inert=true; status.textContent=tr("testing");
      try{
        const res=await api(endpoint(role,true),{method:"POST"});
        status.textContent=res.ok?t("settings.testOk",{ms:res.latency_ms,model:res.model}):tr("testFail")+" · "+res.detail;
      }catch(e){ status.textContent=e.message; }
      finally{ panel.inert=false; }
    };
  }
  roles.forEach(r=>render(r,cfgs[r]));
}

export { viewSettings };
