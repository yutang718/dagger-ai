const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const {JSDOM} = require("jsdom");
const {consoleApp} = require("./web_modules.cjs");
const tick = () => new Promise(resolve=>setImmediate(resolve));

async function navigate(lang, load=consoleApp){
  const dom = new JSDOM(fs.readFileSync("web/index.html","utf8"),{
    url:"https://example.invalid", runScripts:"outside-only"
  });
  const w=dom.window;
  const $=selector=>w.document.querySelector(selector);
  const data={
    "/api/login":{token:"sample"},
    "/api/meta":{version:"test",require_authorization:true},
    "/api/dashboard":{targets:0,campaigns:0,runs:0,findings:0,active_findings:0,
      owasp_llm_hits:{},owasp_web_hits:{},severity_totals:{},recent_runs:[]},
    "/api/tools/status":{tools:{}},
    "/api/targets":[], "/api/campaigns":[], "/api/runs":[],
    "/api/settings/llm?role=attacker":{provider:"offline",mode:"independent"},
    "/api/settings/llm?role=judge":{provider:"offline",mode:"follow"}
  };
  w.fetch=async path=>{
    assert.ok(Object.hasOwn(data,path),path);
    return {ok:true,status:200,json:async()=>data[path]};
  };
  const views={};
  try{
    await load(dom,lang);
    $("#login-form").requestSubmit();
    await tick();
    assert.equal($("#app").classList.contains("hidden"),false);
    for(const tab of w.document.querySelectorAll("nav a")){
      $("#main").replaceChildren();
      tab.click();
      await tick();
      assert.ok(tab.classList.contains("active"));
      assert.ok($("#main").children.length,tab.dataset.view);
      views[tab.dataset.view]=$("#main").innerHTML;
    }
    assert.equal(Object.keys(views).length,8);
    $("#logout").click();
    assert.equal(w.localStorage.getItem("dagger_token"),null);
    assert.ok($("#app").classList.contains("hidden"));
    return views;
  }finally{w.close();}
}

for(const lang of ["en","zh"]) test("Sign in, navigate all views and sign out: "+lang,()=>navigate(lang));
