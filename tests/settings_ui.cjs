// Run with Node and jsdom 26. No browser, network or application server.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const {JSDOM} = require("jsdom");
const src = fs.readFileSync("web/index.html","utf8");
const tick = () => new Promise(r=>setImmediate(r));

async function check(lang) {
  const dom = new JSDOM(src,{url:"https://console.invalid",runScripts:"outside-only"});
  const w = dom.window;
  const calls = [];
  const original = {mode:"independent",provider:"openai",base_url:"",model:"first",online:true,has_api_key:true};
  let judge = {...original,mode:"follow"};
  w.mock = async (path,{method="GET",body}={})=>{
    const payload=body && JSON.parse(body);
    calls.push({path,method,payload});
    if(path.includes("/test")) return {ok:true,model:"<test>",latency_ms:10};
    if(path.includes("attacker")) return original;
    if(method==="PUT") judge={...judge,...payload};
    if(method==="DELETE") judge={...original,mode:"follow"};
    return judge;
  };
  w.fetch=async(path,opts)=>({ok:true,status:200,json:()=>w.mock(path.slice(4),opts)});
  const modules=await require("./web_modules.cjs").consoleApp(dom,lang);
  modules("shared.js").S.view="settings";
  await modules("settings.js").viewSettings();
  const $ = selector=>w.document.querySelector("#model-judge "+selector);
  assert.equal($("[data-config]").hidden,true);
  assert.doesNotMatch(w.document.body.textContent,/settings\./);
  const f=$("form").elements;
  f.mode.value="independent";
  f.mode.dispatchEvent(new w.Event("input",{bubbles:true}));
  assert.equal($("[data-config]").hidden,false);
  assert.equal(f.model.value,"");
  assert.equal($("[data-test]").disabled,true);
  f.model.value="second";
  $("form").requestSubmit();
  await tick();
  assert.equal(calls.at(-1).payload.model,"second");
  assert.equal(calls.at(-1).payload.api_key,null);
  $("[data-test]").click();
  await tick();
  assert.match(calls.at(-1).path,/test\?role=judge/);
  assert.match($("[role=status]").textContent,/<test>/);
  assert.equal($("test"),null);
  w.confirm=()=>true;
  $("[data-reset]").click();
  await tick();
  assert.equal($("[data-config]").hidden,true);
  w.close();
}
Promise.all(["zh","en"].map(check)).then(()=>console.log("Settings UI zh/en passed"));
