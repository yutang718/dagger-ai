// npm install --no-save jsdom@26, then node --experimental-vm-modules --test tests/reports_ui.cjs
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const {JSDOM}=require("jsdom");
const read=name=>fs.readFileSync("web/"+name,"utf8");
const tick=()=>new Promise(resolve=>setImmediate(resolve));

for(const lang of ["en","zh"]) test("Report workflow "+lang,async()=>{
  const dom=new JSDOM(read("index.html"),{url:"https://example.invalid",runScripts:"outside-only"});
  const win=dom.window;
  const $=selector=>win.document.querySelector(selector);
  win.matchMedia=()=>({matches:true});
  const calls=[];
  const target={id:1,name:"Target",endpoint:"https://example.invalid"};
  const runs=[3,2,1].map(id=>({id,status:id===3?"stopped":"done",started_at:"2026-01-01T12:00:00"}));
  const row={id:"F-01",title:"Shared <img>",status:"open",severity:"medium",score_source:"estimated",
    cvss:5.3,run_id:2,first_run_id:2,last_run_id:2,risk_id:"abc",observed_id:2,revision:0,history:[]};
  let printed;
  win.URL.createObjectURL=blob=>{ printed=blob;return "blob:print"; };
  win.open=()=>({});
  win.fetch=async(path,opts)=>{
    calls.push(path);
    let body;
    if(path==="/api/targets") body=[target];
    else if(path.endsWith("/report-runs")) body=runs;
    else if(opts.method==="PATCH"){
      const data=JSON.parse(opts.body);
      assert.equal(data.revision,0);
      row.status=data.status;
      row.revision++;
      body={};
    }else{
      const compare=path.includes("baseline_id");
      const comparison=compare?{baseline_id:1,run_id:2,counts:{new:0,persistent:1,not_seen:1},
        not_seen:[{...row,title:"Before",change:"not_seen"}]}:null;
      body={target,scope:compare?"compare":"history",timeline:runs,comparison,run_id:2,runs:2,
        summary:{total:1,by_status:{open:1},by_severity:{medium:1},active:1},
        findings:[{...row,change:compare?"persistent":undefined}]};
    }
    return {status:200,ok:true,json:async()=>body};
  };
  try{
    const modules=await require("./web_modules.cjs").consoleApp(dom,lang);
    modules("shared.js").S.meta={severity_zh:{medium:"中"}};
    $('[data-view="reports"]').click();
    await tick();
    assert.ok($("#risk-rows"),$("#main").textContent);
    assert.equal($("#risk-rows img"),null);
    $('[data-mode="single"]').click();await tick();
    assert.match(calls.at(-1),/run_id=3$/);
    $('[data-mode="compare"]').click();await tick();
    assert.match(calls.at(-1),/run_id=2&baseline_id=1$/);
    assert.equal(win.document.querySelectorAll("[data-risk]").length,2);
    assert.doesNotMatch($("#main").textContent,/risk\.[a-z]+/);
    $("#risk-change").value="persistent";
    $("#risk-change").dispatchEvent(new win.Event("input"));
    assert.equal(win.document.querySelectorAll("[data-risk]").length,1);
    $("#report-print").click();await tick();
    assert.equal(printed.type,"text/html;charset=utf-8");
    $(".risk-link").click();
    $("[data-close-drawer]").click();
    assert.ok($("#drawer").classList.contains("hidden"));
    $(".risk-link").click();
    const form=$("#risk-edit");
    form.elements.status.value="fixed";
    form.elements.status.dispatchEvent(new win.Event("change"));
    assert.ok(form.elements.note.required);
    form.elements.note.value="Review complete";
    form.requestSubmit();await tick();
    assert.equal(row.status,"fixed");
    assert.match(calls.at(-1),/run_id=2&baseline_id=1$/);
    assert.ok(calls.includes("/api/targets/1/risks/abc"));
  }finally{win.close();}
});

// Triage: a KEV + high-EPSS finding surfaces the triage banner and per-row chips.
test("Report triage KEV/EPSS",async()=>{
  const dom=new JSDOM(read("index.html"),{url:"https://example.invalid",runScripts:"outside-only"});
  const win=dom.window;
  const $=selector=>win.document.querySelector(selector);
  win.matchMedia=()=>({matches:true});
  const target={id:1,name:"Target",endpoint:"https://example.invalid"};
  const runs=[{id:2,status:"done",started_at:"2026-01-01T12:00:00"}];
  const row={id:"F-01",title:"Log4Shell",status:"open",severity:"critical",score_source:"actual",
    cvss:10.0,kev:true,epss:0.9734,run_id:2,first_run_id:2,last_run_id:2,risk_id:"abc",
    observed_id:2,revision:0,history:[]};
  win.fetch=async(path)=>{
    let body;
    if(path==="/api/targets") body=[target];
    else if(path.endsWith("/report-runs")) body=runs;
    else body={target,scope:"history",timeline:runs,comparison:null,run_id:2,runs:1,
      summary:{total:1,by_status:{open:1},by_severity:{critical:1},active:1,kev:1,high_epss:1},
      findings:[row]};
    return {status:200,ok:true,json:async()=>body};
  };
  try{
    const modules=await require("./web_modules.cjs").consoleApp(dom,"en");
    modules("shared.js").S.meta={severity_zh:{critical:"严重"}};
    $('[data-view="reports"]').click();
    await tick();
    assert.ok($(".triage-bar"),"triage bar should render");
    assert.match($(".triage-bar").textContent,/KEV/);
    assert.ok($("#risk-rows .badge.kev"),"row KEV badge");
    assert.match($("#risk-rows .epss").textContent,/EPSS 97%/);
    assert.doesNotMatch($("#main").textContent,/risk\.[a-z]+/);   // no missing i18n keys
  }finally{win.close();}
});
