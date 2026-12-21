// Run with node --experimental-vm-modules --test tests/polling.cjs. No browser or network required.
const test = require("node:test");
const assert = require("node:assert/strict");
const {loadModules}=require("./web_modules.cjs");
const vm = require("node:vm");
async function harness(api) {
  const timers = new Map();
  const context = vm.createContext({
    localStorage:{getItem:()=>null},
    fetch:async url=>{const data=await api(url);return {ok:true,status:200,json:()=>data};},
    setTimeout(fn,ms){ timers.set(fn,ms); return fn; },
    clearTimeout(fn){ timers.delete(fn); },
  });
  const modules=await loadModules(context,"polling.js");
  return {ctx:{...modules("polling.js"),...modules("api.js")},timers};
}

test("navigation discards slow responses and outstanding timers",async()=>{
  let finish;
  const {ctx,timers}=await harness(()=>new Promise(resolve=>{ finish=resolve; }));
  const request=ctx.pollRun(1,ctx.cancelPolling(),()=>assert.fail("stale render"));
  assert.equal(timers.size,0);
  ctx.cancelPolling();
  finish({run:{status:"running"}});
  await request;
  assert.equal(timers.size,0);
});

test("continue through stopping, stop after terminal state",async()=>{
  const statuses=["queued","running","stopping","stopped"];
  const {ctx,timers}=await harness(async()=>({run:{status:statuses.shift()}}));
  const seen=[];
  await ctx.pollRun(3,ctx.cancelPolling(),d=>seen.push(d.run.status));
  for(let i=0;i<3;i++){
    assert.equal(timers.size,1);
    const fn=timers.keys().next().value;
    timers.delete(fn);
    await fn();
  }
  assert.deepEqual(seen,["queued","running","stopping","stopped"]);
  assert.equal(timers.size,0);
});
