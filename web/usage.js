import { t } from "./shared.js";

function usagePanel(u){
  u=u||{};
  if(!u.total_tokens) return `<div class="no" style="font-size:13px;padding:6px 0">${t("usage.none")}</div>`;
  return `<div class="usage" style="padding:6px 0">
    <span><b>${(u.total_tokens||0).toLocaleString()}</b> ${t("usage.tokens")}</span>
    <span class="ucost">~$${(u.cost_usd||0).toFixed(4)}</span>
    <span><b>${u.calls||0}</b> ${t("usage.calls")}</span></div>
    <p class="no" style="font-size:11px;margin-top:8px">${t("usage.est")}</p>`;
}
function usageInline(u){
  u=u||{}; if(!u.total_tokens) return "";
  return ` · <span class="usage" style="display:inline-flex"><b>${(u.total_tokens||0).toLocaleString()}</b> ${t("usage.tokens")}
    <span class="ucost">~$${(u.cost_usd||0).toFixed(4)}</span></span>`;
}
function fmtDur(ms){
  ms=Math.max(0,Math.round(ms||0));
  if(ms<1000) return ms+"ms";
  if(ms<60000) return (ms/1000).toFixed(1)+"s";
  const m=Math.floor(ms/60000), s=Math.round((ms%60000)/1000);
  return s?`${m}m ${s}s`:`${m}m`;
}
/* Where the wall time went: tool/probe execution vs. LLM round-trips (which
   usually dominate). wall is derived from the run's own timestamps. */
function timingInline(tm, run){
  tm=tm||{}; if(tm.llm_ms==null && tm.tool_ms==null) return "";
  let wall=null;
  if(run && run.started_at){ const end=run.finished_at?new Date(run.finished_at):new Date(); wall=end-new Date(run.started_at); }
  const parts=[];
  if(tm.tool_ms!=null) parts.push(`${t("timing.tools")} <b>${fmtDur(tm.tool_ms)}</b>`);
  if(tm.llm_ms!=null) parts.push(`${t("timing.ai")} <b>${fmtDur(tm.llm_ms)}</b>`);
  if(wall!=null && wall>500) parts.push(`${t("timing.wall")} <b>${fmtDur(wall)}</b>`);
  if(!parts.length) return "";
  return ` · <span class="usage timing" style="display:inline-flex;gap:9px">⏱ ${parts.join(" · ")}</span>`;
}

export { usagePanel, usageInline, timingInline, fmtDur };
