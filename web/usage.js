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

export { usagePanel, usageInline };
