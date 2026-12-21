import { registerViews, show } from "./navigation.js";
import { viewDashboard } from "./dashboard.js";
import { viewTargets } from "./targets.js";
import { viewCampaigns } from "./campaigns.js";
import { viewPlaybook } from "./playbook.js";
import { viewRuns } from "./runs.js";
import { viewReports } from "./reports.js";
import { viewMonitor } from "./monitor.js";
import { viewSettings } from "./settings.js";
import { t, $, esc, refreshAttackerPill, S } from "./shared.js";
import { logout, api } from "./api.js";

registerViews({ dashboard: viewDashboard, targets: viewTargets, campaigns: viewCampaigns,
     playbook: viewPlaybook,
     runs: viewRuns, reports: viewReports, monitor: viewMonitor, settings: viewSettings });

/* ---------- i18n + controls ---------- */
function applyI18n() {
  document.querySelectorAll("[data-i18n]").forEach(e => e.textContent = t(e.dataset.i18n));
  $("#l-subtitle").textContent = t("login.subtitle");
  $("#l-legal").textContent = t("login.legal");
  $("#l-signin").textContent = t("login.signin");
  $("#l-user").placeholder = t("login.user");
  $("#l-pass").placeholder = t("login.pass");
  buildLoginLang();
}
function seg(id, items, onPick) {
  const box = $(id); if (!box) return;
  box.innerHTML = items.map(it =>
    `<a data-k="${it.key}" class="${it.active ? "on" : ""}">${esc(it.label)}</a>`).join("");
  box.querySelectorAll("a").forEach(a => a.onclick = () => onPick(a.dataset.k));
}
function buildLoginLang() {
  const box = $("#l-lang"); if (!box) return;
  box.innerHTML = [["en","EN"],["zh","中文"]].map(([k,l]) =>
    `<a data-k="${k}" class="${I18N.getLang()===k?"on":""}">${l}</a>`).join("");
  box.querySelectorAll("a").forEach(a => a.onclick = () => { I18N.setLang(a.dataset.k); applyI18n(); });
}
function buildControls() {
  seg("#seg-lang", [{key:"en",label:"EN",active:I18N.getLang()==="en"},
                    {key:"zh",label:"中",active:I18N.getLang()==="zh"}],
      k => { I18N.setLang(k); applyI18n(); buildControls(); refreshAttackerPill(); show(S.view); });
  const selT=$("#sel-theme");
  selT.innerHTML=Theme.THEMES.map(x=>`<option value="${x}" ${Theme.getTheme()===x?"selected":""}>${t("theme."+x)}</option>`).join("");
  selT.onchange=()=>{ Theme.setTheme(selT.value); show(S.view); };
  const selF=$("#sel-font");
  selF.innerHTML=Theme.FONTS.map(x=>`<option value="${x}" ${Theme.getFont()===x?"selected":""}>${t("font."+x)}</option>`).join("");
  selF.onchange=()=>{ Theme.setFont(selF.value); };
}
/* ---------- auth ---------- */
$("#login-form").addEventListener("submit", async e => {
  e.preventDefault();
  try {
    const d = await (await fetch("/api/login", { method: "POST",
      headers: {"Content-Type":"application/json"},
      body: JSON.stringify({ user: $("#l-user").value, password: $("#l-pass").value }) })).json();
    if (!d.token) throw new Error();
    S.token = d.token; localStorage.setItem("dagger_token", d.token); boot();
  } catch { $("#login-err").textContent = t("login.err"); }
});
$("#logout").addEventListener("click", logout);

async function boot() {
  try { S.meta = await api("/meta"); } catch { return logout(); }
  $("#login").classList.add("hidden"); $("#app").classList.remove("hidden");
  $("#ver").textContent = S.meta.version || "1.0.0";
  applyI18n(); buildControls(); refreshAttackerPill();
  show(S.view);
}
document.querySelectorAll("nav a").forEach(a =>
  a.addEventListener("click", () => show(a.dataset.view)));
/* ---------- start ---------- */
applyI18n();
if (S.token) boot();
