

/* Dagger-AI console controller (vanilla JS, no build step).
   Bilingual (I18N), themeable (Theme), AI pentest + LLM/web red-team, with a
   live engagement monitor and runtime LLM configuration. */
const S = { token: localStorage.getItem("dagger_token") || "", meta: null,
            view: "dashboard", pollTimer: null, pollVersion: 0 };
const $ = s => document.querySelector(s);
const main = () => $("#main");
const t = (k, v) => I18N.t(k, v);
const esc = s => (s ?? "").toString().replace(/[&<>"]/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const zh = () => I18N.getLang() === "zh";

/* ---------- safe markdown → HTML (for LLM-authored text) ----------
   The operator/judge emit markdown (**bold**, lists, [severity] tags). We escape
   first (never trust LLM output as HTML), then render a conservative subset so it
   reads as a report instead of raw asterisks. */
function mdInline(s) {
  return s
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\[(critical|high|medium|low|info)\]/gi,
             (_, g) => `<span class="badge sev-${g.toLowerCase()}">${g.toLowerCase()}</span>`)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>');
}
function mdToHtml(src) {
  const text = esc(src || "").trim();
  if (!text) return "";
  let html = "", list = null, para = [];
  const closeList = () => { if (list) { html += `</${list}>`; list = null; } };
  const flushPara = () => { if (para.length) { html += `<p>${mdInline(para.join(" "))}</p>`; para = []; } };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+$/, "");
    if (!line.trim()) { flushPara(); closeList(); continue; }
    let m;
    if ((m = line.match(/^\s{0,3}(#{1,4})\s+(.*)$/))) {
      flushPara(); closeList();
      html += `<p class="md-h md-h${Math.min(m[1].length, 4)}">${mdInline(m[2])}</p>`;
    } else if ((m = line.match(/^\s*[-*•]\s+(.*)$/))) {
      flushPara(); if (list !== "ul") { closeList(); html += "<ul>"; list = "ul"; }
      html += `<li>${mdInline(m[1])}</li>`;
    } else if ((m = line.match(/^\s*\d+[.)]\s+(.*)$/))) {
      flushPara(); if (list !== "ol") { closeList(); html += "<ol>"; list = "ol"; }
      html += `<li>${mdInline(m[1])}</li>`;
    } else { closeList(); para.push(line.trim()); }
  }
  flushPara(); closeList();
  return html;
}
/* Strip markdown markers to clean plain text — for contexts that show text
   verbatim (the live-feed snippet), so stray **bold** / # never leak as noise. */
function stripMd(s) {
  return String(s || "")
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1").replace(/__([^_]+)__/g, "$1")
    .replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, "$1$2")
    .replace(/^\s{0,3}#{1,6}\s+/gm, "")
    .replace(/[*#`]+/g, "");
}

/* ---------- localized lookups over meta ---------- */
const probeName = p => (zh() && p.name_zh) ? p.name_zh : p.name;
const probeDesc = p => (zh() && p.description_zh) ? p.description_zh : p.description;
const moduleName = m => (zh() && m.name_zh) ? m.name_zh : m.name;
const strategyLabel = k => (zh() ? (S.meta.strategies_zh||{})[k] : (S.meta.strategies||{})[k]) || k;
const phaseLabel = p => (zh() ? (S.meta.phases_zh||{})[p] : p) || p;
function owaspLabel(code) {
  const m = zh() ? {...S.meta.owasp_llm_zh, ...S.meta.owasp_web_zh}
                 : {...S.meta.owasp_llm, ...S.meta.owasp_web};
  return m[code] || code;
}
const sevLabel = s => (zh() ? (S.meta.severity_zh||{})[s] : s) || s;
/* CVSS score + CWE chips for a finding (only shown when scored/classified). */
const cvssNum = f => { const v = f && f.cvss; return (typeof v === "number" ? v : parseFloat(v)) || 0; };
const cvssChip = f => f && f.cvss!=null
  ? `<span class="badge cvss cvss-${cvssBand(cvssNum(f))}">${riskText(f.score_source||"unknown")} · ${cvssNum(f).toFixed(1)}</span>` : "";
const cweChip = f => (f && f.cwe) ? `<span class="tag cwe">${esc(f.cwe)}</span>` : "";
const cvssBand = v => v>=9?"critical":v>=7?"high":v>=4?"medium":v>0?"low":"info";
const statusLabel = s => t("status." + s);
const fmtDate = ts => ts ? new Date(ts + "Z").toLocaleString(zh() ? "zh-CN" : undefined) : "";
function toast(msg) { const el = $("#toast"); el.textContent = msg; el.classList.remove("hidden");
  clearTimeout(el._t); el._t = setTimeout(() => el.classList.add("hidden"), 2600); }
function refreshAttackerPill() {
  const on = S.meta && ((S.meta.llm && S.meta.llm.online) || S.meta.attacker_online);
  const el = $("#attacker-mode");
  el.textContent = on ? "⚡ " + t("side.attackerOnline") : "◇ " + t("side.offline");
  el.classList.toggle("on", !!on);
}
const sevScore = s => ({critical:5,high:4,medium:3,low:2,info:1}[s]||0);
const riskText = key => t("risk."+key);

export { t, $, esc, refreshAttackerPill, S, main, zh, riskText, sevLabel, owaspLabel, toast, sevScore, cvssChip, fmtDate, mdToHtml, cvssNum, phaseLabel, statusLabel, strategyLabel, moduleName, probeName, probeDesc, cweChip, stripMd };
