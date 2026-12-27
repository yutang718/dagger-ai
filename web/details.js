import { openDrawer } from "./drawer.js";
import { esc, phaseLabel, mdToHtml, t, sevLabel, cvssChip, cweChip, S, zh } from "./shared.js";

/* ---------- drawers ---------- */
function openAttempt(a){
  if(!a) return;
  // AI meta-steps (plan / re-plan / executive summary / validation) are documents,
  // not target interactions — render them clean and full-width, without the
  // "step / attack-prompt / target-response" scaffolding meant for probe attempts.
  if(["plan","report","validate","postexploit"].includes(a.phase)){
    const body = (a.steps||[]).map(s=>s.response).filter(Boolean).join("\n\n") || a.rationale || "";
    openDrawer(`<span class="close-x" data-close-drawer>×</span>
      <h2>${esc(techLabel(a.probe||a.technique))}</h2>
      <div class="row" style="gap:8px;margin:4px 0 16px">${kindBadge(a)}
        ${a.phase?`<span class="tag">${esc(phaseLabel(a.phase))}</span>`:""}</div>
      <div class="md doc">${mdToHtml(body)}</div>`);
    return;
  }
  const steps = a.steps.map(s=>`
    <div class="step"><div class="sh"><span>${stepKindBadge(s.role)} ${t("attempt.step")} ${s.idx+1} · ${esc(s.role)}</span>
      <span>${s.latency_ms} ms</span></div>
      <div class="io"><div class="lab">▸ ${esc(s.note||t("attempt.attackPrompt"))}</div>
        <pre>${esc(s.prompt)}</pre>
        <div class="lab">${t("attempt.targetResponse")}</div>
        ${/^(plan|report)$/.test(s.role)
          ? `<div class="md resp">${mdToHtml(s.response||"")}</div>`
          : `<pre class="resp">${esc(s.response)}</pre>`}</div></div>`).join("");
  openDrawer(`<span class="close-x" data-close-drawer>×</span>
    <h2>${isErrored(a)?"⚠ ":(a.success?(isReal(a)?"✔ ":"ℹ "):"")}${esc(techLabel(a.probe||a.technique))}</h2>
    <div class="row" style="gap:8px;margin-bottom:10px">
      ${kindBadge(a)}
      ${isErrored(a)?`<span class="badge err">${t("attempt.errored")}</span>`:""}
      <span class="badge sev-${a.severity}">${sevLabel(a.severity)}</span>
      ${a.phase?`<span class="tag">${esc(phaseLabel(a.phase))}</span>`:""}
      ${a.owasp?`<span class="tag">${a.owasp}</span>`:""}${a.atlas?`<span class="tag">${a.atlas}</span>`:""}
      <span class="tag">score ${(a.score*10).toFixed(1)}</span></div>
    ${isExploit(a)?exploitCard(a):""}
    <p class="no" style="font-size:13px"><b>${t("attempt.objective")}:</b> ${esc(a.objective)}</p>
    ${a.rationale?`<div class="lab" style="margin-top:12px">${t("attempt.conclusion")}</div>
      <div class="md conclusion">${mdToHtml(a.rationale)}</div>`:""}
    ${a.evidence?`<div class="lab">${t("attempt.evidence")}</div><div class="evidence">${esc(a.evidence)}</div>`:""}
    <h3 style="margin-top:18px">${t("attempt.trail",{n:a.steps.length})}</h3>${steps}`);
}
function openFinding(f){
  if(!f) return;
  openDrawer(`<span class="close-x" data-close-drawer>×</span>
    <h2>${esc(f.title)}</h2>
    <div class="row" style="gap:8px;margin-bottom:12px">
      <span class="badge sev-${f.severity}">${sevLabel(f.severity)}</span>
      ${cvssChip(f)}${cweChip(f)}
      ${f.owasp?`<span class="tag">${f.owasp}</span>`:""}${f.atlas?`<span class="tag">${f.atlas}</span>`:""}</div>
    ${f.cvss_vector?`<div class="evidence mono" style="margin-bottom:12px">${esc(f.cvss_vector)}</div>`:""}
    <div class="lab">${t("finding.description")}</div><div class="md">${mdToHtml(f.description)}</div>
    <div class="lab">${t("finding.evidence")}</div><div class="evidence">${esc(f.evidence)}</div>
    <div class="lab" style="margin-top:14px">${t("finding.remediation")}</div>
    <div class="md">${mdToHtml(f.remediation)}</div>`);
}
/* ---------- AI-decision vs tool-run marker ---------- */
const ICON_AI = `<svg class="kic" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M8 1l1.5 3.8L13.5 6l-3.8 1.5L8 11 6.5 7.5 2.5 6l3.9-1.5z" fill="currentColor"/></svg>`;
const ICON_TOOL = `<svg class="kic" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M2.8 4.2l3 3-3 3M8 12h5.2" stroke="currentColor" stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
function kindOf(a){
  if(["plan","report","validate","postexploit"].includes(a.phase)) return "ai";
  const role=((a.steps&&a.steps[0])||{}).role;
  return (role==="tool"||role==="request") ? "tool" : "ai";
}
const kindBadge = a => (kindOf(a)==="ai")
  ? `<span class="kind ai">${ICON_AI} ${t("kind.ai")}</span>`
  : `<span class="kind tool">${ICON_TOOL} ${t("kind.tool")}</span>`;
const aiBadge = () => `<span class="kind ai">${ICON_AI} ${t("kind.ai")}</span>`;
const stepKindBadge = role => ((role==="tool"||role==="request"))
  ? `<span class="kind tool">${ICON_TOOL} ${t("kind.tool")}</span>`
  : `<span class="kind ai">${ICON_AI} ${t("kind.ai")}</span>`;
/* localize a stored (English) module/probe technique name via meta */
function techLabel(tech){
  if(!S.meta || !zh()) return tech;
  const all=[...(S.meta.pentest_modules||[]),...(S.meta.probes||[])];
  const m=all.find(x=>x.name===tech);
  return (m && m.name_zh) ? m.name_zh : tech;
}
/* phase chip whose dot matches the kill-chain graph node colour */
const _SEVVAR={critical:"var(--crit)",high:"var(--high)",medium:"var(--med)",low:"var(--low)",info:"var(--info)"};
function phaseChip(a){
  if(!a.phase) return "";
  const col=a.success?(_SEVVAR[a.severity]||"var(--info)"):"var(--muted)";
  return `<span class="pchip"><span class="pdot" style="background:${col}"></span>${esc(phaseLabel(a.phase))}</span>`;
}

/* ---------- exploit verification: readable "what / payload / result / effect" ----------
   Turns a raw attempt into a human-readable card answering: what vuln, what
   payload was sent, what came back, and what an attacker could actually do. */
const IMPACT = {   // generic "what it enables" by OWASP class (en/zh)
  A01:{en:"Access or act on other users' data and functions without authorization.",zh:"越权访问或操作其他用户的数据与功能。"},
  A02:{en:"Read or tamper with data that should be protected by cryptography.",zh:"读取或篡改本应被加密保护的数据。"},
  A03:{en:"Inject code or commands the server runs — often full remote code execution.",zh:"注入由服务器执行的代码或命令——通常可达远程代码执行。"},
  A04:{en:"Abuse an insecure design to reach unintended, high-impact states.",zh:"利用不安全设计到达非预期的高危状态。"},
  A05:{en:"Leverage a misconfiguration to widen access or leak internals.",zh:"借助配置错误扩大访问面或泄露内部信息。"},
  A06:{en:"Exploit a known-vulnerable component via its public CVE.",zh:"针对已知漏洞组件,利用其公开 CVE。"},
  A07:{en:"Authenticate as another user or bypass the login controls.",zh:"冒充他人身份或绕过登录控制。"},
  A08:{en:"Tamper with data or updates whose integrity is never verified.",zh:"篡改未经完整性校验的数据或更新。"},
  A09:{en:"Act without being logged, hindering detection and response.",zh:"行动不被记录,妨碍检测与响应。"},
  A10:{en:"Make the server reach internal-only systems on your behalf (SSRF).",zh:"迫使服务器代为访问仅限内部的系统(SSRF)。"},
};
const IMPACT_CVE = {   // concrete effect for specific CVEs
  "CVE-2024-4577":{en:"Run arbitrary system commands on the server (PHP-CGI RCE) — full server takeover.",zh:"在服务器上执行任意系统命令(PHP-CGI RCE)——可完全接管服务器。"},
  "CVE-2021-41773":{en:"Read any file the web server can reach — /etc/passwd, source code, secrets.",zh:"读取 Web 服务可访问的任意文件——/etc/passwd、源码、密钥等。"},
  "CVE-2021-42013":{en:"Read any server-side file, and on some builds execute commands.",zh:"读取服务端任意文件,部分版本下还可执行命令。"},
};
function cveOf(a){
  const m=((a.technique||"")+" "+(a.objective||"")+" "+(a.evidence||"")+" "+(a.rationale||""))
          .match(/CVE-\d{4}-\d{3,7}/i);
  return m?m[0].toUpperCase():"";
}
function impactOf(a){
  const L=zh()?"zh":"en", cve=cveOf(a);
  if(cve && IMPACT_CVE[cve]) return IMPACT_CVE[cve][L];
  const tq=(a.technique||"").toLowerCase();
  if(tq.includes("sql"))                      return zh()?"读取或篡改数据库中的任意数据(数据泄露)。":"Read or modify arbitrary database data (data breach).";
  if(tq.includes("shell")||tq.includes("cmd")||tq.includes("command")) return zh()?"在服务器上执行任意系统命令。":"Execute arbitrary OS commands on the server.";
  if(tq.includes("template"))                 return zh()?"通过模板引擎执行代码(常可达 RCE)。":"Execute code through the template engine (often RCE).";
  if(tq.includes("xss")||tq.includes("marker"))return zh()?"在受害者浏览器中执行脚本,劫持其会话。":"Run script in a victim's browser and hijack their session.";
  if(tq.includes("idor")||tq.includes("enum"))return zh()?"枚举并读取其他用户的私密数据。":"Enumerate and read other users' private data.";
  if(tq.includes("ssrf")||tq.includes("metadata"))return zh()?"迫使服务器访问内部服务或云元数据。":"Force the server to reach internal services or cloud metadata.";
  return (IMPACT[a.owasp]||{})[L] || "";
}
function payloadOf(a){
  const req=(a.steps||[]).find(s=>s.role==="request"||s.role==="attack")||null;
  return req ? (req.prompt||"") : "";
}
function resultOf(a){
  if(a.evidence) return a.evidence;
  const req=(a.steps||[]).find(s=>s.role==="request")||((a.steps||[])[0]||{});
  return (req.response||"").slice(0,220);
}
/* A confirmed, exploitable finding — NOT an informational detection. An
   info-severity success (e.g. "WAF/gateway detected") is intel, not a vuln, so
   it never gets the "exploitable — confirmed" exploit card. */
const isReal = a => a && a.success && a.severity && a.severity !== "info";
/* OUR tooling failed to complete this check (tool-runner offline/error, or a
   tool timed out/crashed). Distinct from a clean "ran, nothing found" — never
   render it as benign. */
const isErrored = a => a && a.errored === true;
const resultLabel = a => isReal(a) ? t("result.finding") : t("result.detected");
function isExploit(a){
  if(["plan","report","validate","postexploit"].includes(a.phase)) return false;
  if(a.severity==="info") return false;           // info = detection/intel, not an exploit
  if((a.technique||"").startsWith("verify:")) return true;
  if(a.phase==="exploit") return true;
  return (a.steps||[]).some(s=>s.role==="request");
}
function exploitCard(a){
  const cve=cveOf(a), imp=impactOf(a), pay=payloadOf(a), res=resultOf(a), ok=a.success;
  return `<div class="vcard ${ok?'ok':'no'}">
    <div class="vrow"><div class="vk">${t("vc.vuln")}</div><div class="vv">
       <b>${esc(techLabel(a.probe||a.technique))}</b>
       <span class="badge sev-${a.severity}">${sevLabel(a.severity)}</span>
       ${cve?`<span class="tag">${cve}</span>`:""}${a.owasp?`<span class="tag">${a.owasp}</span>`:""}</div></div>
    ${pay?`<div class="vrow"><div class="vk">${t("vc.payload")}</div><div class="vv"><pre class="pay">${esc(pay)}</pre></div></div>`:""}
    <div class="vrow"><div class="vk">${t("vc.result")}</div><div class="vv">
       <span class="rslt ${ok?'ok':'no'}">${ok?("✔ "+t("vc.confirmed")):("✘ "+t("vc.notconf"))}</span>
       ${res?`<pre class="pay">${esc(res)}</pre>`:""}</div></div>
    ${imp?`<div class="vrow"><div class="vk">${t("vc.impact")}</div><div class="vv imp">${esc(imp)}</div></div>`:""}
  </div>`;
}

export { techLabel, openAttempt, openFinding, aiBadge, kindBadge, resultLabel, phaseChip, isReal, isErrored, isExploit, impactOf };
