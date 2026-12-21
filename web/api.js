import { S, $ } from "./shared.js";

async function api(path, opts = {}) {
  const r = await fetch("/api" + path, {
    ...opts,
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + S.token,
               ...(opts.headers || {}) },
  });
  if (r.status === 401) { logout(); throw new Error("unauthorized"); }
  if (!r.ok) { const e = await r.json().catch(()=>({detail:r.statusText})); throw Object.assign(new Error(e.detail || "error"),{status:r.status}); }
  return r.status === 204 ? null : r.json();
}
function logout() { S.token = ""; localStorage.removeItem("dagger_token");
  cancelPolling(); $("#app").classList.add("hidden"); $("#login").classList.remove("hidden"); }
function cancelPolling(){
  clearTimeout(S.pollTimer);
  return ++S.pollVersion;
}

export { logout, api, cancelPolling };
