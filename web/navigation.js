import { S, main } from "./shared.js";
import { cancelPolling } from "./api.js";
import { closeDrawer } from "./drawer.js";

let views;
function registerViews(map){ views=map; }

function show(view) {
  if (S.view !== view && window.scrollY) window.scrollTo(0, 0);
  S.view = view; cancelPolling(); closeDrawer();
  // The Live Monitor is a wall-board: let it break out of the reading-width cap
  // and use the full horizontal space; every other view stays measured.
  main().classList.toggle("wide", view === "monitor");
  document.querySelectorAll("nav a").forEach(x => x.classList.toggle("active", x.dataset.view === view));
  const render = () => (views[view] || views.dashboard)();
  // Smooth cross-fade between views via the View Transitions API. The async view
  // render runs inside the transition so the old view stays put during its fetch
  // (no empty flash). Progressive enhancement: unsupported or reduced-motion →
  // immediate update. Nav chrome stays outside the transition (updates instantly).
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  // Only transition when the page is actually visible: startViewTransition throws
  // "Document hidden" on a backgrounded page (e.g. a preview pane), which would
  // abort the render and leave a blank view. Fall back to an immediate render
  // when hidden, unsupported, reduced-motion, or if the transition throws.
  const canVT = document.startViewTransition && !reduce && document.visibilityState !== "hidden";
  if (canVT) { try { document.startViewTransition(render); } catch { render(); } }
  else render();
}

const reportState = {tid:0, mode:"history", run:0, base:0, version:0};
function openReport(tid,run=0){
  Object.assign(reportState,{tid:Number(tid),run:Number(run),base:0,mode:run?"single":"history"});
  show("reports");
}

export { registerViews, show, openReport, reportState };
