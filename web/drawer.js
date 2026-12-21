import { $ } from "./shared.js";

function openDrawer(html){ $("#drawer-body").innerHTML=html; $("#drawer").classList.remove("hidden"); }
function closeDrawer(){ $("#drawer").classList.add("hidden"); }
$("#drawer").addEventListener("click",e=>{ if(e.target.id==="drawer" || e.target.closest("[data-close-drawer]")) closeDrawer(); });

export { closeDrawer, openDrawer };
