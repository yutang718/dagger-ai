import { S, toast } from "./shared.js";
import { api } from "./api.js";

/* ---------- run detail (live) ---------- */
const isLiveRun = status => ["queued","running","stopping"].includes(status);
async function pollRun(id, version, render){
  // Never overlap requests or paint a stale response after navigation.
  if(version!==S.pollVersion) return;
  let data;
  try { data=await api("/runs/"+id); }
  catch(error){
    if(version!==S.pollVersion) return;
    if(error.status===404){ toast(error.message); return; }
  }
  if(version!==S.pollVersion) return;
  if(data){
    render(data);
    if(!isLiveRun(data.run.status)) return;
  }
  S.pollTimer=setTimeout(()=>pollRun(id,version,render),data?1500:5000);
}

export { pollRun, isLiveRun };
