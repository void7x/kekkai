(() => {
 "use strict";
 const token=document.querySelector('meta[name="kekkai-csrf"]')?.content||"";
 const byId=(id)=>document.getElementById(id);
 let toastTimer;
 function toast(message){const node=byId("toast");if(!node)return;node.textContent=message;node.classList.add("visible");clearTimeout(toastTimer);toastTimer=window.setTimeout(()=>node.classList.remove("visible"),4200);}
 async function post(path,body){const response=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-Kekkai-CSRF":token},body:JSON.stringify(body||{})});const result=await response.json().catch(()=>({}));if(!response.ok||!result.ok)throw new Error(result.error||"Request failed ("+response.status+")");return result;}
 const format=(value,suffix)=>value===null||value===undefined||value===""?"—":String(value)+(suffix||"");
 function renderState(state){
  const task=state.task||{},campaign=state.active_campaign,running=Boolean(task.active||campaign);
  const action=task.action==="import"?"IMPORTING EVIDENCE":task.action==="sanitizer"?"SANITIZER REPLAY":"AFL++ CAMPAIGN";
  if(byId("run-state")){
   byId("run-led").className="status-led "+(running?"running":task.status==="completed"?"done":"");
   byId("run-state").textContent=running?action:task.status==="completed"?"LAST OPERATION COMPLETE":task.status==="failed"?"LAST OPERATION FAILED":"ENGINE IDLE";
   byId("run-caption").textContent=campaign?campaign.campaign_uid:(task.started_at||"No active campaign");
   byId("run-duration").textContent=String(state.target.duration_seconds)+" SEC LIMIT";
   const stats=campaign?.stats||{};
   byId("metric-execs").textContent=format(stats.execs_done);
   byId("metric-rate").textContent=format(stats.execs_per_sec);
   byId("metric-coverage").textContent=format(stats.bitmap_cvg,"%");
   byId("metric-corpus").textContent=format(stats.corpus_count??stats.paths_total);
   byId("metric-crashes").textContent=format(stats.saved_crashes);
   byId("metric-hangs").textContent=format(stats.saved_hangs);
   byId("telemetry-note").textContent=campaign?.has_stats?"AFL++ snapshot updated "+(stats.last_update||"recently")+". Values reflect fuzzer_stats.":running?"Worker is active. Waiting for AFL++ to publish its first fuzzer_stats snapshot.":"No live fuzzer_stats snapshot. Dashes mean unavailable, not zero.";
   byId("start-campaign").disabled=running;
   byId("stop-campaign").hidden=!(task.can_stop&&task.active);
  }
  if(byId("worker-state"))byId("worker-state").textContent=(task.status||"waiting").toUpperCase();
  if(byId("worker-log")&&task.log!==undefined)byId("worker-log").textContent=task.log||"No worker output captured yet.";
 }
 async function refresh(){if(!byId("run-state")&&!byId("worker-state"))return;try{const response=await fetch("/api/state",{cache:"no-store"});if(!response.ok)return;const state=await response.json();if(state.ok)renderState(state);}catch(_){/* The next poll retries. */}}
 byId("start-campaign")?.addEventListener("click",async()=>{const typed=window.prompt("This starts one bounded 300-second libpng campaign using the pinned adapter. Type RUN LIBPNG CAMPAIGN to authorize it.");if(typed!=="RUN LIBPNG CAMPAIGN")return;try{await post("/api/actions/campaign/start",{confirm:typed});toast("Campaign worker started. Live status will appear as AFL++ reports it.");refresh();}catch(error){toast(error.message);}});
 byId("stop-campaign")?.addEventListener("click",async()=>{if(!window.confirm("Send SIGTERM to the Kekkai worker and let it clean up the AFL++ process group?"))return;try{await post("/api/actions/campaign/stop",{});toast("Stop requested. Kekkai is cleaning up the campaign process group.");refresh();}catch(error){toast(error.message);}});
 document.querySelectorAll(".import-campaign").forEach((button)=>{button.addEventListener("click",async()=>{const uid=button.dataset.campaignUid;if(!window.confirm("Validate and import campaign "+uid+"? Original crash and hang files will be copied and hashed."))return;button.disabled=true;try{await post("/api/actions/evidence/import",{campaign_uid:uid});toast("Evidence import worker started.");}catch(error){button.disabled=false;toast(error.message);}});});
 byId("sanitizer-form")?.addEventListener("submit",async(event)=>{event.preventDefault();const observation_uid=byId("observation-select").value;const diagnostic_build_id=Number(byId("diagnostic-build-select").value);if(!window.confirm("Replay "+observation_uid+" once using the selected diagnostic build?"))return;const submit=event.currentTarget.querySelector("button[type=submit]");submit.disabled=true;try{await post("/api/actions/sanitizer/run",{observation_uid,diagnostic_build_id});toast("Sanitizer worker started.");}catch(error){submit.disabled=false;toast(error.message);}});
 refresh();if(byId("run-state")||byId("worker-state"))window.setInterval(refresh,2500);
})();