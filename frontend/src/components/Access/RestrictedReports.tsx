import { useEffect, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime, TIME_ZONE_HINT } from "@/lib/datetime";
import { accessMessage, saveAccessFile, useAccess, useAccessOperation } from "./AccessContext";
import { ConfirmationPrompt, confirmationRequired } from "./ConfirmationPrompt";
import type { AccessClient, ArchiveCapability, ArchiveRequest, OwnAccess, PrivateJob, RestrictedEntry } from "@/types/access";

const field = "w-full rounded-md border border-input bg-background px-3 py-2 text-sm";

export function RestrictedReports({client,profile}: {client:AccessClient;profile:OwnAccess}) {
  const admin=profile.mode==="legacy" && profile.administrator;
  const [entries,setEntries]=useState<RestrictedEntry[]>();
  const [caps,setCaps]=useState<ArchiveCapability[]>([]);
  const [jobs,setJobs]=useState<PrivateJob[]>([]);
  const [error,setError]=useState("");
  const [message,setMessage]=useState("");
  const [busy,setBusy]=useState(false);
  const [reload,setReload]=useState(0);
  const [removal,setRemoval]=useState<string>();
  const [confirmation,setConfirmation]=useState<{operation:"submit"; request:ArchiveRequest} | {operation:"download"; id:string}>();
  const access=useAccess();
  const refresh=access.kind==="ready"?access.refresh:undefined;
  const start=useAccessOperation();
  useEffect(()=>{
    const c=new AbortController();
    setEntries(undefined);setCaps([]);setJobs([]);setError("");
    void Promise.all([client.reports(c.signal),admin?Promise.resolve([]):client.reportCapabilities(c.signal),admin?Promise.resolve([]):client.jobs(c.signal)]).then(([rows,available,pending])=>{
      if(c.signal.aborted)return;
      if(available.some(cap=>cap.revision!==profile.revision))throw {response:{status:409}};
      setEntries(rows);setCaps(available);setJobs(pending);
    }).catch(e=>{
      if(!c.signal.aborted){setEntries(undefined);setCaps([]);setJobs([]);setError(accessMessage(e));refresh?.();}
    });
    return ()=>c.abort();
  },[client,admin,profile.revision,reload,refresh]);
  useEffect(()=>{
    const timer=window.setInterval(()=>{if(!busy && !confirmation && jobs.some(j=>j.status==="queued"))setReload(n=>n+1);},5000);
    return ()=>window.clearInterval(timer);
  },[busy,jobs,confirmation]);
  function failed(e:unknown){
    setEntries(undefined);setCaps([]);setJobs([]);setRemoval(undefined);setConfirmation(undefined);setError(accessMessage(e));refresh?.();
  }
  async function submit(request:ArchiveRequest, receipt?:string){
    const c=start();setBusy(true);setError("");setMessage("");setConfirmation(undefined);
    try{await (receipt?client.submit(request,c.signal,profile.revision,receipt):client.submit(request,c.signal,profile.revision));if(!c.signal.aborted){setMessage("Report requested. Access will be checked again during generation.");setReload(n=>n+1);}}
    catch(e){
      const confirm=client.confirmReportSubmit && await confirmationRequired(e);
      if(!c.signal.aborted){if(confirm)setConfirmation({operation:"submit",request});else failed(e);}
    }finally{if(!c.signal.aborted)setBusy(false);}
  }
  async function download(id:string, receipt?:string){
    const c=start();setBusy(true);setError("");setConfirmation(undefined);
    try{const blob=await (receipt?client.download(id,c.signal,receipt):client.download(id,c.signal));if(!c.signal.aborted)saveAccessFile(blob,"restricted-"+id+".pdf");}
    catch(e){
      const confirm=client.confirmReportDownload && await confirmationRequired(e);
      if(!c.signal.aborted){if(confirm)setConfirmation({operation:"download",id});else failed(e);}
    }finally{if(!c.signal.aborted)setBusy(false);}
  }
  async function remove(){
    if(!removal)return;
    const c=start();setBusy(true);
    try{await client.remove(removal,c.signal);if(!c.signal.aborted){setRemoval(undefined);setReload(n=>n+1);setMessage("Report removed.");}}
    catch(e){if(!c.signal.aborted)failed(e);}finally{if(!c.signal.aborted)setBusy(false);}
  }
  return <section className="space-y-4">
    <div className="flex flex-wrap justify-between items-center gap-2"><h2 className="text-lg font-semibold">Restricted reports</h2><Button variant="outline" disabled={busy} onClick={()=>setReload(n=>n+1)}>Refresh reports</Button></div>
    {error&&<p role="alert">{error}</p>}{message&&<p role="status">{message}</p>}
    {confirmation?.operation==="submit" && client.confirmReportSubmit && <ConfirmationPrompt
      title={`Confirm report request · ${confirmation.request.recipients.length} recipient account(s)`}
      oidc={{operation:"report-submit",command:{request:confirmation.request,revision:profile.revision}}}
      issue={(password,code,signal)=>client.confirmReportSubmit!(confirmation.request,profile.revision,password,code,signal)}
      proceed={receipt=>void submit(confirmation.request,receipt)} cancel={()=>setConfirmation(undefined)}/>}
    {confirmation?.operation==="download" && client.confirmReportDownload && <ConfirmationPrompt
      title="Confirm restricted PDF download" oidc={{operation:"report-download",command:{report:confirmation.id}}}
      issue={(password,code,signal)=>client.confirmReportDownload!(confirmation.id,password,code,signal)}
      proceed={receipt=>void download(confirmation.id,receipt)} cancel={()=>setConfirmation(undefined)}/>}
    {!confirmation && !admin && entries && caps.some(cap=>cap.generate) && <ArchiveForm key={JSON.stringify(caps)} caps={caps.filter(c=>c.generate)} profile={profile} busy={busy} submit={submit}/>}
    {!admin && entries && !caps.some(c=>c.generate) && <p className="text-sm text-muted-foreground">Your current access does not allow report generation.</p>}
    <Card><CardHeader><CardTitle as="h3">Available documents</CardTitle><p className="text-xs text-muted-foreground">{TIME_ZONE_HINT}</p></CardHeader><CardContent className="space-y-2">
      {!entries&&!error&&<p role="status">Loading reports…</p>}
      {entries?.length===0&&<p className="text-sm text-muted-foreground">No restricted documents are available.</p>}
      {entries?.map(row=><div key={row.id} className="flex flex-wrap justify-between gap-3 border-b py-3"><div className="space-y-1 text-sm"><p className="font-medium">{row.template==="standard"?"Standard report":"Executive Risk Brief"}</p><p className="text-muted-foreground">{formatDateTime(row.created)} · {row.status==="cancelled"?"Unavailable":row.status}</p></div>
        <div className="flex flex-wrap gap-2">{row.status==="ready"&&<Button size="sm" variant="outline" disabled={busy} onClick={()=>void download(row.id)}>Download PDF</Button>}{admin&&<Button variant="outline" size="sm" disabled={busy} onClick={()=>setRemoval(row.id)}>Remove</Button>}</div>
      </div>)}
      {removal&&<div className="border rounded-md p-3 space-y-2"><p>Remove this restricted report and its stored bytes?</p><div className="flex gap-2"><Button variant="destructive" disabled={busy} onClick={()=>void remove()}>Confirm removal</Button><Button variant="outline" disabled={busy} onClick={()=>setRemoval(undefined)}>Cancel</Button></div></div>}
    </CardContent></Card>
    {!admin&&entries&&<Card><CardHeader><CardTitle as="h3">My report jobs</CardTitle></CardHeader><CardContent>{jobs.length?jobs.map(job=><p key={job.id} className="border-b py-2 text-sm">{formatDateTime(job.created)} · {job.status==="cancelled"?"Unavailable":job.status}</p>):<p className="text-sm text-muted-foreground">No available jobs.</p>}</CardContent></Card>}
  </section>;
}
function ArchiveForm({caps,profile,busy,submit}:{caps:ArchiveCapability[];profile:OwnAccess;busy:boolean;submit:(request:ArchiveRequest)=>Promise<void>}) {
  const [group,setGroup]=useState(caps[0].group);
  const [template,setTemplate]=useState<ArchiveRequest["template"]>("standard");
  const [sensitive,setSensitive]=useState(false);
  const [recipients,setRecipients]=useState(profile.subject);
  const current=caps.find(c=>c.group===group);
  function onSubmit(e:FormEvent){
    e.preventDefault();
    if(!current)return;
    const ids=[...new Set(recipients.split(/[\s,]+/).filter(Boolean))];
    if(!ids.length)return;
    void submit({group,recipients:ids,sensitive:sensitive&&current.sensitive,template:template==="executive_v1"&&current.executive?"executive_v1":"standard"});
  }
  return <Card><CardHeader><CardTitle as="h3">Generate report</CardTitle></CardHeader><CardContent><form onSubmit={onSubmit} className="space-y-3">
    <label className="block text-sm">Asset group<select className={field} value={group} onChange={e=>{setGroup(e.target.value);setTemplate("standard");setSensitive(false);}}>{caps.map(c=><option key={c.group} value={c.group}>{profile.scopes.find(s=>s.id===c.group)?.label??c.group}</option>)}</select></label>
    <label className="block text-sm">Template<select className={field} value={template} onChange={e=>setTemplate(e.target.value as ArchiveRequest["template"])}><option value="standard">Standard report</option>{current?.executive&&<option value="executive_v1">Executive Risk Brief</option>}</select></label>
    <label className="block text-sm">Recipient account IDs<textarea required className={field} value={recipients} onChange={e=>setRecipients(e.target.value)} aria-describedby="audience-help"/></label>
    <p id="audience-help" className="text-xs text-muted-foreground">Enter explicit account IDs, separated by spaces or commas. Each recipient's access is checked by the server, including your own.</p>
    {current?.sensitive&&<label className="flex gap-2 text-sm"><input type="checkbox" checked={sensitive} onChange={e=>setSensitive(e.target.checked)}/> Include permitted sensitive fields</label>}
    <Button type="submit" disabled={busy||!current}>Request report</Button>
  </form></CardContent></Card>;
}
