import { useEffect, useRef, useState, type FormEvent } from "react";
import { createPortal, flushSync } from "react-dom";
import { Button } from "@/components/ui/button";
import { confirmLegacy, operationsClient as operations } from "@/lib/accessHttp";
import { saveAccessFile, useAccess, useAccessOperation } from "./AccessContext";

type Status = {health?:{failures:string[];frozen:boolean;gaps:number;backlog:number;oldest?:string;last_success?:string};admin:boolean;available:boolean;authority:string;actions:string[];expires:string;now:string};
type Ref = {id:string;version:number};
type Incident = Ref & {code:string;priority:number;phase:string;opened:string;due?:string;review:boolean;owner:string|null;team:string};
type Signal = {id:string;version:string;kind:string};
type Task = Ref & {code:string;status:string;due:string};
type Detail = Incident & {changed:boolean;tasks:Task[];signals:Signal[];actions:string[];outcome?:string;clocks:{goal:string;state:string;due?:string;original?:string}[]};
type Preview = {ref:string;digest:string;purpose:string;expires:string;count:number;before:object[];after:object;path:string;key:string};
type Fact = {seq:number;kind:string;note?:string;at:string};
const field="block my-1 rounded-md border bg-background text-sm px-2 py-2 w-full min-w-0";
const stack="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 items-end";
const card="border bg-card rounded-lg p-4 space-y-3 min-w-0 break-words";
import { formatDateTime, TIME_ZONE_HINT } from "@/lib/datetime";
const metrics: Record<string,string> = {
 K01:"Open incidents", K02:"Priority mix", K03:"Age in seconds", K04:"Missed targets",
 K05:"Time to acknowledge", K06:"Time to start", K07:"Time to fix", K08:"Verification",
 K09:"Reopened within 30 days", K10:"Workload", K11:"Daily changes", K12:"Risk decisions",
 K13:"First signal to declaration", K14:"Timed cycles",
};
function Values({data}:{data:unknown}){
 if(data===null||data===undefined)return <span>Insufficient data</span>;
 if(typeof data!=="object")return <span className="font-mono tabular-nums">{String(data)}</span>;
 const items=Object.entries(data);
 if(!items.length)return <span>No records</span>;
 return <dl>{items.map(([name,value])=><div key={name} className="border-t py-1"><dt className="text-sm text-muted-foreground">{name.replaceAll("_"," ")}</dt><dd className="pl-2"><Values data={value}/></dd></div>)}</dl>;
}
const when=(s?:string)=>{
 if(!s)return "Not set";
 const utcTime=formatDateTime(s);
 try {
   const zone=Intl.DateTimeFormat().resolvedOptions().timeZone;
   if(!zone||zone==="UTC")return utcTime;
   const local=new Intl.DateTimeFormat("en-GB",{timeZone:zone,day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit",second:"2-digit",timeZoneName:"longOffset"});
   return utcTime+" · "+local.format(new Date(s))+" ("+zone+")";
 } catch {return utcTime;}
};
const target=({id,version}:Ref)=>({id,version});
const iso=(s:string)=>new Date(s).toISOString();
const period=()=>({start:new Date(Date.now()-30*86400000).toISOString(),end:new Date(Date.now()-2000).toISOString()});

export function Operations(){
 const access=useAccess();
 if(access.kind!=="ready"||!access.profile.operations)return null;
 // The rest of the page is already focusable while the session is checked.
 // Append the trigger after it so keyboard users can reach it on the first pass.
 return createPortal(<Workspace/>,document.body);
}

function Workspace(){
 const start=useAccessOperation();
 const [status,setStatus]=useState<Status>();
 const [open,setOpen]=useState(false);
 const [notice,setNotice]=useState("");
 const [view,setView]=useState("Incidents");
 const [rows,setRows]=useState<Incident[]>([]);
 const [next,setNext]=useState<string>();
 const [picked,setPicked]=useState<Ref[]>([]);
 const [detail,setDetail]=useState<Detail>();
 const [facts,setFacts]=useState<Fact[]>([]);
 const [signals,setSignals]=useState<Signal[]>([]);
 const [preview,setPreview]=useState<Preview>();
 const [report,setReport]=useState<Record<string,unknown>>();
 const [query,setQuery]=useState<object>({});
 const panel=useRef<HTMLDialogElement>(null);
 const button=useRef<HTMLButtonElement>(null);
 const [reset,setReset]=useState(0);
 const generation=useRef(0);
 const inflight=useRef<AbortController>();
 function clear(){
   generation.current++; inflight.current?.abort();setRows([]);setNext(undefined);setPicked([]);setSignals([]);setPreview(undefined);
   setReport(undefined);setDetail(undefined);setQuery({});setFacts([]);setReset(x=>x+1);
 }
 function hide(){clear();setStatus(undefined);setOpen(false);setNotice("");}
 useEffect(()=>{
   let alive=true, old="", timer:number|undefined, controller:AbortController|undefined;
   function stop(){
     controller?.abort();window.clearTimeout(timer);old="";
     flushSync(hide);
   }
   async function check(){
     if(document.hidden||!alive)return;
     controller?.abort(); window.clearTimeout(timer);
     const current=controller=new AbortController();
     try{
       const {data}=await operations.status<Status>({signal:current.signal,timeout:5000});
       if(!alive||current.signal.aborted)return;
       if(old&&old!==data.authority) hide();
       old=data.authority;
       setStatus(data);
       const left=Date.parse(data.expires)-Date.parse(data.now);
       timer=window.setTimeout(()=>{if(left<=20000)stop();void check();},Math.max(1,Math.min(20000,left)));
     }catch{if(!current.signal.aborted&&alive)stop();}
   }
   const visible=()=>{stop();if(!document.hidden)void check();};
   document.addEventListener("visibilitychange",visible);
   window.addEventListener("pagehide",stop);window.addEventListener("pageshow",visible);
   window.addEventListener("offline",stop);window.addEventListener("online",visible);window.addEventListener("focus",visible);
   void check();
   return ()=>{alive=false;controller?.abort();window.clearTimeout(timer);
     document.removeEventListener("visibilitychange",visible);window.removeEventListener("pagehide",stop);
     window.removeEventListener("pageshow",visible);window.removeEventListener("offline",stop);
     window.removeEventListener("online",visible);window.removeEventListener("focus",visible);};
 },[]);
 useEffect(()=>{if(open)panel.current?.showModal();else panel.current?.close();},[open]);
 useEffect(()=>{if(!preview)return;const t=window.setTimeout(()=>setPreview(undefined),Math.max(1,Date.parse(preview.expires)-Date.now()));return()=>window.clearTimeout(t);},[preview]);
 if(!status||(!status.admin&&!status.actions.length))return null;
 const can=(k:string)=>(detail?.actions??status.actions).includes(k);
 async function run(fn:(signal:AbortSignal)=>Promise<void>){
   inflight.current?.abort(); const {signal}=inflight.current=start(); const serial=generation.current; setNotice("");
   try{await fn(signal);}catch{if(!signal.aborted&&generation.current===serial){clear(); setNotice("Access or data changed. Reload the list before trying again.");}}
 }
 function list(name:string,filter:object={},cursor?:string){
   clear();setView(name);setQuery(filter);
   if(!["Incidents","My queue","Review"].includes(name))return;
   void run(async signal=>{
     const {data}=await operations.incidents<Incident>(name==="My queue",{...filter,review:name==="Review",cursor},{signal});
     if(!signal.aborted){setRows(data.items);setNext(data.cursor);}
   });
 }
 function inspect(id:string){
   clear();
   void run(async signal=>{
     const {data}=await operations.detail<Detail & {timeline:{items:Fact[]}}>(id,{signal});
     if(!signal.aborted){setDetail(data);setFacts(data.timeline.items);}
   });
 }
 function previewAction(path:string,body:object){
   const key=crypto.randomUUID();
   void run(async signal=>{
     const {data}=await operations.preview<Preview>(path,body,{signal,headers:{"Idempotency-Key":key}});
     if(!signal.aborted)setPreview({...data,key,path});
   });
 }
 function submit(e:FormEvent<HTMLFormElement>){
   e.preventDefault();
   const form=e.currentTarget, data=new FormData(form);
   const value=(key:string)=>String(data.get(key)??"").trim();
   const op=value("action");
   const reason=value("reason")||"manual_review";
   const ids=(key:string)=>value(key).split(/[ ,]+/).filter(Boolean);
   const rating={impact:value("impact"),urgency:value("urgency"),priority:Number(value("priority")),reason};
   const targets=detail?[target(detail)]:picked;
   const team=value("team")||undefined,person=value("person")||undefined;
   const proof=value("proof")||undefined;
   if(op==="confirm"&&preview){
     const p=preview;form.reset();setPreview(undefined);
     void run(async signal=>{
       const receipt=await confirmLegacy({purpose:p.purpose,challenge:p.digest},value("password"),value("otp"),signal);
       if(signal.aborted)return;
       const file=p.path==="exports";
       const result=await operations.apply(p.path,{ref:p.ref,digest:p.digest},{signal,headers:{"Idempotency-Key":p.key,"X-Reauthentication-Receipt":receipt.receipt}});
       if(signal.aborted)return;
       if(file&&result.data instanceof Blob&&String(result.headers["content-type"]).startsWith("text/csv"))saveAccessFile(result.data,"incidents.csv");
       list("Incidents");
     });return;
   }
   if(op==="find"){list(view,{code:value("code")||undefined,priority:Number(value("priority"))||undefined,archived:data.has("archived"),overdue:data.has("overdue"),team});return;}
   if(op==="signals"){void run(async signal=>{const {data:r}=await operations.signals<Signal>({kind:value("kind"),asset:value("asset")||undefined},{signal});if(!signal.aborted)setSignals(r.items);});return;}
   if(op==="freeze"||op==="reconcile"||op==="replay"){
     previewAction("recovery",{kind:op,reason,...(op==="freeze"?{}:{proof})});return;
   }
   if(op==="sla_version"){previewAction("policies",{kind:op,reason,coordinators:ids("coordinators"),levels:[1,2,3,4].map(n=>ids("l"+n).map(Number))});return;}
   if(op==="grant"||op==="revoke"){previewAction("access",{kind:op,reason,person,assets:ids("assets"),actions:data.getAll("right")});return;}
   if(op==="csv"){previewAction("exports",{kind:op,reason,query:period()});return;}
   if(op==="priority"){previewAction(targets.length>1?"batches":"priorities",{kind:op,reason,targets,rating});return;}
   if(op==="assign"){previewAction(targets.length>1?"batches":"assignments",{kind:op,reason,targets,person,team});return;}
   if(["reopen","archive","unarchive","resolve_conflict"].includes(op)){previewAction(op==="resolve_conflict"?"links":"cycles",{kind:op,reason,targets,proof});return;}
   if(["risk_propose","accept_risk","accept_duplicate","accept_false_positive","deny","reject","verify_and_close","reconsider"].includes(op)){
     previewAction("decisions",{kind:op,reason,targets,proof,until:value("until")?iso(value("until")):undefined});return;
   }
   void run(async signal=>{
     const task=detail?.tasks.find(t=>t.id===value("task"));
     const headers={"Idempotency-Key":crypto.randomUUID(),...(detail?{"If-Match":'"'+detail.version+'"'}:{})};
     const body=op==="declare"?{...rating,team,signals:signals.filter(s=>data.getAll("signal").includes(s.id))}:
       {kind:op,reason,proof,version:detail?.version,note:value("note")||undefined,task_version:task?.version,
        parent:value("parent")||undefined,dependency:value("dependency")||undefined,due:value("due")?iso(value("due")):undefined,
        next_check:value("check")?iso(value("check")):undefined,outcome:value("outcome")||undefined,canonical:value("canonical")||undefined};
     const result=await operations.change(op,detail?.id,task?.id,body,{signal,headers});
     if(!signal.aborted)inspect(result.data.id);
   });
 }
 const close=()=>{clear();setOpen(false);button.current?.focus();};
 const input=(name:string,label:string,type="text",required=false)=><label key={name}>{label}<input className={field} name={name} type={type} required={required}/></label>;
 const options=(name:string,label:string,items:string[])=><label>{label}<select className={field} name={name}>{items.map(x=><option key={x} value={x}>{x||"Any"}</option>)}</select></label>;
 const action=(op:string,label:string)=><><input type="hidden" name="action" value={op}/><Button type="submit">{label}</Button></>;
 const classification=<>{options("impact","Impact",["high","medium","low"])}{options("urgency","Urgency",["immediate","soon","routine"])}{options("priority","Priority",["1","2","3","4"])}</>;
 const assign=<> <form className={stack} onSubmit={submit}>{input("team","Manual group ID")}{input("person","Operator ID")}{action("assign","Preview assignment")}</form>
 {can("prioritize")&&<form className={stack} onSubmit={submit}>{classification}{action("priority","Preview priority")}</form>}</>;
 return <><Button ref={button} variant="outline" className="fixed right-4 bottom-4 z-30" onClick={()=>{setOpen(true);list("Incidents");}}>Operations</Button>
 <dialog ref={panel} aria-label="Operations" className="m-auto w-[min(96vw,72rem)] max-h-[92dvh] overflow-auto rounded-xl bg-background text-foreground shadow-xl backdrop:bg-black/50" onCancel={close}>
 <div key={reset} className="space-y-4 p-4 sm:p-6 text-sm">
 <div className="flex items-center justify-between"><h2 className="font-semibold text-xl">Operations</h2><small>{TIME_ZONE_HINT}</small><Button variant="outline" onClick={close}>Close</Button></div>
 <nav className="flex gap-2 flex-wrap">{["My queue","Incidents","Review",...(can("create")?["Declare"]:[]),...(can("metrics")?["Reports"]:[]),...(status.admin?["Settings"]:[])].map(v=><Button key={v} variant={view===v?"default":"outline"} onClick={()=>list(v)}>{v}</Button>)}</nav>
 <div role="status">{notice}{!status.available&&" Changes unavailable. Only authorized history and recovery remain accessible."}</div>
 {preview?<form onSubmit={submit} className={card}><h3>Confirm changes · {preview.count}</h3><pre className="whitespace-pre-wrap break-all">{JSON.stringify({before:preview.before,after:preview.after},null,2)}</pre>
 {input("password","Password","password",true)}{input("otp","Authenticator code","text",true)}{action("confirm","Confirm and apply")} <Button type="button" variant="outline" onClick={()=>setPreview(undefined)}>Cancel</Button></form>:
 detail?<section className={card}>
 <Button variant="outline" onClick={()=>list("Incidents")}>Back to incidents</Button>
 <h3 className="font-semibold">{detail.code} · P{detail.priority} · {detail.phase} {detail.outcome}</h3>
 <p>Owner {detail.owner||"Unassigned"} · Group {detail.team}</p>
 {(detail.review||detail.changed)&&<p role="alert">New information requires review</p>}
 <div className={stack}>{detail.clocks.map(c=><div key={c.goal} className={card}><strong>{c.goal} · {c.state}</strong><div>{when(c.due)}</div><small>Original {when(c.original)}</small></div>)}</div>
 <details><summary>Source references</summary>{detail.signals.map(s=><p key={s.id}>{s.kind} · {s.id}</p>)}</details>
 {can("coordinate")&&assign}
 <form className={stack} onSubmit={submit}>{options("action","Decision",["ack","start","wait","pause","resume","comment","submit","reject","verify_and_close","propose","accept_false_positive","accept_duplicate","risk_propose","accept_risk","deny","reconsider","escalate","archive","unarchive","reopen","new_observation","resolve_conflict"])}
 {input("reason","Reason code","text",true)}{input("proof","Internal evidence ID")}{input("check","Review at","datetime-local")}{input("until","Risk expiry","datetime-local")}
 {options("outcome","Proposed exception",["","false_positive","duplicate"])}{input("canonical","Canonical incident ID")}{can("sensitive")&&input("note","Internal note")}<Button>Continue</Button></form>
 <h4 className="font-medium">Tasks</h4>{detail.tasks.map(t=><p key={t.id}>{t.code} · {t.status} · {when(t.due)} · {t.id}</p>)}
 {can("work")&&<form className={stack} onSubmit={submit}>{options("action","Task action",["create","take","block","complete","return","cancel","dependency"])}{options("task","Task ID",["",...detail.tasks.map(x=>x.id)])}
 {input("reason","Task or result code","text",true)}{input("parent","Parent ID")}{input("dependency","Prerequisite ID")}{input("due","Due","datetime-local")}{input("check","Review at","datetime-local")}{input("proof","Evidence ID")}<Button>Update task</Button></form>}
 <h4 className="font-medium">History</h4>{facts.map(f=><p key={f.seq}>{f.seq} · {f.kind} · {when(f.at)} {f.note}</p>)}</section>:
 view==="Settings"?<div className={card}>
 {status.health&&<section aria-label="Local delivery health" className="space-y-2 break-words">
 <h3>Delivery and recovery</h3>
 <p>{status.health.frozen?"Frozen":"Open"} · {status.health.backlog} overdue items · {status.health.gaps} unresolved links</p>
 <p>Oldest due {when(status.health.oldest)} · Last delivery {when(status.health.last_success)}</p>
 {status.health.failures.map(id=><form key={id} onSubmit={submit}><input name="proof" type="hidden" value={id}/><code>{id}</code> {action("replay","Review failed delivery")}</form>)}
 <form onSubmit={submit}>{action("freeze",status.health.frozen?"Preview new freeze":"Preview freeze")}</form>
 {status.health.frozen&&<form onSubmit={submit}>{input("proof","Host reconciliation ID","text",true)}{action("reconcile","Preview recovery")}</form>}
 </section>}
 <form onSubmit={submit} className={stack}>{options("action","Access",["grant","revoke"])}{input("person","Person ID","text",true)}{input("assets","Asset IDs","text",true)}
 {["read","create","work","coordinate","prioritize","verify","risk","export","metrics","sensitive"].map(k=><label key={k}><input name="right" type="checkbox" value={k}/> {k}</label>)}<Button>Preview access</Button></form>
 <h3>24×7 deadlines in seconds · reaction, start, fix, verification</h3><form onSubmit={submit} className={stack}>{[1,2,3,4].map(n=>input("l"+n,"P"+n,"text",true))}{input("coordinators","Two coordinator IDs","text",true)}{action("sla_version","Preview policy")}</form></div>:
 view==="Declare"?<div className={card}><form onSubmit={submit} className={stack}>{options("kind","Source",["findings","breaches","phishing","dns","exposure"])}{input("asset","Asset ID")}{action("signals","Find signals")}</form>
 <form onSubmit={submit} className="space-y-3">{signals.map(s=><label key={s.id} className="block break-all"><input type="checkbox" name="signal" value={s.id}/> {s.kind} · {s.id}</label>)}
 <div className={stack}>{classification}{input("reason","Impact code","text",true)}{input("team","Group ID","text",true)}{action("declare","Declare incident")}</div></form></div>:
 view==="Reports"?<div className={card}><h3>Last 30 days · UTC</h3>{["management","technical"].map(audience=><Button variant="outline" key={audience} onClick={()=>void run(async signal=>{const r=await operations.reports({...period(),audience},{signal});if(!signal.aborted)setReport(r.data.values);})}>{audience}</Button>)}
 {can("export")&&<form onSubmit={submit}>{action("csv","Preview CSV")}</form>}
 <div className={stack}>{Object.entries(report??{}).map(([k,v])=><div key={k} className={card}><strong>{metrics[k]??k}</strong><Values data={v}/></div>)}</div></div>:
 <><form className={stack} onSubmit={submit}>{input("code","Incident code")}{options("priority","Priority",["","1","2","3","4"])}{input("team","Group ID")}
 <label><input type="checkbox" name="overdue"/> Overdue</label><label><input type="checkbox" name="archived"/> Archived</label>{action("find","Search")}</form>
 {picked.length>0&&assign}
 {rows.map(i=><article key={i.id} className={card}>{can("coordinate")&&<input type="checkbox" aria-label={"Select "+i.code} checked={picked.some(x=>x.id===i.id)} onChange={e=>setPicked(e.target.checked?[...picked,target(i)]:picked.filter(x=>x.id!==i.id))}/>} <button className="underline break-all" onClick={()=>inspect(i.id)}>{i.code}</button><p>P{i.priority} · {i.phase} · {i.review?"Review required":"Current"}</p><p>Next target {when(i.due)}</p></article>)}
 {next&&<Button onClick={()=>list(view,query,next)}>Next page</Button>}</>}
 </div></dialog></>;
}
