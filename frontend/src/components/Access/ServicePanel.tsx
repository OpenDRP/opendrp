import { useEffect, useRef, useState, type FormEvent } from "react";
import { flushSync } from "react-dom";
import { Link, useLocation } from "react-router";
import { serviceClient } from "@/lib/accessHttp";
import { Button } from "@/components/ui/button";
import { useAccess } from "./AccessContext";

type Mode = "provider" | "customer" | "representative";
type Command = Record<string, string | number>;
type Summary = { ref: string; code: string; state: string; version: number };
type Ticket = { ref: string; state: string; operator: string; purpose: string; ends: string };
type Preview = { preview: string; action: string; state: string; impact: string; expires: string };
type Projection = {code: string; priority: number; state: string; due: string | null};
const field = "w-full rounded-md border bg-background px-3 py-2 text-sm";
const panel = "space-y-3 rounded-lg border p-4 min-w-0 bg-card break-words";
const uuid = /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i;
const common = ["confirm", "revoke", "suspend", "resume", "isolate", "rotate", "terminate"];
const provider = ["register", "offer", "reserve", "assign", "release", ...common];
const customer = ["enroll", "bind", "accept", "transfer", ...common];

export function ServicePanel() {
  const access = useAccess();
  const { pathname } = useLocation();
  if (access.kind !== "ready" || !access.profile.service) return null;
  if (pathname === "/security") return null;
  if (access.profile.service === "customer" && pathname !== "/service") return <Link className="underline" to="/service">Service agreement</Link>;
  const p = access.profile;
  return <Workspace mode={access.profile.service} admin={p.administrator}
    key={[p.installation,p.subject,p.revision,p.service].join(":")} />;
}

export function Workspace({mode,admin}:{mode:Mode;admin:boolean}) {
  const isProvider = mode === "provider";
  const restricted = mode === "representative";
  const choices = isProvider ? (admin ? [...provider,"request","approve"] : ["request","approve","revoke"]) : customer;
  const [op,setOp] = useState(choices[0]);
  const [rows,setRows] = useState<Summary[]>([]);
  const [tickets,setTickets] = useState<Ticket[]>([]);
  const [pair,setPair] = useState<Summary>();
  const [decision,setDecision] = useState<{body:Command;plan:Preview}>();
  const [notice,setNotice] = useState("");
  const [secret,setSecret] = useState("");
  const [grant,setGrant] = useState("");
  const [view,setView] = useState<Projection>();
  const [end,setEnd] = useState(0);
  const [busy,setBusy] = useState(false);
  const [version,setVersion] = useState(0);
  const [cursor,setCursor] = useState("");
  const [capacity,setCapacity] = useState("");
  const last = useRef<AbortController>();
  const focus = useRef<HTMLHeadingElement>(null);
  function cancel() {last.current?.abort();last.current=undefined;}
  function clear(){
    cancel(); setSecret("");setGrant("");setView(undefined);setDecision(undefined);
    setNotice("");setRows([]);setPair(undefined);setTickets([]);setBusy(false);
    setCursor("");setCapacity("");setEnd(0);setVersion(v=>v+1);
  }
  useEffect(()=>{
    const erase = () => flushSync(clear);
    for(const event of ["pagehide","pageshow","offline","blur"])window.addEventListener(event,erase);
    document.addEventListener("visibilitychange",erase);
    const escape=(e:KeyboardEvent)=>{if(e.key==="Escape"){erase();focus.current?.focus();}};
    window.addEventListener("keydown",escape);
    return ()=>{
      cancel();
      for(const event of ["pagehide","pageshow","offline","blur"])window.removeEventListener(event,erase);
      document.removeEventListener("visibilitychange",erase);
      window.removeEventListener("keydown",escape);
    };
  },[]);
  useEffect(()=>{if(decision || secret)focus.current?.focus();},[decision,secret]);
  async function run(task:(signal:AbortSignal)=>Promise<void>){
    cancel();
    const controller=new AbortController();last.current=controller;
    setBusy(true);setSecret("");setNotice("");
    try{await task(controller.signal);}
    catch{if(!controller.signal.aborted){clear();setNotice("Access unavailable. Check the current state before retrying.");}}
    finally{if(!controller.signal.aborted)setBusy(false);}
  }
  useEffect(()=>{
    if(!grant)return;
    const tick=()=>{
      if(document.hidden || Date.now()>=end){clear();return;}
      void run(async signal=>{
        const {data}=await serviceClient.projection(grant,signal);
        if(!signal.aborted && Date.now()<end)setView(data);
      });
    };
    tick();
    const poll=window.setInterval(tick,15000);
    const expire=window.setTimeout(clear,Math.max(0,end-Date.now()));
    return ()=>{clearInterval(poll);clearTimeout(expire);cancel();};
  },[grant,end]);
  async function load(next=""){
    clear();
    await run(async signal=>{
      if(isProvider){
        const res=await serviceClient.customers(next,signal);
        if(signal.aborted)return;
        setRows(res.data.items);setCursor(res.data.cursor||"");
        if(admin){
          const {data}=await serviceClient.capacity(signal);
          if(!signal.aborted)setCapacity(data.used+" of "+data.limit+" seats held · "+data.reserved+" reserved");
        }
      }else{
        const {data}=await serviceClient.status(signal);
        if(signal.aborted)return;
        if(data.link)setPair({ref:data.link,state:data.state,version:data.version,code:"Local agreement"});
        setTickets(data.requests||[]);setNotice(data.quarantine?"Quarantined":data.state);
      }
    });
  }
  function select(row:Summary){
    setPair(row);setTickets([]);setDecision(undefined);setVersion(v=>v+1);
    if(!admin)void run(async signal=>{
      const {data}=await serviceClient.requests(row.ref,signal);
      if(!signal.aborted)setTickets(data);
    });
  }
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();
    const form=e.currentTarget;
    const values=Object.fromEntries(new FormData(form)) as Record<string,string>;
    form.reset();
    void run(async signal=>{
      if(restricted || values.meeting){
        if(!uuid.test(values.grant))throw Error();
        const {data}=await serviceClient.exchange(restricted,
          restricted?{grant:values.grant,code:values.code}:{grant:values.grant},signal);
        if(signal.aborted)return;
        if(restricted){setEnd(Date.parse(data.expires));setGrant(values.grant);}
        else setSecret(data.code??"");
      }else if(!decision){
        const body:Command={key:crypto.randomUUID(),op,...values,version:Number(values.version)};
        if(values.minutes)body.minutes=Number(values.minutes);
        const {data}=await serviceClient.preview(isProvider,body,signal);
        if(!signal.aborted)setDecision({body,plan:data});
      }else{
        const proof={command:decision.body,preview:decision.plan.preview};
        const {data}=await serviceClient.confirm(isProvider,{...proof,password:values.password,code:values.code},signal);
        if(signal.aborted)return;
        const result=await serviceClient.apply(isProvider,decision.body.op==="isolate",proof,{signal,headers:{"X-Reauthentication-Receipt":data.receipt}});
        if(signal.aborted)return;
        clear();setNotice("Recorded · "+result.data.state+" · version "+result.data.version+" · "+(result.data.person??result.data.request??result.data.operator??""));
        if(result.data.secret)setSecret(result.data.secret);
      }
    });
  }
  const input=(label:string,name:string,type="text",value?:string|number)=>
    <label className="block text-sm">{label}<input required className={field} type={type} name={name} defaultValue={value} autoComplete="off"/></label>;
  return <main className="mx-auto max-w-3xl p-4 space-y-4 break-all">
    <header className="flex justify-between gap-3 flex-wrap"><h1 tabIndex={-1} ref={focus} className="text-xl font-semibold">
      {restricted?"Approved case":isProvider?"Customers":"Service agreement"}</h1>
      <Link to="/security" className="underline">My security</Link><Link to="/logout" className="underline">Logout</Link></header>
    <p role="status">{busy?"Checking access…":notice}</p>
    {secret&&<section className={panel}><strong>Shown once</strong><p className="font-mono break-all">{secret}</p><Button onClick={clear}>Hide</Button></section>}
    {!restricted&&<>
      <section className={panel}>
        <Button disabled={busy} onClick={()=>void load()}>Check current state</Button>
        {capacity&&<p>{capacity}</p>}
        {rows.map(row=><button key={row.ref} className="block w-full border-t py-2 text-left" onClick={()=>select(row)}>{row.code} · {row.state}</button>)}
        {cursor&&<Button onClick={()=>void load(cursor)}>Next</Button>}
        {pair&&<p>{pair.code} · {pair.state} · version {pair.version}</p>}
        {tickets.length>0&&<h2>Requests</h2>}
        {tickets.map(t=><article key={t.ref} className="border-t pt-2"><p>{t.purpose} · {t.state} · {t.ends}</p><p>Operator {t.operator}</p><p>Request {t.ref}</p></article>)}
      </section>
      {decision?<form className={panel} onSubmit={submit}>
        <h2>Review {decision.plan.action}</h2><p>{decision.plan.state} · {decision.plan.impact} · expires {decision.plan.expires}</p>
        {Object.entries(decision.body).filter(([key])=>key!=="key").map(([key,value])=><p key={key}>{key} · {value}</p>)}
        {input("Local password","password","password")}{input("Authenticator code","code","password")}
        <Button disabled={busy}>Confirm and apply</Button> <Button type="button" variant="outline" onClick={clear}>Cancel</Button>
      </form>:<form key={version} className={panel} onSubmit={submit}>
        <label>Action<select className={field} value={op} onChange={e=>setOp(e.target.value)}>{choices.map(x=><option key={x}>{x}</option>)}</select></label>
        {input("Agreement reference","link","text",pair?.ref)}
        {input("Expected version","version","number",pair?.version??0)}
        {["enroll","bind","accept","approve","register","revoke","transfer","release"].includes(op)&&input(op==="register"?"Mandate":op==="revoke"?"Operator reference":["transfer","release"].includes(op)?"Evidence reference":"Request reference","ref")}
        {op==="enroll"&&input("New local email","email","email")}
        {["bind","assign"].includes(op)&&input("Verified local person","person")}
        {op==="assign"&&<>{input("Team reference","team")}{input("End (UTC, ISO 8601)","until")}
        <label>Duty<select className={field} name="permission"><option>operator</option><option>supervisor</option></select></label></>}
        {op==="accept"&&input("Local case reference","incident")}
        {["request","accept"].includes(op)&&input("Minutes","minutes","number",15)}
        {op==="request"&&<label>Purpose<select className={field} name="purpose"><option>review</option><option>urgent</option></select></label>}
        <Button disabled={busy}>Preview</Button>
      </form>}
    </>}
    {(isProvider||restricted)&&!decision&&!grant&&<form key={"session"+version} className={panel} onSubmit={submit}>
      <input type="hidden" name="meeting" value="yes"/>{input("Approved request","grant")}
      {restricted&&input("Meeting code","code","password")}
      <Button disabled={busy}>{restricted?"Open once":"Create meeting code"}</Button>
    </form>}
    {view&&<article className={panel}><h2>{view.code}</h2><p>{view.state} · Priority {view.priority}</p><p>Next due {view.due??"Not set"}</p><Button onClick={clear}>Hide case</Button></article>}
  </main>;
}
