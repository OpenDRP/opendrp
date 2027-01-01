import { useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { flushSync } from "react-dom";
import { Link } from "react-router";
import { useAuthStore } from "@/store/auth";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { OidcContinuation, isOidcSession } from "./OidcContinuation";
import { CustomerSettings } from "./CustomerSettings";
import { openScreen, type Context, type Screen, type RecordRow, type Page, type Preview, type Applied, type Control } from "./customerClient";

const names = {
  overview:"My service", asset:"Assets", finding:"Findings", case:"Cases", reports:"Documents",
  tickets:"Requests", notifications:"Updates", admin:"Administration"
};
type Section = keyof typeof names;
type Outcome = {onTime:number; late:number; closed:number; pending:number; unspecified:number};
type Overview = {outcomes?:Record<string,Outcome>; counts: Record<string,number>; asOf:string; contact?:string};
type Pending = {path:string; body:Record<string,unknown>; proof:Preview; file:boolean};
type Theme = {name:string; palette:string; slots:string[]};
const words = (x?:string)=> x?.replaceAll("_"," ");
import { formatDateTime as date, TIME_ZONE_HINT } from "@/lib/datetime";
function actions(status?:string,role?:string) {
  if (role==="member") return status==="waiting"?["clarify"]:status==="proposed"?["accept","dispute"]:[];
  switch(status) {
    case "assigned":return ["handover","ask"];
    case "handed_over":return ["respond","ask"];
    case "disputed":return ["respond"];
    case "in_progress":return ["ask","propose"];
    default:return [];
  }
}

export function CustomerWorkspace() {
  const key=useAuthStore(s=>JSON.stringify([s.user?.id,s.user?.role,s.sessionVersion]));
  return <Workspace key={key}/>;
}

function Workspace() {
  const admin=useAuthStore(s=>s.user?.role==="admin");
  const [screen,show]=useState<Screen>();
  const [customer,identify]=useState<Context>();
  const [control,controls]=useState<Control>();
  const [generation,retry]=useState(0);
  const [error,fail]=useState(false);
  useLayoutEffect(()=>{
    const live=openScreen();
    let timer:number | undefined;
    let stamp:string | undefined;
    function close() {
      live.close();
      window.clearTimeout(timer);
      show(undefined); identify(undefined); controls(undefined); fail(true);
    }
    const hide=()=>flushSync(close);
    const open=()=>{if(document.visibilityState!=="hidden" && navigator.onLine)retry(v=>v+1);};
    const visibility=()=>document.visibilityState==="hidden"?hide():open();
    const bus=typeof BroadcastChannel!=="undefined"?new BroadcastChannel("opendrp-customer-reset"):undefined;
    if(bus) bus.onmessage=hide;
    window.addEventListener("pagehide",hide);
    window.addEventListener("offline",hide);
    window.addEventListener("online",open);
    window.addEventListener("pageshow",open);
    document.addEventListener("visibilitychange",visibility);
    const unsubscribe=useAuthStore.subscribe((s,old)=>{
      if(!s.token || s.sessionVersion!==old.sessionVersion || s.user?.id!==old.user?.id || s.user?.role!==old.user?.role) {
        hide(); bus?.postMessage("reset");
      }
    });
    async function verify(){
      try {
        const start=Date.now();
        timer=window.setTimeout(close,stamp?1000:10000);
        const context = admin ? undefined : await live.request<Context>("me");
        const record = admin ? await live.request<Control>("admin/query",{}) : undefined;
        if(!live.current()) return;
        const next=JSON.stringify([context?.screen, context?.online,record?.version,record?.period,record?.frozen]);
        if(stamp && stamp!==next) return close();
        stamp=next;
        const ttl=context?new Date(context.until).getTime()-Date.now():Infinity;
        const delay=Math.min(9000+start-Date.now(),ttl);
        if(!(delay>0))return close();
        identify(context);controls(record);show(live);fail(false);
        window.clearTimeout(timer);
        timer=window.setTimeout(ttl<=delay ? close : verify,delay);
      } catch { if(live.current())close(); }
    }
    if(live.current()) void verify(); else close();
    return ()=>{
      window.clearTimeout(timer);live.close();unsubscribe();bus?.close();
      window.removeEventListener("pagehide",hide);
      window.removeEventListener("offline",hide);
      window.removeEventListener("online",open);
      window.removeEventListener("pageshow",open);
      document.removeEventListener("visibilitychange",visibility);
    };
  },[admin,generation]);
  function reset(refresh=false) {
    screen?.close(); show(undefined);controls(undefined);identify(undefined);fail(!refresh);
    if(refresh)retry(v=>v+1);
  }
  return <main className="mx-auto max-w-5xl min-h-screen p-4 sm:p-8 space-y-6">
    <header className="flex justify-between gap-3 items-center border-b pb-4">
      <strong>OpenDRP</strong><Link className="underline" to="/logout" onClick={()=>reset()}>Sign out</Link>
    </header>
    {screen?<Desk screen={screen} user={customer} control={control} reset={reset}/>:
      <div className="space-y-3"><p role="status">{error?"Workspace closed. Verify your access to continue.":"Checking access…"}</p>
      {error && <Button onClick={()=>reset(true)}>Check access</Button>}</div>}
  </main>;
}

function Desk({screen,user,control,reset}:{screen:Screen; user?:Context; control?:Control; reset:(refresh?:boolean)=>void}) {
  const [tab,choose]=useState<Section>(control?"admin":user?.role==="coordinator"||!user?.online?"tickets":"overview");
  const [page,update]=useState<Page>();
  const [focus,setFocus]=useState<RecordRow>();
  const [overview,summary]=useState<Overview>();
  const [theme,style]=useState<Theme>();
  const [images,logos]=useState<string[]>([]);
  const [pending,review]=useState<Pending>();
  const [busy,setBusy]=useState(false);
  const [applied,done]=useState<Applied>();
  const [message,tell]=useState("");
  const [cursor,seek]=useState<string>();
  const dialog=useRef<HTMLDialogElement>(null);
  const active=useRef(false);
  const oidc=useAuthStore(s=>isOidcSession(s.token));
  const member=user?.role==="member";
  const support=user?.package==="support";
  const tabs:Section[]=control?["admin"]:!user?.online?["tickets"]:member?
    ["overview","asset","finding","case","reports",...(support?["tickets" as const]:[]),"notifications"]:
    ["tickets","notifications"];
  useLayoutEffect(()=>{
    if(!user?.online)return;
    let valid=true;
    const urls:string[]=[];
    void (async()=>{
      const theme=await screen.request<Theme>("appearance");
      for(const k of theme.slots){
        const blob=await screen.request<Blob>("appearance/"+encodeURIComponent(k),undefined,undefined,"image/png");
        if(!valid)return;
        urls.push(screen.object(blob));
      }
      if(valid){style(theme);logos(urls);}
    })().catch(()=>{if(valid && screen.current()) reset();});
    return ()=>{valid=false;urls.forEach(screen.drop);};
  },[screen,user?.online]);
  useLayoutEffect(()=>{
    let valid=true;
    update(undefined);summary(undefined);setFocus(undefined);tell("");
    void (async()=>{
      if(tab==="admin") return;
      if(tab==="overview") {
        const data=await screen.request<Overview>("overview");
        if(valid)summary(data);
        return;
      }
      let value:Page;
      if(tab==="tickets")value=await screen.request<Page>("tickets"+(cursor?"?cursor="+encodeURIComponent(cursor):""));
      else if(tab==="notifications")value={items:await screen.request<RecordRow[]>("notifications")};
      else if(tab==="reports")value=await screen.request<Page>("reports/query",{cursor});
      else value=await screen.request<Page>("cards/query",{kind:tab,cursor});
      if(valid)update(value);
    })().catch(()=>{if(valid && screen.current())reset();});
    return ()=>{valid=false;};
  },[tab,screen,cursor]);
  useLayoutEffect(()=>{if(pending)dialog.current?.showModal();},[pending]);
  async function run(job:()=>Promise<void>) {
    if(active.current || !screen.current())return;
    active.current=true;setBusy(true);
    try {await job();}catch{if(screen.current())reset();}
    finally {active.current=false;setBusy(false);}
  }
  function prepare(path:string,body:Record<string,unknown>,file=false) {
    void run(async()=>{
      const proof=await screen.request<Preview>(control?"admin/preview":path+"?preview=true",body);
      review({proof,path,body,file});
    });
  }
  function confirm(event:FormEvent<HTMLFormElement>){
    event.preventDefault();
    if(!pending)return;
    const {proof}=pending;
    const data=new FormData(event.currentTarget);
    event.currentTarget.reset();
    void run(async()=>{
      const {receipt}=await screen.request<{receipt:string}>("confirm"+(control?"?control=true":""),{
        purpose:proof.purpose??"identity",challenge:proof.challenge,password:data.get("password"),code:data.get("code")
      });
      await apply(pending,receipt);
    });
  }
  async function apply({path,body,proof,file}:Pending,receipt:string) {
      if(file) {
        const blob=await screen.request<Blob>(path,body,receipt,"application/pdf");
        const url=screen.object(blob);
        const a=document.createElement("a");a.href=url;a.download="report.pdf";a.click();
        window.setTimeout(()=>screen.drop(url),500);
        review(undefined);tell("Report downloaded.");
      } else if(control){
        const result=await screen.request<Applied>(path,{preview:proof.preview,command:body},receipt);
        review(undefined);done(result);
      } else {
        await screen.request(path,body,receipt);reset(true);
      }
  }
  function request(card?:string) {
    void run(async()=>{
      const data=await screen.request<RecordRow>("tickets",{key:crypto.randomUUID(),category:card?"verify":"clarify",card});
      setFocus(undefined);tell("Registered locally · "+data.ref);
    });
  }
  return <>
    <div className={"border-l-4 pl-4 space-y-1 "+(theme?.palette==="forest"?"border-emerald-600":"border-sky-600")}>
      {images.map((url,i)=><img className="inline max-w-28 max-h-12 mr-3" src={url} key={url} alt={theme?.slots[i]+" mark"}/>)}
      <p className="text-sm text-muted-foreground">{theme?.name??"Customer workspace"}</p>
      <h1 className="text-2xl font-semibold">{names[tab]}</h1>
      {user && <p>{user.online?words(user.package):"Connection unavailable · local history only"}</p>}
    </div>
    {tabs.length>1 && <nav aria-label="Workspace" className="flex flex-wrap gap-2">
      {tabs.map(t=><Button disabled={busy} key={t} variant={tab===t?"default":"outline"}
        aria-current={tab===t?"page":undefined} onClick={()=>{seek(undefined);choose(t);}}>{names[t]}</Button>)}
    </nav>}
    <p className="text-sm text-muted-foreground">{TIME_ZONE_HINT}</p>
    <p role="status" className="break-words">{busy?"Checking access…":message}</p>
    {control && (applied?<section className="space-y-3 break-all"><h2>Change recorded</h2>
      <p>{applied.ref}</p>{applied.invitation && <p>One-time invitation · expires {date(applied.expires!)}
        <br/><code>{applied.invitation}</code></p>}
      <Button onClick={()=>reset(true)}>Clear and continue</Button></section>:
      <CustomerSettings control={control} preview={body=>prepare("admin/apply",body)}
        isolate={()=>{if(window.confirm("Stop access for this installation?"))void run(async()=>{
          await screen.request("admin/isolate",{});reset(true);
        });}}/>)}
    {overview && <section className="space-y-4">
      <p>Approved items only · as of {date(overview.asOf)}</p>
      <div className="grid gap-4 sm:grid-cols-3">
        {Object.entries(overview.counts).map(([kind,total])=><button key={kind}
          className="rounded-lg border bg-card p-5 text-left focus-visible:ring-2" onClick={()=>choose(kind as Section)}>
          {names[kind as Section]}<span className="block text-3xl tabular-nums mt-2">{total}</span></button>)}
      </div>
      {overview.outcomes && <section className="space-y-3">
        <h2 className="font-semibold">My requests · last 30 days</h2>
        <p className="text-sm text-muted-foreground">Internal targets for requests registered in this period. Late counts include overdue work.</p>
        {Object.entries(overview.outcomes).map(([goal,row])=><div className="rounded-md bg-muted p-3" key={goal}>
          <strong>{goal==="reaction"?"First response":"Proposed result"}</strong>
          <p>{row.closed?row.onTime+" of "+row.closed+" completed targets on time":"Insufficient completed targets"}</p>
          <p>Late {row.late} · Pending {row.pending} · No target {row.unspecified}</p>
        </div>)}
      </section>}
      <p>Contact · {words(overview.contact)??"Local administrator"}</p>
    </section>}
    {support && user?.online && member && (overview || tab==="tickets") && <Button disabled={busy} onClick={()=>request()}>Request clarification</Button>}
    {page && !focus && <section className="space-y-3">
      {!page.items.length && <p>No available items.</p>}
      {page.items.map(row=><article key={row.ref} className="flex flex-wrap justify-between items-center gap-3 rounded-lg border p-4">
        <div className="space-y-1"><h2 className="font-semibold">{row.alias??words(row.category??row.template??row.kind??row.stage)}</h2>
          <p>{words(row.monitoring??row.level??row.priority??row.status)} {row.approvedAt && date(row.approvedAt)} {row.time && date(row.time)}</p>
          {tab==="tickets" && <p className="text-sm">Request {row.ref.slice(0,8)}</p>}
        </div>
        {tab==="reports"?<Button disabled={busy} onClick={()=>prepare("reports/"+row.ref+"/download",{},true)}>Download PDF</Button>:
          tab==="notifications"?<Button disabled={busy} onClick={()=>void run(async()=>{
            await screen.request("notifications/"+row.ref+"/seen",{});update({...page,items:page.items.filter(v=>v.ref!==row.ref)});
          })}>Mark read</Button>:
          tab==="tickets"?<Button disabled={busy} onClick={()=>void run(async()=>setFocus(await screen.request<RecordRow>("tickets/"+row.ref)))}>View timeline</Button>:
          support && <Button disabled={busy} onClick={()=>request(row.ref)}>Request review</Button>}
      </article>)}
      {cursor && <Button onClick={()=>seek(undefined)}>First page</Button>}
      {page.next && <Button onClick={()=>seek(page.next)}>Next page</Button>}
    </section>}
    {focus && <article className="rounded-lg border p-4 space-y-3">
      <Button variant="outline" onClick={()=>setFocus(undefined)}>Back to requests</Button>
      <h2 className="text-lg font-semibold">{words(focus.category)} · {words(focus.status)}</h2>
      {focus.priority && <p>Priority · {words(focus.priority)}</p>}
      {["reaction","result"].filter(kind => !focus.goals?.some(goal => goal.kind===kind)).map(kind=>
        <p key={kind}>{kind} · No target set</p>)}
      {focus.goals?.map(g=><p key={g.kind}>{g.kind} · {date(g.due)} · {g.status}</p>)}
      <ol>{focus.visibleEvents?.map((e,i)=><li key={i}>{date(e.at)} · {
        e.code==="registered"?"Registered locally":e.code==="handover"?"Handover recorded by coordinator":words(e.code)}</li>)}</ol>
      {user?.online && actions(focus.status,user.role).map(action=><form key={action} className="grid gap-2 max-w-md"
        onSubmit={e=>{e.preventDefault();const evidence=new FormData(e.currentTarget).get("evidence");
          prepare("tickets/"+focus.ref+"/actions",{key:crypto.randomUUID(),expectedVersion:focus.version,action,...(evidence?{evidence}:{})});}}>
        {["handover","respond","propose"].includes(action) && <label>Evidence reference<Input name="evidence" required /></label>}
        <Button disabled={busy} type="submit">{action}</Button>
      </form>)}
    </article>}
    {pending && <dialog className="rounded-lg bg-background text-foreground p-6 w-[min(92vw,28rem)] backdrop:bg-black/50"
      aria-labelledby="review-heading" ref={dialog} onCancel={e=>{e.preventDefault();if(!busy)review(undefined);}}>
      <div className="space-y-4">
        <h2 id="review-heading" className="text-lg font-semibold">{pending.file?"Download this report":"Review and confirm"}</h2>
        {Object.entries(pending.body).filter(([key])=>!["key","logo"].includes(key)).map(([k,v])=>
          <p className="break-all" key={k}>{words(k)} · {String(v)}</p>)}
        {pending.proof.expires && <p>Expires {date(pending.proof.expires)}</p>}
        {oidc ? <OidcContinuation operation="global"
          command={{purpose:pending.proof.purpose??"identity",challenge:pending.proof.challenge}}
          proceed={receipt=>void run(()=>apply(pending,receipt))}
          cancel={()=>review(undefined)} /> :
        <form className="space-y-4" onSubmit={confirm} autoComplete="off">
        <label className="block">Current password<Input required name="password" type="password" autoComplete="current-password" /></label>
        <label className="block">Authenticator code<Input required name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={8} /></label>
        <div className="flex flex-wrap gap-2">
          <Button disabled={busy} type="submit">Confirm</Button>
          <Button disabled={busy} type="button" variant="outline" onClick={()=>review(undefined)}>Cancel</Button>
        </div>
      </form>}
      </div>
    </dialog>}
  </>;
}
