import { formatDateTime, localEquivalent, TIME_ZONE_HINT } from "@/lib/datetime";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { AdministrativePrompt, confirmationRequired } from "./ConfirmationPrompt";
import { Button } from "@/components/ui/button";
import { delegationHttp } from "@/lib/accessHttp";
import type { Grant, Limit, Review } from "@/types/access";
import type { AccessChoices, Assignment, Choice, NamedObject, ObjectKind } from "@/types/access";
import { accessMessage, useAccess, useAccessOperation } from "./AccessContext";

type AdminData = {
  lists: Record<ObjectKind, (NamedObject | Assignment)[]>;
  choices: AccessChoices;
  entitled: boolean;
};
const field = "mt-1 block w-full min-w-0 rounded-md border bg-background px-3 py-2";

const period = (from:string,to:string) => <span className="block break-words">{formatDateTime(from)} – {formatDateTime(to)} UTC <span className="block text-muted-foreground">Local equivalent {localEquivalent(from)} – {localEquivalent(to)}</span></span>;

export function PeriodFields({allowNow=false}:{allowNow?:boolean}) {
  const [now,setNow]=useState(false);
  return <div className="grid gap-3 sm:grid-cols-2">
    {allowNow&&<label className="sm:col-span-2"><input type="checkbox" checked={now} onChange={e=>setNow(e.target.checked)}/> Start when confirmed</label>}
    {!now&&<label>Start (UTC)<input name="from" type="datetime-local" step="1" required className={field}/></label>}
    <label>End (UTC, exclusive)<input name="to" type="datetime-local" step="1" required className={field}/></label>
    <label className="sm:col-span-2">Reason<input name="basis" required maxLength={240} className={field}/></label>
  </div>;
}

async function list<T>(path:string,revision:number,signal:AbortSignal) {
  const rows:T[]=[];
  for(let offset=0;offset<=100000;offset+=50){
    const page=await delegationHttp.list<T>(path,offset,signal);
    if(page.revision!==revision)throw {response:{status:409}};
    rows.push(...page.items);
    if(!page.has_more)return rows;
  }
  throw new Error("Unexpected page count");
}

export function DelegationPanel({admin,revision}:{admin?: AdminData;revision:number}) {
  const [open,setOpen]=useState(false);
  return <section className="mb-4 rounded-lg border bg-card p-4 text-sm">
    <Button variant="outline" aria-expanded={open} onClick={()=>setOpen(!open)}>{admin?"Delegation limits":"Delegate access"}</Button>
    {open && <Editor key={revision} admin={admin} revision={revision}/>}
  </section>;
}

function Editor({admin,revision}:{admin?: AdminData;revision:number}) {
  const access=useAccess();
  const refresh=access.kind==="ready"?access.refresh:undefined;
  const [limits,setLimits]=useState<Limit[]>();
  const [grants,setGrants]=useState<Grant[]>([]);
  const [people,setPeople]=useState<Choice[]>([]);
  const [selected,setSelected]=useState("");
  const [error,setError]=useState("");
  const [review,setReview]=useState<Review>();
  const [pending,setPending]=useState<Record<string,unknown>>();
  const [busy,setBusy]=useState(false);
  const start=useAccessOperation();
  const heading=useRef<HTMLHeadingElement>(null);
  const origin=useRef<HTMLElement|null>(null);
  const local=!!admin;

  function clear(){setPending(undefined);setReview(undefined);setPeople([]);setSelected("");setGrants([]);setLimits(undefined);}
  useEffect(()=>{
    const c=new AbortController();
    void Promise.all([list<Limit>(local?"limits":"me",revision,c.signal),
      list<Grant>(local?"history":"issued",revision,c.signal)]).then(([rows,issued])=>{
        if(c.signal.aborted)return;
        setLimits(rows);setGrants(issued);
      }).catch(e=>{if(!c.signal.aborted){clear();setError(accessMessage(e));refresh?.();}});
    return ()=>c.abort();
  },[local,revision,refresh]);
  useEffect(()=>{
    if(!selected||local)return;
    const c=new AbortController();
    void list<Choice>("candidates?limit_id="+encodeURIComponent(selected),revision,c.signal)
      .then(rows=>{if(!c.signal.aborted)setPeople(rows);})
      .catch(e=>{if(!c.signal.aborted){clear();setError(accessMessage(e));refresh?.();}});
    return ()=>c.abort();
  },[selected,revision,local,refresh]);
  useEffect(()=>{if(review)heading.current?.focus();},[review]);
  async function send(change?:Record<string,unknown>, receipt?:string){
    if(!change&&!review)return;
    if(change)origin.current=document.activeElement as HTMLElement;
    const c=start();setBusy(true);setError("");
    let command:Record<string,unknown>|undefined;
    if(!change && review){
      const {effect,...body}=review;
      command=pending ?? {...body,request_id:crypto.randomUUID()};
    }
    try{
      if(change){
        const result=await delegationHttp.preview(local,{revision,change},c.signal);
        if(!c.signal.aborted)setReview(result);
      }else if(review){
        if(receipt)await delegationHttp.apply(local,command,c.signal,receipt);
        else await delegationHttp.apply(local,command,c.signal);
        if(!c.signal.aborted){clear();refresh?.();}
      }
    }catch(e){
      if(command && !receipt && await confirmationRequired(e)){
        if(!c.signal.aborted)setPending(command);
        return;
      }
      if(!c.signal.aborted){clear();setError(accessMessage(e));refresh?.();}
    }
    finally{if(!c.signal.aborted)setBusy(false);}
  }
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();
    const f=new FormData(e.currentTarget);
    void send({kind:local?"approve":"issue",starts_at:f.has("from")?f.get("from")+"Z":null,ends_at:f.get("to")+"Z",basis:f.get("basis"),
      ...(local?{delegate_id:f.get("delegate"),role_id:f.get("role"),people_id:f.get("people"),scope_id:f.get("scope"),
        max_seconds:Number(f.get("seconds"))}:{limit_id:selected,recipient_id:f.get("recipient")})});
  }
  const picker=(name:string,title:string,rows:Choice[])=><label>{title}<select className={field} name={name} required defaultValue=""><option value="">Select…</option>{rows.map(i=><option key={i.id} value={i.id}>{i.label}</option>)}</select></label>;
  const objects=(key:ObjectKind)=>admin?.lists[key].flatMap(i=>"name" in i&&i.is_active?[{id:i.id,label:i.name}]:[])??[];
  return <div className="mt-4 space-y-4 break-words">
    <p>{TIME_ZONE_HINT}. Local equivalents are shown separately for reference.</p>
    {error&&<p role="alert">{error}</p>}
    {!limits&&!error&&<p role="status">Checking limits…</p>}
    {limits&&<fieldset disabled={busy||!!review} className="min-w-0 space-y-4">
      {limits.map(l=><div className="space-y-1 border-b pb-2" key={l.id}>
        <strong>{l.role} · {l.area}</strong> {l.closed?"Closed":l.usable?"Available":"Unavailable"}
        {l.delegate_id&&<p>{admin?.choices.users.find(u=>u.id===l.delegate_id)?.label??l.delegate_id}</p>}
        {l.people_id&&<p>Eligible group · {admin?.lists.user_group.find(g=>g.id===l.people_id&&"name" in g)?.id}</p>}
        <p>{l.actions.join(", ")} · Up to {l.max_seconds} seconds</p>{period(l.starts_at,l.ends_at)}
        {local&&!l.closed&&<Button variant="outline" onClick={()=>void send({kind:"withdraw",target_id:l.id,version:l.version,reason:"access_removed"})}>Withdraw limit</Button>}
      </div>)}
      {(local?admin?.entitled:limits.length>0)&&<form onSubmit={submit} className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">{admin?<>{picker("delegate","Delegate",admin.choices.users)}{picker("role","Permitted role",objects("role"))}
          {picker("people","Eligible group",objects("user_group"))}{picker("scope","Allowed scope",objects("asset_group"))}
          <label>Maximum duration (seconds)<input type="number" required min="1" name="seconds" className={field}/></label></>:<>
          <label>Approved limit<select className={field} required value={selected} onChange={e=>{setPeople([]);setSelected(e.target.value);}}>
            <option value="">Select…</option>{limits.map(l=><option key={l.id} value={l.id}>{l.role} · {l.area} · {l.id.slice(0,8)}</option>)}</select></label>
          {picker("recipient","Employee",people)}</>}</div>
        <PeriodFields allowNow={!local}/><Button type="submit">Preview {local?"limit":"grant"}</Button>
      </form>}
      {grants.map(g=><div key={g.id} className="border-t pt-3"><p className="break-all">{g.recipient_id} · {g.state}</p>{period(g.starts_at,g.ends_at)}
        {["pending","active"].includes(g.state)&&<Button variant="outline" onClick={()=>void send({kind:"revoke",target_id:g.id,version:g.version,reason:"access_removed"})}>Revoke grant</Button>}</div>)}
    </fieldset>}
    {review&&<section className="rounded border p-3 space-y-2" aria-label="Decision preview">
      <h3 tabIndex={-1} ref={heading} className="font-medium">Confirm {review.change.kind}</h3>
      {review.change.starts_at===null&&<p>From confirmation until {review.change.ends_at} UTC (local equivalent {localEquivalent(String(review.change.ends_at))}).</p>}
      {review.change.starts_at&&period(String(review.change.starts_at),String(review.change.ends_at))}
      <p className="break-all">{review.change.recipient_id??review.change.delegate_id??review.target_id} · {review.change.basis??"Remove access"}</p>
      {review.effect.snapshot&&<p>{review.effect.snapshot.actions.join(", ")} · {review.effect.snapshot.people.length} eligible · {review.effect.snapshot.assets.length} assets</p>}
      {local&&<p>{review.effect.terminated?.length??0} dependent grants end. {Object.keys(review.effect.affected??{}).length} accounts affected. {review.effect.remaining?.accounts.length??0} global accounts in this preview.</p>}
      {!local&&selected&&<p>{limits?.find(l=>l.id===selected)?.role} · {limits?.find(l=>l.id===selected)?.area}</p>}
      {local&&Object.entries(review.effect.affected??{}).map(([id, delta])=><div key={id} className="break-all">
        <strong>{admin?.choices.users.find(u=>u.id===id)?.label??id}</strong>
        <p>Lost permissions · {Object.keys(delta.lost).join(", ")||"None"}</p>
        <p>Remaining sources · {Object.keys(delta.after.sources).join(", ")||"None"}</p>
      </div>)}
      <p>Other independent assignments may remain. Confirm by {formatDateTime(review.valid_until)} UTC.</p>
      {pending && <AdministrativePrompt operation={local?"delegation-limit":"delegation-grant"} command={pending}
        proceed={receipt=>void send(undefined,receipt)} cancel={()=>{setPending(undefined);setReview(undefined);}}/>}
      <div className="flex flex-wrap gap-2"><Button disabled={busy||!!pending} onClick={()=>void send()}>Confirm decision</Button>
      <Button disabled={busy} variant="outline" onClick={()=>{setPending(undefined);setReview(undefined);requestAnimationFrame(()=>origin.current?.focus());}}>Cancel</Button></div>
    </section>}
  </div>;
}
