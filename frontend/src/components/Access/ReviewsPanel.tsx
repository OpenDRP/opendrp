import { useEffect, useRef, useState, type FormEvent } from "react";
import { AdministrativePrompt, confirmationRequired } from "./ConfirmationPrompt";
import { Button } from "@/components/ui/button";
import { formatDateTime, TIME_ZONE_HINT } from "@/lib/datetime";
import { reviewHttp, type ReviewCommand, type ReviewEntry, type ReviewFacts,
  type ReviewOption, type ReviewPlan, type TargetKind } from "@/lib/accessHttp";
import { accessMessage, useAccessOperation } from "./AccessContext";

const input = "mt-1 block w-full min-w-0 rounded-md border bg-background px-3 py-2";
const names = {assignment:"Assignment", grant:"Delegated grant", limit:"Delegation limit"};

function Sources({people}:{people:ReviewFacts["subjects"]}) {
  return <>{Object.entries(people).map(([uid, user]) => <div key={uid} className="border-l-2 pl-3">
    <p className="font-medium">Account {uid}</p>
    <p>{Object.keys(user.actions).join(", ") || "No effective permissions"}</p>
    {Object.entries(user.sources).map(([id, s]) => <p key={id} className="text-muted-foreground">
      {s.delegated ? "Delegated" : s.origin === "external" ? "External membership" : s.group ? "Group" : "Direct"} · {id} · v{s.version} · {s.state} ·
      {s.ends_at ? " until " + formatDateTime(s.ends_at) : " no end date"}
      {s.paths && " · " + s.paths.length + " paths"}
    </p>)}
  </div>)}</>;
}

function Snapshot({value}:{value:ReviewFacts}) {
  return <div className="space-y-2">
    <p>{Object.values(value.catalogs).map(x=>x.name+" v"+x.version).join(" · ")}</p>
    <p>{value.actions.join(", ")} · {value.assets.length} assets</p>
    <p>{value.starts_at ? formatDateTime(value.starts_at)+" – "+formatDateTime(value.ends_at) : "No time limit"}</p>
    <Sources people={value.subjects}/>
    <details><summary className="cursor-pointer">Versions, paths and asset IDs</summary>
      <pre className="whitespace-pre-wrap break-all text-xs">{JSON.stringify(value,null,2)}</pre>
    </details>
  </div>;
}

function Impact({effect}:{effect:ReviewPlan["effect"]}) {
  return <>
    {effect.targets && <p>Selected sources · {effect.targets.join(", ")}</p>}
    {!!effect.terminated?.length && <p>Terminated grants · {effect.terminated.join(", ")}</p>}
    {Object.entries(effect.affected ?? {}).map(([uid,item])=><div key={uid} className="space-y-2">
      <p className="font-medium">Before</p><Sources people={{[uid]:item.before}}/>
      <p className="font-medium">After</p><Sources people={{[uid]:item.after}}/>
      <p>Lost permissions · {Object.entries(item.lost).map(([a,ids])=>a+" on "+ids.join(", ")).join(" · ") || "None"}</p>
    </div>)}
  </>;
}

export function ReviewsPanel({revision, refresh}:{revision:number;refresh:()=>void}) {
  const [open,setOpen] = useState(false);
  return <section className="rounded-lg border bg-card p-4 text-sm [overflow-wrap:anywhere]">
    <Button variant="outline" aria-expanded={open} onClick={()=>setOpen(!open)}>Access reviews</Button>
    {open && <Queue key={revision} revision={revision} refresh={refresh}/>}
  </section>;
}

function Queue({revision, refresh}:{revision:number;refresh:()=>void}) {
  const [kind,setKind] = useState<TargetKind>("assignment");
  const [target,setTarget] = useState("");
  const [options,setOptions] = useState<ReviewOption[]>([]);
  const [rows,setRows] = useState<ReviewEntry[]>();
  const [selected,setSelected] = useState<string[]>([]);
  const [version,reload] = useState(0);
  const [plan,setPlan]=useState<ReviewPlan>();
  const [requestId,setRequestId]=useState<string>();
  const [message,setMessage] = useState("");
  const [error,setError] = useState("");
  const [busy,setBusy] = useState(false);
  const start = useAccessOperation();
  const heading = useRef<HTMLHeadingElement>(null);
  const origin = useRef<HTMLElement|null>(null);
  const option = options.find(x=>x.id===target);
  const reset = () => {setPlan(undefined);setRows(undefined);setSelected([]);setOptions([]);setTarget("");};
  useEffect(()=>{
    const c = new AbortController();
    reset();
    async function load() {
      const all:ReviewEntry[]=[], choices:ReviewOption[]=[];
      for(let offset=0;;offset+=20){
        const page=await reviewHttp.list(offset,c.signal);
        if(c.signal.aborted)return;
        if(page.revision!==revision)throw {response:{status:409}};
        all.push(...page.items);
        if(!page.has_more)break;
      }
      for(let offset=0;;offset+=20){
        const page=await reviewHttp.options(kind,offset,c.signal);
        if(c.signal.aborted)return;
        if(page.revision!==revision)throw {response:{status:409}};
        if(!page.enabled)break;
        choices.push(...page.items);
        if(!page.has_more)break;
      }
      setOptions(choices);setRows(all);
    }
    void load().catch(e=>{if(!c.signal.aborted){setError(accessMessage(e));refresh();}});
    return ()=>c.abort();
  },[revision,kind,version,refresh]);
  useEffect(()=>{if(plan)heading.current?.focus();},[plan]);
  useEffect(()=>{
    if(!rows || busy || plan)return;
    const dates=rows.filter(row=>row.can_keep && !row.overdue).map(row=>Date.parse(row.due_at)-Date.now());
    if(!dates.length)return;
    const timer=window.setTimeout(()=>reload(n=>n+1),Math.max(1000,Math.min(2_000_000_000,...dates)));
    return ()=>window.clearTimeout(timer);
  },[rows,busy,plan]);
  async function submit(change?:ReviewCommand,receipt?:string) {
    if(!change&&!plan)return;
    const c=start();
    setBusy(true);setError("");setMessage("");
    const id = !change && plan ? requestId ?? crypto.randomUUID() : undefined;
    try {
      if(change){
        setRequestId(undefined); origin.current=document.activeElement as HTMLElement;
        const result=await reviewHttp.preview(revision,change,c.signal);
        if(!c.signal.aborted)setPlan(result);
      } else if(plan){
        if(!id)return;
        const saved=receipt?await reviewHttp.apply(plan,id,c.signal,receipt):await reviewHttp.apply(plan,id,c.signal);
        if(c.signal.aborted)return;
        setRequestId(undefined);reset();setMessage("Review saved. Policy revision "+saved.revision+".");
        reload(n=>n+1);refresh();
      }
    } catch(e) {
      if(id && !receipt && await confirmationRequired(e)){
        if(!c.signal.aborted)setRequestId(id);
        return;
      }
      if(!c.signal.aborted){setRequestId(undefined);reset();setError(accessMessage(e));reload(n=>n+1);refresh();}
    } finally {if(!c.signal.aborted)setBusy(false);}
  }
  function create(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form=new FormData(e.currentTarget);
    void submit({kind:"open",target:kind,target_id:target,reviewer_id:String(form.get("reviewer")),
      due_at:String(form.get("due"))+"Z"});
  }
  const revoke=(ids:string[])=>submit({kind:"revoke",reviews:ids,reason:"no_longer_required"});
  return <div className="mt-4 min-w-0 space-y-4">
    <p className="text-muted-foreground">{TIME_ZONE_HINT}. Reviews never extend an assignment.</p>
    {message && <p role="status">{message}</p>}
    {error && <p role="alert">{error}</p>}
    {!plan && <Button variant="outline" size="sm" disabled={busy} onClick={()=>{setError("");reload(n=>n+1);refresh();}}>Refresh reviews</Button>}
    {!rows && !error && <p role="status">Loading reviews…</p>}
    {rows && <fieldset hidden={!!plan} disabled={busy || !!plan} className="min-w-0 space-y-4">
      <details>
        <summary className="cursor-pointer font-medium">Request independent review</summary>
        <form onSubmit={create} className="mt-3 grid min-w-0 gap-3 sm:grid-cols-2">
          <label>Source type<select value={kind} className={input} onChange={e=>setKind(e.target.value as TargetKind)}>
            {Object.entries(names).map(([id,name])=><option key={id} value={id}>{name}</option>)}</select></label>
          <label>Source<select required value={target} className={input} onChange={e=>setTarget(e.target.value)}>
            <option value="">Select a source</option>
            {options.map(x=><option key={x.id} value={x.id}>{x.label} · v{x.version} · {x.id}</option>)}</select></label>
          {!options.length && <p>No eligible sources. A local administrator can still revoke access directly.</p>}
          {option && (option.reviewers.length ? <>
            <label>Reviewer<select name="reviewer" required key={target} className={input}><option value="">Select a local administrator</option>
              {option.reviewers.map(x=><option key={x.id} value={x.id}>{x.label} · {x.id.slice(0,8)}</option>)}</select></label>
            <label>Review due (UTC)<input className={input} name="due" type="datetime-local" required/></label>
            <Button>Preview request</Button>
          </> : <p role="status">No independent local administrator is eligible. Use direct revocation if needed.</p>)}
        </form>
      </details>
      <h3 className="font-semibold">Assigned to me · {rows.length}</h3>
      {!rows.length && <p>No reviews assigned.</p>}
      {rows.map(row=><article key={row.id} className="space-y-2 border-t pt-3">
        <p className="font-medium">{names[row.kind]} · v{row.version} · {row.state}</p>
        <p>{row.target_id}</p>
        <p className={row.overdue?"font-semibold text-destructive":""}>{row.overdue?"Overdue":"Due"} · {formatDateTime(row.due_at)}</p>
        <details>
          <summary className="cursor-pointer">Snapshot · revision {row.revision} · {formatDateTime(row.created_at)}</summary>
          <Snapshot value={row.snapshot.facts}/>
          {row.changes.length>0 && <><p>Changed since review · {row.changes.join(", ")}</p>
            {row.current?.facts ? <Snapshot value={row.current.facts}/> : <p>This source is no longer available.</p>}</>}
          {row.result && <><p>Decision · {row.result.decision} · {row.result.reason} · {formatDateTime(row.result.at)} · revision {row.result.revision}</p>
            <Impact effect={row.result.effect}/></>}
        </details>
        {row.state==="stale" && <p>Request a new review before deciding.</p>}
        <div className="flex flex-wrap items-center gap-2">
          {row.can_keep && <Button variant="outline" size="sm" onClick={()=>submit({kind:"keep",reviews:[row.id],reason:"required"})}>Keep access</Button>}
          {row.can_revoke && <><Button variant="outline" size="sm" onClick={()=>revoke([row.id])}>Revoke access</Button>
            <label><input type="checkbox" checked={selected.includes(row.id)}
              disabled={selected.length>=20&&!selected.includes(row.id)}
              onChange={e=>setSelected(e.target.checked?[...selected,row.id]:selected.filter(x=>x!==row.id))}/> Select for revocation</label></>}
        </div>
      </article>)}
      {selected.length>0 && <Button variant="destructive" onClick={()=>revoke(selected)}>Preview revocation ({selected.length})</Button>}
    </fieldset>}
    {plan && <div className="space-y-3 rounded-md border p-3">
      <h3 tabIndex={-1} ref={heading} className="font-semibold">Review preview · {plan.change.kind}</h3>
      <p>Confirm before {formatDateTime(plan.valid_until)} UTC · revision {plan.revision}</p>
      {plan.change.kind==="open" && <p>{names[plan.change.target]} · {plan.change.target_id} · Reviewer {plan.change.reviewer_id} · Due {formatDateTime(plan.change.due_at)}</p>}
      {plan.change.kind==="keep" && <p>Current permissions and end time will stay unchanged.</p>}
      {plan.change.kind==="revoke" && <p>Revoked sources stop working. Independent permissions remain.</p>}
      <Impact effect={plan.effect}/>
      <div className="flex flex-wrap gap-2">
        {requestId && <AdministrativePrompt operation="review"
          command={{revision:plan.revision,change:plan.change,valid_until:plan.valid_until,preview_digest:plan.preview_digest,request_id:requestId}}
          proceed={receipt=>void submit(undefined,receipt)} cancel={()=>{setRequestId(undefined);setPlan(undefined);}}/>}
        <Button disabled={busy||!!requestId} onClick={()=>void submit()}>Confirm review</Button>
        <Button disabled={busy} variant="outline" onClick={()=>{setRequestId(undefined);setPlan(undefined);window.requestAnimationFrame(()=>origin.current?.focus());}}>Cancel</Button>
      </div>
    </div>}
  </div>;
}
