import {useEffect,useRef,useState,type FormEvent} from "react";
import {Button} from "@/components/ui/button";
import {provisioningHttp,type ProvisioningView,type ProvisioningApply,type DirectoryRow,type DirectoryImpact} from "@/lib/accessHttp";
import {useAuthStore} from "@/store/auth";
import {accessMessage,useAccessOperation} from "./AccessContext";
import {AdministrativePrompt} from "./ConfirmationPrompt";

const control="block w-full min-w-0 rounded-md border bg-background px-3 py-2 text-sm";
const actions = {
  configure:"Configure source", enable:"Enable source", issue:"Issue credential", rotate:"Rotate credential",
  revoke:"Revoke credential", map:"Map group", unmap:"Withdraw mapping", preapprove:"Record individual review",
  admit:"Approve verified identity", disable:"Disable selected access", resume:"Review return",
  approve_edge:"Approve restored membership", isolate:"Quarantine source", reconcile:"Reconcile source",
  resolve:"Review incident", retire:"Retire source",
};
const protective = new Set(["disable","isolate","revoke","retire","unmap"]);

function Records({title,rows}:{title:string;rows?:DirectoryRow[]}) {
  if(!rows?.length)return null;
  return <details className="rounded-md border px-3 py-2" open={title==="Incidents"}>
    <summary className="cursor-pointer font-medium">{title} ({rows.length})</summary>
    <ul className="divide-y">{rows.map(row=><li className="py-2" key={String(row.id)}>
      <dl className="grid min-w-0 gap-y-1 sm:grid-cols-[9rem_minmax(0,1fr)]">
        {Object.keys(row).map(k=><div className="contents" key={k}>
          <dt className="text-muted-foreground">{k.replaceAll("_"," ")}</dt>
          <dd>{String(row[k]??"—")}</dd>
        </div>)}
      </dl>
    </li>)}</ul>
  </details>;
}

export function ProvisioningPanel({refresh}:{refresh:()=>void}) {
  const [open,setOpen]=useState(false);
  const [data,setData]=useState<ProvisioningView>();
  const [source,setSource]=useState("");
  const [offset,setOffset]=useState(0);
  const [action,setAction]=useState("configure");
  const [review,setReview]=useState<{impact:DirectoryImpact;body:ProvisioningApply}>();
  const [key,setKey]=useState("");
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const notice=useRef<HTMLHeadingElement>(null);
  const launcher=useRef<HTMLButtonElement>(null);
  const start=useAccessOperation();
  const active=useRef<AbortController>();
  function clear(){
    active.current?.abort();setKey("");setReview(undefined);setData(undefined);
    setError("");setBusy(false);setOpen(false);setSource("");setOffset(0);setAction("configure");
  }
  useEffect(()=>{
    const stop=useAuthStore.subscribe((a,b)=>{if(a.sessionVersion!==b.sessionVersion||a.user?.id!==b.user?.id)clear();});
    window.addEventListener("pagehide",clear);
    function restored(e:PageTransitionEvent){if(e.persisted)clear();}
    window.addEventListener("pageshow",restored);
    return ()=>{stop();window.removeEventListener("pagehide",clear);window.removeEventListener("pageshow",restored);};
  },[]);
  useEffect(()=>{if(key||review)notice.current?.focus();},[key,review]);
  function load(id:string,page:number) {
    const c=start();active.current=c;
    setOpen(true);setSource(id);setOffset(page);setData(undefined);setError("");setReview(undefined);setBusy(true);
    void provisioningHttp.list(id||undefined,page,c.signal).then(result=>{
      if(c.signal.aborted)return;
      setData(result);
      setAction(id?(result.available?"issue":"revoke"):"configure");
    }).catch(e=>{if(!c.signal.aborted)setError(accessMessage(e));})
      .finally(()=>{if(!c.signal.aborted)setBusy(false);});
  }
  async function preview(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if(!data||busy)return;
    const form=new FormData(e.currentTarget);
    const value=(k:string)=>String(form.get(k)??"").trim();
    const c=start();active.current=c;setBusy(true);setError("");
    const command={action,revision:data.revision,source:action==="configure"?undefined:source,
      targets:value("targets").split(/[\s,]+/).filter(Boolean),linked:value("linked")||undefined,
      name:value("name"),organization:value("organization"),profile:value("profile")||"standard",
      owner:form.has("owner"),automatic:form.has("automatic"),reference:value("reference"),
      scopes:value("scopes")||"DUWGHX",days:Number(value("days")||90),
      expected:["resolve","reconcile"].includes(action)?value("expected"):undefined};
    try {
      const request = value("fragment") ? {...command, fragment:JSON.parse(value("fragment"))} : command;
      const impact=await provisioningHttp.preview(request,c.signal);
      if(c.signal.aborted)return;
      setReview({impact,body:{command:request,deadline:impact.deadline,preview_digest:impact.preview_digest,
        request_id:crypto.randomUUID()}});
    } catch(err){if(!c.signal.aborted)setError(accessMessage(err));}
    finally{if(!c.signal.aborted)setBusy(false);}
  }
  async function apply(receipt:string){
    if(!review||busy)return;
    const c=start();active.current=c;setBusy(true);setError("");
    try{
      const result=await provisioningHttp.apply(review.body,c.signal,receipt);
      if(c.signal.aborted)return;
      setReview(undefined);
      if(result.secret){setData(undefined);setKey(result.secret);}
      else {clear();refresh();}
    } catch(err){if(!c.signal.aborted){setReview(undefined);setError(accessMessage(err));}}
    finally{if(!c.signal.aborted)setBusy(false);}
  }
  const current=data?.sources.find(s=>s.id===source);
  return <div className="mt-3 min-w-0 space-y-3">
    <Button ref={launcher} variant="outline" aria-expanded={open} onClick={()=>open?clear():load("",0)}>SCIM provisioning</Button>
    {open&&<div className="space-y-3" aria-busy={busy}>
      {busy&&<p role="status">Checking directory state…</p>}
      {error&&<p role="alert">{error}</p>}
      {key&&<section className="space-y-2 rounded-md border p-3">
        <h4 tabIndex={-1} ref={notice}>Save this credential now</h4>
        <p>Store it in the provisioning client’s secret store. Closing this view removes the only copy.</p>
        <code className="block break-all">{key}</code>
        <Button onClick={()=>{clear();refresh();}}>I have stored the credential</Button>
      </section>}
      {data&&!review&&<>
        <p>Provisioning prepares employees for verified OIDC sign-in. An individual review is required for data access.</p>
        {!data.available&&<p role="status">Only protective actions are available.</p>}
        <label className="block">Directory source<select className={control} disabled={busy} value={source} onChange={e=>load(e.target.value,0)}>
          <option value="">New source</option>
          {data.sources.map(s=><option key={s.id} value={s.id}>{s.name} · {s.state}</option>)}
        </select></label>
        {current&&<>
          <Records title="Source status" rows={[current]}/>
          <Records title="Incidents" rows={data.incidents}/>
          <Records title="Credentials" rows={data.credentials}/>
          <Records title="People" rows={data.people}/>
          <Records title="Groups" rows={data.groups}/>
          <Records title="Pending memberships" rows={data.edges}/>
          <Records title="Mappings" rows={data.mappings}/>
          <Records title="Recent changes" rows={data.history}/>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" disabled={!offset||busy} onClick={()=>load(source,offset-100)}>Previous 100</Button>
            <Button variant="outline" disabled={busy||![data.people,data.groups,data.edges,data.history,data.mappings].some(x=>x?.length===100)}
              onClick={()=>load(source,offset+100)}>Next 100</Button>
          </div>
        </>}
        {(source||data.available)&&<form onSubmit={preview} className="space-y-2">
          <label>Operation<select className={control} value={action} disabled={busy} onChange={e=>setAction(e.target.value)}>
            {Object.entries(actions).filter(([k])=>Boolean(source)!==(k==="configure")&&(data.available||protective.has(k)))
              .map(([k,label])=><option value={k} key={k}>{label}</option>)}
          </select></label>
          <fieldset key={action} disabled={busy} className="grid min-w-0 gap-2 sm:grid-cols-2">
            {action==="configure"&&<>
              <label>Source name<input required className={control} name="name" maxLength={128}/></label>
              <label>Organization ID<input required className={control} name="organization" maxLength={128}/></label>
              <label>Client profile<select className={control} name="profile">
                <option value="standard">Standard</option><option value="entra">Entra ID</option>
                <option value="entra-array">Entra ID array removal</option><option value="okta">Okta</option>
              </select></label>
              <label><input type="checkbox" name="automatic"/> Match new Entra employees by verified organization and object ID</label>
            </>}
            {["configure","admit"].includes(action)&&<label><input type="checkbox" name="owner"/> Allow full lifecycle control, including account suspension</label>}
            {["issue","rotate"].includes(action)&&<>
              <label>Scopes<input required className={control} name="scopes" defaultValue="DUG" pattern="[DUWGHX]{1,6}"/></label>
              <label>Lifetime in days<input required type="number" min={1} max={180} className={control} name="days" defaultValue={90}/></label>
            </>}
            {!["configure","enable","issue","isolate","reconcile","retire"].includes(action)&&
              <label>Target IDs<textarea required className={control} name="targets"/></label>}
            {["map","admit"].includes(action)&&<label>{action==="map"?"OIDC mapping ID":"Verified OIDC link ID"}
              <input className={control} name="linked"/></label>}
            {["resolve","reconcile"].includes(action)&&<label>Independently verified snapshot digest
              <input required className={control} name="expected" maxLength={64}/></label>}
            {["resolve","reconcile"].includes(action)&&<label>Verified directory fragment (JSON, up to 1,000 rows)
              <textarea required className={control} name="fragment" maxLength={2097152}/></label>}
            <label>Review reference<input className={control} name="reference" maxLength={100} pattern="[a-zA-Z0-9_-]*"/></label>
          </fieldset>
          <Button type="submit" disabled={busy}>Preview impact</Button>
        </form>}
      </>}
      {review&&<section className="rounded-md border p-3">
        <h4 tabIndex={-1} ref={notice}>{actions[review.body.command.action as keyof typeof actions]} · {review.impact.scope}</h4>
        <p>Affected records {review.impact.affected} · Policy revision {review.body.command.revision}</p>
        {review.body.command.owner&&<p role="alert">This source can suspend all human access for the approved employees.</p>}
        {review.impact.will_revoke&&<p role="alert">This change can revoke active access.</p>}
        <p>{review.body.command.targets.join(", ")}</p>
        <AdministrativePrompt operation="scim" command={review.body} proceed={apply}
          cancel={()=>{setReview(undefined);launcher.current?.focus();}}/>
      </section>}
    </div>}
  </div>;
}
