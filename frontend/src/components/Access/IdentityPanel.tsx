import { useEffect, useRef, useState, type FormEvent } from "react";
import { AdministrativePrompt, confirmationRequired } from "./ConfirmationPrompt";
import { ProvisioningPanel } from "./ProvisioningPanel";
import { Button } from "@/components/ui/button";
import { identityHttp, type IdentityCommand, type IdentityInventory, type IdentityPlan } from "@/lib/accessHttp";
import type { Choice } from "@/types/access";
import { accessMessage, useAccessOperation } from "./AccessContext";

const input = "block w-full min-w-0 rounded-md border bg-background px-3 py-2";
export function IdentityPanel({revision, users, groups, entitled, refresh}:{
  revision:number;users:Choice[];groups:Choice[];entitled:boolean;refresh:()=>void;
}) {
  const [open,setOpen] = useState(false);
  return <section className="rounded-lg border bg-card p-4 text-sm [overflow-wrap:anywhere]">
    <Button variant="outline" aria-expanded={open} onClick={()=>setOpen(!open)}>External identity</Button>
    {open && <ProvisioningPanel key={"scim-"+revision} refresh={refresh}/>}
    {open && <Inventory key={revision} revision={revision} users={users} groups={groups} entitled={entitled} refresh={refresh}/>}
  </section>;
}
function Inventory({revision,users,groups,entitled,refresh}:{
  revision:number;users:Choice[];groups:Choice[];entitled:boolean;refresh:()=>void;
}) {
  const [data,setData] = useState<IdentityInventory>();
  const [plan,setPlan] = useState<IdentityPlan>();
  const [needsProof,setNeedsProof] = useState(false);
  const [command,setCommand] = useState<IdentityCommand>();
  const [error,setError] = useState("");
  const [busy,setBusy] = useState(false);
  const start = useAccessOperation();
  const heading = useRef<HTMLHeadingElement>(null);
  const trigger = useRef<HTMLElement|null>(null);
  useEffect(()=>{
    const c = new AbortController();
    void identityHttp.list(c.signal).then(result=>{
      if(c.signal.aborted)return;
      if(result.revision!==revision){refresh();return;}
      setData(result);
    }).catch(e=>{if(!c.signal.aborted)setError(accessMessage(e));});
    return ()=>c.abort();
  },[revision,refresh]);
  useEffect(()=>{if(plan)heading.current?.focus();},[plan]);
  const label = (id:string,choices:Choice[]) => choices.find(c=>c.id===id)?.label??id;
  async function preview(change:IdentityCommand) {
    trigger.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const c = start();
    setBusy(true);setError("");setNeedsProof(false);setPlan(undefined);setCommand(change);
    try {
      const result=await identityHttp.preview(revision,change,c.signal);
      if(!c.signal.aborted)setPlan(result);
    } catch(e) {if(!c.signal.aborted)setError(accessMessage(e));}
    finally {if(!c.signal.aborted)setBusy(false);}
  }
  async function apply(receipt?:string) {
    if(!plan||!command)return;
    const c=start();setBusy(true);setError("");
    try {
      if(receipt) await identityHttp.apply(plan.revision,command,plan.preview_digest,c.signal,receipt);
      else await identityHttp.apply(plan.revision,command,plan.preview_digest,c.signal);
      if(!c.signal.aborted){setNeedsProof(false);setPlan(undefined);setCommand(undefined);setData(undefined);refresh();}
    } catch(e) {
      if(!receipt && await confirmationRequired(e)){
        if(!c.signal.aborted)setNeedsProof(true);
        return;
      }
      if(!c.signal.aborted){setNeedsProof(false);setError(accessMessage(e));setPlan(undefined);setCommand(undefined);refresh();}
    }
    finally {if(!c.signal.aborted)setBusy(false);}
  }
  function bind(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields=new FormData(e.currentTarget);
    if(fields.get("verified")!=="on")return;
    void preview({kind:"bind", id:crypto.randomUUID(), user_id:String(fields.get("user")),
      issuer:String(fields.get("issuer")),subject:String(fields.get("subject")),independently_verified:true});
  }
  function map(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields=new FormData(e.currentTarget);
    void preview({kind:"map", id:crypto.randomUUID(), group_id:String(fields.get("group")),
      external_group:String(fields.get("external_group"))});
  }
  if(!data)return <p role={error?"alert":"status"}>{error||"Loading external identities…"}</p>;
  return <div className="space-y-4 mt-4">
    <p>External group evidence expires within 15 minutes. Manual membership and delegated access remain independent.</p>
    {error&&<p role="alert">{error}</p>}
    <fieldset disabled={busy||!!plan} className="grid gap-4 md:grid-cols-2">
      <form onSubmit={bind} className="space-y-2 rounded border p-3">
        <h3 className="font-semibold">Verify existing account</h3>
        <label>Account<select name="user" required className={input}><option value="">Select account</option>{users.map(x=><option key={x.id} value={x.id}>{x.label}</option>)}</select></label>
        <label>Verified issuer<input className={input} name="issuer" required maxLength={512}/></label>
        <label>Verified subject<input className={input} name="subject" required maxLength={255} autoComplete="off"/></label>
        <label className="flex items-start gap-2"><input type="checkbox" name="verified" required/> I independently verified this identity and account.</label>
        <Button type="submit">Preview binding</Button>
      </form>
      {entitled&&<form onSubmit={map} className="space-y-2 rounded border p-3">
        <h3 className="font-semibold">Map external group</h3>
        <label>External group identifier<input className={input} name="external_group" required maxLength={255} autoComplete="off"/></label>
        <label>Local group<select name="group" required className={input}><option value="">Select group</option>{groups.map(x=><option key={x.id} value={x.id}>{x.label}</option>)}</select></label>
        <Button type="submit">Preview mapping</Button>
      </form>}
    </fieldset>
    <h3 className="font-semibold">Provider and recovery</h3>
    <div className="flex flex-wrap gap-2">
      {data.provider_configured && <Button size="sm" variant="outline" disabled={busy||!!plan}
        onClick={()=>void preview({kind:data.provider_suspended?"resume_provider":"suspend_provider",id:data.installation})}>{data.provider_suspended?"Preview provider resume":"Preview provider suspension"}</Button>}
      <Button size="sm" variant="outline" disabled={busy||!!plan} onClick={()=>void preview({kind:"quarantine",id:data.installation})}>Preview restore quarantine</Button>
    </div>
    <h3 className="font-semibold">Identity links</h3>
    {data.links.length===0&&<p>No identity links.</p>}
    {data.links.map(link=><div key={link.id} className="border-b pb-2 flex flex-wrap gap-2 items-center">
      <span>{label(link.user_id??"Removed account",users)} · {link.issuer} · {link.state}</span>
      {(link.state==="pending"||link.state==="suspended")&&link.user_id&&entitled&&<Button size="sm" disabled={busy||!!plan} onClick={()=>void preview({kind:"admit",id:link.id})}>Preview admission</Button>}
      {link.state!=="revoked"&&<Button size="sm" variant="outline" disabled={busy||!!plan} onClick={()=>void preview({kind:"revoke_link",id:link.id})}>Preview revocation</Button>}
    </div>)}
    <h3 className="font-semibold">Group mappings</h3>
    {data.mappings.map(mapping=><div key={mapping.id} className="border-b pb-2 flex flex-wrap gap-2 items-center">
      <span>{label(mapping.group_id,groups)} · {mapping.external_group} · {mapping.enabled?"Enabled":"Disabled"} · {mapping.id}</span>
      {mapping.enabled?<Button size="sm" variant="outline" disabled={busy||!!plan} onClick={()=>void preview({kind:"disable_mapping",id:mapping.id})}>Preview disabling</Button>:entitled&&<Button size="sm" variant="outline" disabled={busy||!!plan} onClick={()=>void preview({kind:"enable_mapping",id:mapping.id})}>Preview enabling</Button>}
    </div>)}
    <h3 className="font-semibold">Membership sources</h3>
    {data.sources.map(source=><div key={source.id} className="border-b pb-2 flex flex-wrap gap-2 items-center">
      <span>{label(source.user_id??"Removed account",users)} · {source.state} · until {source.valid_until}</span>
      {source.state!=="retired"?<Button size="sm" variant="outline" disabled={busy||!!plan} onClick={()=>void preview({kind:"retire_source",id:source.id})}>Preview retirement</Button>:entitled&&<Button size="sm" variant="outline" disabled={busy||!!plan} onClick={()=>void preview({kind:"approve_source",id:source.id})}>Preview new approval</Button>}
    </div>)}
    {plan&&<section className="space-y-2 rounded border p-3">
      <h3 tabIndex={-1} ref={heading} className="font-semibold">Review identity change</h3>
      <p>{plan.operation} · revision {plan.revision}</p>
      {Object.entries(plan.affected).map(([id,delta])=><div key={id}>
        <p>{label(id,users)}</p>
        <p>Added: {Object.entries(delta.added).map(([action,ids])=>action+" ("+ids.length+")").join(", ")||"None"}</p>
        <p>Lost: {Object.entries(delta.lost).map(([action,ids])=>action+" ("+ids.length+")").join(", ")||"None"}</p>
      </div>)}
      {Object.keys(plan.affected).length===0&&<p>No current effective permission change.</p>}
      {needsProof && command && <AdministrativePrompt operation="identity"
        command={{revision:plan.revision,change:command,preview_digest:plan.preview_digest}}
        proceed={receipt=>void apply(receipt)} cancel={()=>{setNeedsProof(false);setPlan(undefined);setCommand(undefined);}}/>}
      <div className="flex gap-2 flex-wrap"><Button disabled={busy||needsProof} onClick={()=>void apply()}>Confirm change</Button>
        <Button variant="outline" disabled={busy} onClick={()=>{setNeedsProof(false);setPlan(undefined);setCommand(undefined);trigger.current?.focus();}}>Cancel</Button></div>
    </section>}
  </div>;
}
