import { useEffect, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import {
  sessionPolicyHttp, type SessionPolicyCommand, type SessionPolicyEntry,
  type ProviderAssurance, type ProviderAssuranceCommand,
  sessionPolicyTransitionHttp, type SessionPolicyTransitionCommand, type SessionPolicyTransitionPlan,
} from "@/lib/accessHttp";
import type { Choice } from "@/types/access";
import { accessMessage, useAccessOperation } from "./AccessContext";

const field = "block w-full min-w-0 rounded-md border bg-background px-3 py-2";
const actions = ["policy", "identity", "credentials", "grant", "delegation", "review", "sensitive", "export", "restricted_report"];
type DraftPlan = Awaited<ReturnType<typeof sessionPolicyHttp.preview>>;
type ProviderPlan = Awaited<ReturnType<typeof sessionPolicyHttp.providerPreview>>;

export function SessionPolicyPanel(props: {
  revision: number; users: Choice[]; groups: Choice[]; entitled: boolean; refresh: () => void;
}) {
  const [open, setOpen] = useState(false);
  return <section className="rounded-lg border bg-card p-4 text-sm">
    <Button variant="outline" aria-expanded={open} onClick={() => setOpen(!open)}>Session policies</Button>
    {open && <PolicyContents key={props.revision} {...props}/>}
  </section>;
}

function PolicyContents({ revision, users, groups, entitled, refresh }: {
  revision: number; users: Choice[]; groups: Choice[]; entitled: boolean; refresh: () => void;
}) {
  const [items, setItems] = useState<SessionPolicyEntry[]>();
  const [provider, setProvider] = useState<ProviderAssurance>();
  const [providerError, setProviderError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [selector, setSelector] = useState<SessionPolicyCommand["selector"]>("managed");
  const [plan, setPlan] = useState<{ command: SessionPolicyCommand; preview: DraftPlan }>();
  const [transition, setTransition] = useState<{ item: SessionPolicyEntry; operation: "schedule" | "retire" }>();
  const start = useAccessOperation();

  useEffect(() => {
    const c = start();
    void sessionPolicyHttp.list(c.signal).then(result => {
      if (c.signal.aborted) return;
      if (result.revision !== revision) { refresh(); return; }
      setItems(result.items);
    }).catch(e => { if (!c.signal.aborted) setError(accessMessage(e)); });
    void sessionPolicyHttp.provider(c.signal).then(result => {
      if (!c.signal.aborted) setProvider(result);
    }).catch(e => { if (!c.signal.aborted) setProviderError(accessMessage(e)); });
    return () => c.abort();
  // The operation controller is tied to the authenticated access context.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revision, refresh]);

  async function preview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const command: SessionPolicyCommand = {
      id: crypto.randomUUID(), selector,
      selector_id: selector === "manual_group" || selector === "user" ? String(values.get("target")) : null,
      role: selector === "legacy_role" ? String(values.get("role")) as SessionPolicyCommand["role"] : null,
      idle_minutes: Number(values.get("idle")), absolute_hours: Number(values.get("absolute")),
      proof_minutes: Number(values.get("proof")),
      factors: values.getAll("factor") as SessionPolicyCommand["factors"],
      operations: values.getAll("operation").map(String),
      effective_at: new Date(String(values.get("effective")) + "Z").toISOString(),
      transition_end: new Date(String(values.get("cutoff")) + "Z").toISOString(),
    };
    const c = start(); setBusy(true); setError(""); setPlan(undefined);
    try {
      const result = await sessionPolicyHttp.preview(revision, command, c.signal);
      if (!c.signal.aborted) setPlan({ command, preview: result });
    } catch (e) { if (!c.signal.aborted) setError(accessMessage(e)); }
    finally { if (!c.signal.aborted) setBusy(false); }
  }
  async function save() {
    if (!plan) return;
    const c = start(); setBusy(true); setError("");
    try {
      await sessionPolicyHttp.apply(revision, plan.command, plan.preview, c.signal);
      if (!c.signal.aborted) { setPlan(undefined); refresh(); }
    } catch (e) { if (!c.signal.aborted) { setError(accessMessage(e)); setPlan(undefined); refresh(); } }
    finally { if (!c.signal.aborted) setBusy(false); }
  }
  const utcNow = new Date().toISOString().slice(0, 16);
  return <div className="mt-4 space-y-5">
    <h2 className="font-semibold">Policies and drafts</h2>
    <p className="text-muted-foreground">Review the affected accounts before saving or scheduling a policy.</p>
    {error && <p role="alert" className="text-destructive">{error}</p>}
    {items && <ul className="space-y-2">{items.map(item =>
      <li key={item.id} className="flex flex-wrap items-center gap-2">
        <span>{item.selector.replaceAll("_", " ")} · {item.phase} · idle {item.idle_minutes} min · absolute {item.absolute_hours} h</span>
        {item.phase==="draft" && entitled && <Button variant="outline" size="sm" onClick={()=>setTransition({item,operation:"schedule"})}>Schedule</Button>}
        {item.phase!=="retired" && <Button variant="outline" size="sm" onClick={()=>setTransition({item,operation:"retire"})}>Retire</Button>}
      </li>
    )}</ul>}
    {transition && <TransitionContents key={transition.item.id+transition.operation} revision={revision}
      item={transition.item} operation={transition.operation} cancel={()=>setTransition(undefined)} refresh={refresh}/>}
    {entitled && items && <form className="grid gap-3 sm:grid-cols-2" onSubmit={preview} onChange={() => setPlan(undefined)}>
      <fieldset disabled={busy} className="contents">
      <label>Scope<select className={field} value={selector} onChange={e => setSelector(e.target.value as SessionPolicyCommand["selector"])}>
        <option value="managed">Managed accounts</option><option value="installation">Installation</option>
        <option value="legacy_role">Global role</option><option value="manual_group">Manual group</option><option value="user">Individual account</option>
      </select></label>
      {selector === "legacy_role" && <label>Role<select name="role" className={field}><option value="admin">Admin</option><option value="analyst">Analyst</option><option value="viewer">Viewer</option></select></label>}
      {(selector === "manual_group" || selector === "user") && <label>{selector === "user" ? "Account" : "Group"}
        <select className={field} name="target" required><option value="">Choose</option>{(selector === "user" ? users : groups).map(x => <option key={x.id} value={x.id}>{x.label}</option>)}</select></label>}
      <label>Idle minutes<input className={field} name="idle" type="number" min={5} max={60} defaultValue={30} required/></label>
      <label>Absolute hours<input className={field} name="absolute" type="number" min={1} max={24} defaultValue={8} required/></label>
      <label>Privileged proof minutes<input className={field} name="proof" type="number" min={1} max={15} defaultValue={10} required/></label>
      <label>Effective time (UTC)<input className={field} name="effective" type="datetime-local" defaultValue={utcNow} required/></label>
      <label>Transition end (UTC)<input className={field} name="cutoff" type="datetime-local" defaultValue={utcNow} required/></label>
      <fieldset className="space-y-1"><legend>Allowed second factors</legend>
        <label className="block"><input type="checkbox" name="factor" value="local_totp" defaultChecked/> Local TOTP</label>
        <label className="block"><input type="checkbox" name="factor" value="verified_idp"/> Approved IdP assurance</label>
      </fieldset>
      <fieldset className="space-y-1"><legend>Privileged operation classes</legend>{actions.map(action =>
        <label key={action} className="block"><input type="checkbox" name="operation" value={action} defaultChecked/> {action.replaceAll("_", " ")}</label>
      )}</fieldset>
      <Button disabled={busy} type="submit">Preview draft</Button>
      </fieldset>
    </form>}
    {plan && <section className="rounded border p-3 space-y-2" aria-live="polite">
      <h3 className="font-semibold">Draft impact</h3>
      <p>{plan.preview.impact.affected_users} accounts · {plan.preview.impact.active_families} active families</p>
      <p>Local recovery candidate: {plan.preview.impact.local_recovery_candidate_exists ? "present" : "unconfirmed"}</p>
      <Button disabled={busy} onClick={() => void save()}>Save draft</Button>
    </section>}
    {provider && <ProviderContents key={provider.version} provider={provider} revision={revision} entitled={entitled} refresh={refresh}/>}
    {providerError && <p role="status" className="text-muted-foreground">Provider assurance: {providerError}</p>}
  </div>;
}

function ProviderContents({provider, revision, entitled, refresh}: {
  provider: ProviderAssurance; revision: number; entitled: boolean; refresh: () => void;
}) {
  const [pending, setPending] = useState<{ command: ProviderAssuranceCommand; plan: ProviderPlan; receipt: string }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const start = useAccessOperation();
  async function confirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const command: ProviderAssuranceCommand = {
      expected_version: provider.version, enabled: data.get("enabled") === "on",
      accepted_acr: String(data.get("acr")).trim().split(/\s+/).filter(Boolean),
      required_amr: String(data.get("amr")).trim().split(/\s+/).filter(Boolean),
      max_age_seconds: Number(data.get("age")),
    };
    const password = String(data.get("password")), code = String(data.get("code"));
    (form.elements.namedItem("password") as HTMLInputElement).value = "";
    (form.elements.namedItem("code") as HTMLInputElement).value = "";
    const c = start(); setBusy(true); setError(""); setPending(undefined);
    try {
      const evidence = await sessionPolicyHttp.confirmProvider(revision, command, password, code, c.signal);
      if (c.signal.aborted) return;
      const plan = await sessionPolicyHttp.providerPreview(revision, command, c.signal);
      if (!c.signal.aborted) setPending({ command, plan, receipt: evidence.receipt });
    } catch (e) { if (!c.signal.aborted) setError(accessMessage(e)); }
    finally { if (!c.signal.aborted) setBusy(false); }
  }
  async function apply() {
    if (!pending) return;
    const c = start(); setBusy(true); setError("");
    try {
      await sessionPolicyHttp.providerApply(revision, pending.command, pending.plan, pending.receipt, c.signal);
      if (!c.signal.aborted) { setPending(undefined); refresh(); }
    } catch (e) { if (!c.signal.aborted) { setError(accessMessage(e)); setPending(undefined); refresh(); } }
    finally { if (!c.signal.aborted) setBusy(false); }
  }
  return <section className="border-t pt-4 space-y-3">
    <h3 className="font-semibold">Trusted IdP assurance</h3>
    <p className="break-all">{provider.issuer} · version {provider.version} · {provider.enabled ? "enabled" : "disabled"}</p>
    <form className="grid gap-3 sm:grid-cols-2" onSubmit={confirm} onChange={() => setPending(undefined)}>
      <fieldset disabled={busy} className="contents">
      <label className="sm:col-span-2"><input name="enabled" type="checkbox" defaultChecked={provider.enabled} disabled={!entitled && !provider.enabled}/> Enable verified assurance</label>
      <label>Approved ACR values<input name="acr" className={field} defaultValue={provider.accepted_acr.join(" ")} required/></label>
      <label>Required AMR methods<input name="amr" className={field} defaultValue={provider.required_amr.join(" ") || "pwd otp"} required/></label>
      <label>Maximum authentication age (seconds)<input name="age" type="number" min={1} max={900} defaultValue={provider.max_age_seconds} className={field} required/></label>
      <label>Local password<input name="password" type="password" autoComplete="current-password" className={field} required/></label>
      <label>Authenticator code<input name="code" inputMode="numeric" autoComplete="one-time-code" type="text" maxLength={6} className={field} required/></label>
      <Button disabled={busy || (!entitled && !provider.enabled)} type="submit">Confirm and preview</Button>
      </fieldset>
    </form>
    {error && <p role="alert" className="text-destructive">{error}</p>}
    {pending && <div className="rounded border p-3 space-y-2" aria-live="polite">
      <p>{pending.plan.affected_families} current IdP-assured families will be revoked.</p>
      <Button disabled={busy} onClick={() => void apply()}>Apply reviewed profile</Button>
    </div>}
  </section>;
}



function TransitionContents({item, operation, revision, cancel, refresh}: {
  item: SessionPolicyEntry; operation: "schedule" | "retire"; revision: number;
  cancel: ()=>void; refresh:()=>void;
}) {
  const [pending,setPending]=useState<{command:SessionPolicyTransitionCommand;plan:SessionPolicyTransitionPlan;receipt:string}>();
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const start=useAccessOperation();
  async function confirm(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form=event.currentTarget, data=new FormData(form);
    const command:SessionPolicyTransitionCommand={id:item.id,expected_version:item.version,operation};
    if(operation==="schedule"){
      command.effective_at=new Date(String(data.get("effective"))+"Z").toISOString();
      command.transition_end=new Date(String(data.get("cutoff"))+"Z").toISOString();
    }
    const password=String(data.get("password")),code=String(data.get("code"));
    (form.elements.namedItem("password") as HTMLInputElement).value="";
    (form.elements.namedItem("code") as HTMLInputElement).value="";
    const c=start();setBusy(true);setError("");setPending(undefined);
    try{
      const proof=await sessionPolicyTransitionHttp.confirm(revision,command,password,code,c.signal);
      if(c.signal.aborted)return;
      const plan=await sessionPolicyTransitionHttp.preview(revision,command,c.signal);
      if(!c.signal.aborted)setPending({command,plan,receipt:proof.receipt});
    }catch(e){if(!c.signal.aborted)setError(accessMessage(e));}
    finally{if(!c.signal.aborted)setBusy(false);}
  }
  async function apply(){
    if(!pending)return;
    const c=start();setBusy(true);
    try{
      await sessionPolicyTransitionHttp.apply(revision,pending.command,pending.plan,pending.receipt,c.signal);
      if(!c.signal.aborted){setPending(undefined);refresh();}
    }catch(e){if(!c.signal.aborted){setPending(undefined);setError(accessMessage(e));refresh();}}
    finally{if(!c.signal.aborted)setBusy(false);}
  }
  return <section className="border rounded p-3 space-y-3">
    <h3 className="font-semibold">{operation==="schedule"?"Review scheduled activation":"Review terminal retirement"}</h3>
    {operation==="retire"&&<p>Retirement leaves existing grants intact and may end regulated session families.</p>}
    <form className="grid gap-2 sm:grid-cols-2" onSubmit={confirm} onChange={()=>setPending(undefined)}>
      <fieldset disabled={busy} className="contents">
        {operation==="schedule"&&<>
          <label>Start UTC<input className={field} name="effective" type="datetime-local"
            defaultValue={new Date(Date.now()+300000).toISOString().slice(0,16)} required/></label>
          <label>Transition end UTC<input className={field} name="cutoff" type="datetime-local"
            defaultValue={new Date(Date.now()+86400000).toISOString().slice(0,16)} required/></label>
        </>}
        <label>Local password<input name="password" type="password" autoComplete="current-password" className={field} required/></label>
        <label>Authenticator code<input name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} className={field} required/></label>
        <Button type="submit" disabled={busy}>Confirm and preview transition</Button>
      </fieldset>
    </form>
    {error&&<p role="alert" className="text-destructive">{error}</p>}
    {pending&&<div className="space-y-2" aria-live="polite">
      <p>{pending.plan.impact.affected_users} accounts · {pending.plan.impact.active_families} active families</p>
      {pending.command.effective_at&&<p>{pending.command.effective_at} → {pending.command.transition_end}</p>}
      <Button onClick={()=>void apply()} disabled={busy}>{operation==="schedule"?"Approve schedule":"Confirm retirement"}</Button>
    </div>}
    <Button variant="outline" onClick={cancel} disabled={busy}>Cancel</Button>
  </section>;
}
