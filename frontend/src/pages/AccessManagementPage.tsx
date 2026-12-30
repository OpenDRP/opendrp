import { useEffect, useRef, useState, type FormEvent } from "react";
import { AdministrativePrompt, confirmationRequired } from "@/components/Access/ConfirmationPrompt";
import { EvidencePanel } from "@/components/Access/EvidencePanel";
import { IdentityPanel } from "@/components/Access/IdentityPanel";
import { SessionPolicyPanel } from "@/components/Access/SessionPolicyPanel";
import { ReviewsPanel } from "@/components/Access/ReviewsPanel";
import { DelegationPanel, PeriodFields } from "@/components/Access/DelegationPanel";
import { toast } from "@/components/ui/use-toast";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { accessMessage, useAccess, useAccessOperation } from "@/components/Access/AccessContext";
import type { AccessAction, AccessChange, AccessClient, AccessChoices, AccessPreview, ActionsByAsset,
  Assignment, Configured, Effective, GlobalAccess, NamedObject, ObjectKind, OwnAccess } from "@/types/access";

const kinds: ObjectKind[] = ["asset_group", "user_group", "role", "assignment"];
const names: Record<ObjectKind, string> = { asset_group: "Asset groups", user_group: "User groups", role: "Roles", assignment: "Assignments" };
const field = "w-full rounded-md border border-input bg-background px-3 py-2 text-sm";
// A new policy revision remounts the page and discards the previous draft.
function reviewError(error: unknown) {
  const message = accessMessage(error);
  if ((error as { response?: { status?: number } })?.response?.status === 409) {
    // Keep only generic instructions outside the session-bound form.
    toast({ variant: "destructive", title: "Review required", description: message });
  }
  return message;
}

const templates: Record<string, AccessAction[]> = {
  Reader: ["assets.read", "findings.read", "dashboard.read"],
  Analyst: ["assets.read", "findings.read", "dashboard.read", "findings.triage"],
  "Report reader": ["assets.read", "findings.read", "reports.read"],
};
type Lists = Record<ObjectKind, (NamedObject | Assignment)[]>;

export default function AccessManagementPage() {
  const access = useAccess();
  if (access.kind !== "ready") return <div><h1 className="text-2xl font-semibold">Access management</h1><p className="mt-3 text-muted-foreground">Access management is unavailable in this installation.</p></div>;
  if (!access.profile.administrator || access.profile.mode !== "legacy") return <p role="alert">Access denied.</p>;
  return <Management client={access.client} profile={access.profile} refresh={access.refresh} />;
}
function Management({ client, profile, refresh }: { client: AccessClient; profile: OwnAccess; refresh: () => void }) {
  const [lists, setLists] = useState<Lists>();
  const [choices, setChoices] = useState<AccessChoices>();
  const [catalog, setCatalog] = useState<{ action: AccessAction; requires: AccessAction[] }[]>([]);
  const [kind, setKind] = useState<ObjectKind>("asset_group");
  const [editing, setEditing] = useState<NamedObject | Assignment>();
  const [draft, setDraft] = useState<AccessChange>();
  const [preview, setPreview] = useState<AccessPreview>();
  const [needsProof, setNeedsProof] = useState(false);
  const [effective, setEffective] = useState<Effective>();
  const [subject, setSubject] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(profile.revision);
  const [reload, setReload] = useState(0);
  const start = useAccessOperation();
  const previewHeading = useRef<HTMLHeadingElement>(null);
  const previewTrigger = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    setLists(undefined);
    setChoices(undefined);
    void Promise.all([
      client.choices(controller.signal), client.actions(controller.signal),
      Promise.all(kinds.map(async k => {
        const items: (NamedObject | Assignment)[] = [];
        let offset = 0;
        for (;;) {
          const page = await client.list(k, offset, controller.signal);
          if (page.revision !== revision) throw { response: { status: 409 } };
          items.push(...page.items);
          if (!page.has_more) return [k, items] as const;
          if (!page.items.length) throw new Error("Invalid continuation");
          offset += page.items.length;
        }
      })),
    ]).then(([options, actions, objects]) => {
      if (controller.signal.aborted) return;
      if (options.revision !== undefined && options.revision !== revision) throw { response: { status: 409 } };
      setLists(Object.fromEntries(objects) as Lists);
      setChoices(options);
      setCatalog(actions);
    }).catch(e => {
      if (!controller.signal.aborted) { setError(accessMessage(e)); refresh(); }
    });
    return () => controller.abort();
  }, [client, revision, reload, refresh]);
  useEffect(() => { if (preview) previewHeading.current?.focus(); }, [preview]);

  async function inspect(change: AccessChange) {
    previewTrigger.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const controller = start();
    setDraft(change); setBusy(true); setNeedsProof(false); setPreview(undefined); setEffective(undefined); setError(""); setMessage("");
    try {
      const result = await client.preview(revision, change, controller.signal);
      if (!controller.signal.aborted) setPreview(result);
    } catch (e) {
      if (!controller.signal.aborted) { setError(reviewError(e)); if ((e as {response?: {status?: number}}).response?.status === 409) refresh(); }
    } finally { if (!controller.signal.aborted) setBusy(false); }
  }
  async function apply(receipt?: string) {
    if (!preview || !draft || preview.dependencies.length || (preview.requires_entitlement && !preview.entitlement_available)) return;
    const controller = start();
    setBusy(true); setError(""); setMessage("");
    try {
      const result = receipt
        ? await client.apply(preview.revision, preview.command, preview.preview_digest, controller.signal, receipt)
        : await client.apply(preview.revision, preview.command, preview.preview_digest, controller.signal);
      if (controller.signal.aborted) return;
      setNeedsProof(false); setRevision(result.revision); setDraft(undefined); setEditing(undefined); setPreview(undefined); setMessage("Access change saved.");
      refresh();
    } catch (e) {
      if (!receipt && await confirmationRequired(e)) {
        if (!controller.signal.aborted) setNeedsProof(true);
        return;
      }
      if (!controller.signal.aborted) {
        setNeedsProof(false); setPreview(undefined); setError(reviewError(e)); setEffective(undefined);
        refresh();
      }
    } finally { if (!controller.signal.aborted) setBusy(false); }
  }
  async function explain() {
    const controller = start();
    setBusy(true); setEffective(undefined); setError("");
    try {
      const result = await client.effective(subject, controller.signal);
      if (!controller.signal.aborted) {
        if (result.revision !== revision) { setError("Access changed. Refresh before inspecting access."); refresh(); }
        else setEffective(result);
      }
    } catch(e) { if (!controller.signal.aborted) setError(accessMessage(e)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  const entitled = profile.license === "active" || profile.license === "grace";
  return <div className="space-y-5">
    <header className="space-y-1"><h1 className="text-2xl font-semibold">Access management</h1>
      <p className="text-sm text-muted-foreground">Manage staff permissions and asset scopes. Every change requires a current server preview.</p>
      <p className="text-sm">Policy revision {revision} · {profile.license === "grace" ? `Subscription grace period until ${profile.grace_end ?? "the verified deadline"}` : entitled ? "Subscription active" : "Access expansion unavailable"}</p>
    </header>
    {error && <div className="rounded-md border border-destructive/40 p-3 text-sm" role="alert">{error} <Button size="sm" variant="outline" onClick={() => { setPreview(undefined); setEffective(undefined); setError(""); setReload(n => n + 1); refresh(); }}>Refresh</Button></div>}
    {message && <p role="status">{message}</p>}
    {profile.evidence && <EvidencePanel />}
    {!lists || !choices ? <p role="status">Loading access policy…</p> : <>
      {choices.may_enroll && choices.remaining?.oidc && <IdentityPanel revision={revision} users={Array.from(new Map([...choices.users,...choices.convertible,...choices.remaining.accounts].map(x=>[x.id,x])).values())} groups={lists.user_group.filter((x):x is NamedObject=>"name" in x).map(x=>({id:x.id,label:x.name}))} entitled={entitled} refresh={refresh}/>}
      {choices.may_enroll && <SessionPolicyPanel revision={revision} users={Array.from(new Map([...choices.users,...choices.convertible,...(choices.remaining?.accounts ?? [])].map(x=>[x.id,x])).values())} groups={lists.user_group.filter((x):x is NamedObject=>"name" in x).map(x=>({id:x.id,label:x.name}))} entitled={entitled} refresh={refresh}/>}
      {choices.may_enroll && <ReviewsPanel revision={revision} refresh={refresh}/>}
      {choices.may_enroll && <DelegationPanel revision={revision} admin={{lists, choices, entitled}}/>}
      {choices.remaining && <Enrollment key={revision} revision={revision} choices={choices} client={client} refresh={refresh} entitled={entitled}/>}
      <div className="flex flex-wrap gap-2" aria-label="Access sections">{kinds.map(k => <Button key={k} variant={k === kind ? "default" : "outline"} aria-pressed={k === kind} disabled={busy} onClick={() => { setKind(k); setEditing(undefined); setPreview(undefined); setDraft(undefined); setEffective(undefined); }}>{names[k]}</Button>)}</div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card><CardHeader><CardTitle as="h2">{names[kind]}</CardTitle></CardHeader><CardContent className="space-y-3">
          {lists[kind].length === 0 && <p className="text-muted-foreground text-sm">No entries.</p>}
          {lists[kind].map(item => <div key={item.id} className="flex flex-wrap items-center justify-between gap-2 border-b pb-3">
            <div className="min-w-0 break-all text-sm"><div className="font-medium">{"name" in item ? item.name : labelOf(item.role_id, lists.role) + " · " + labelOf(item.asset_group_id, lists.asset_group)}</div>
              {"user_id" in item && <div className="text-muted-foreground">{item.user_id ? labelOf(item.user_id, choices.users) : labelOf(item.user_group_id ?? "", lists.user_group)}</div>}
              {"starts_at" in item && item.starts_at && <div>{item.starts_at} – {item.ends_at}</div>}
              <div className="text-muted-foreground">{item.is_active ? "Active" : "Inactive"}</div>
            </div>
            <div className="flex flex-wrap gap-2"><Button variant="outline" size="sm" disabled={busy} onClick={() => {setEditing(item);setPreview(undefined);setDraft(undefined);}}>Replace</Button><Button variant="outline" size="sm" disabled={busy} onClick={() => void inspect({ kind: "remove", target: kind, id: item.id })}>{kind === "assignment" ? "Revoke" : "Remove"}</Button></div>
          </div>)}
          {kind !== "assignment" && <p className="text-xs text-muted-foreground">Replace sets the complete membership or action list. Review each selection and the resulting access before confirming.</p>}
        </CardContent></Card>
        <Card><CardHeader><CardTitle as="h2">{editing?"Replace":"Create"} {names[kind].toLowerCase().replace(/s$/, "")}</CardTitle></CardHeader><CardContent>
          {(entitled || editing) ? <><CreateForm key={kind+(editing?.id??"new")} existing={editing} kind={kind} choices={choices} lists={lists} catalog={catalog} busy={busy || !!preview} onPreview={inspect} />{editing&&<Button className="mt-3" variant="outline" onClick={()=>{setEditing(undefined);setPreview(undefined);setDraft(undefined);}}>Cancel replacement</Button>}</> : <p className="text-sm text-muted-foreground">Your subscription does not allow new assignments or groups. Existing access can still be revoked.</p>}
        </CardContent></Card>
      </div>
      <Card><CardHeader><CardTitle as="h2">Staff access</CardTitle></CardHeader><CardContent className="space-y-3">
        <label className="block text-sm">Employee<select className={field} value={subject} onChange={e => { setSubject(e.target.value); setEffective(undefined); }}><option value="">Select an employee</option>{[...choices.users,...choices.convertible].map(u => <option key={u.id} value={u.id}>{u.label}</option>)}</select></label>
        <div className="flex flex-wrap gap-2"><Button variant="outline" disabled={!subject || busy} onClick={() => void explain()}>Explain access</Button>
          {choices.convertible.some(u => u.id === subject) && <Button disabled={busy || !entitled} onClick={() => void inspect({kind: "convert", id: subject})}>Preview conversion</Button>}</div>
        <p className="text-sm text-muted-foreground">Global and local recovery administrators must remain available. The server verifies this before saving.</p>
        {choices.convertible.length > 0 && <div className="text-sm"><p className="font-medium">Accounts eligible for conversion</p><ul className="list-disc pl-5">{choices.convertible.map(u => <li key={u.id}>{u.label}</li>)}</ul></div>}
        {effective && <div className="space-y-2"><p>Mode: {effective.configured.mode}</p><p className="font-medium">Effective permissions</p><ActionRows actions={effective.effective_actions} /><SourceRows account={effective.configured} /></div>}
      </CardContent></Card>
    </>}
    {preview && <Card><CardHeader><h2 ref={previewHeading} tabIndex={-1} className="font-semibold">Review change</h2></CardHeader><CardContent className="space-y-3">
      <p className="text-sm">Revision {preview.revision}. Review the server-calculated effect before confirming.</p>
      <Proposal change={preview.command} choices={choices} lists={lists}/>
      {Object.entries(preview.cascade??{}).map(([id, loss])=><p key={id} className="break-all">
        Limit {id} · {loss.paths.length} removed paths · {loss.excluded.length} excluded employees · {loss.terminated.length} grants end
      </p>)}
      {preview.dependencies.length > 0 && <p role="alert" className="break-all">Remove dependent assignments first: {preview.dependencies.join(", ")}</p>}
      {preview.requires_entitlement && !preview.entitlement_available && <p role="alert">The requested expansion is unavailable under the current subscription.</p>}
      {!Object.keys(preview.affected).length && <p>No effective staff permissions change.</p>}
      {Object.entries(preview.affected).map(([id, delta]) => <section key={id} className="rounded-md border p-3 space-y-2 text-sm break-words">
        <h3 className="font-semibold break-all">{choices ? labelOf(id, [...choices.users, ...choices.convertible]) : id}</h3>
        <p className="font-medium">Added</p><ActionRows actions={delta.added} />
        <p className="font-medium">Lost</p><ActionRows actions={delta.lost} />
        <p className="font-medium">Remaining configured access</p><ActionRows actions={delta.after.actions} /><SourceRows account={delta.after} />
        <p>Global permissions removed: {delta.global_lost.join(", ") || "None"}</p>
        <p>Global permissions added: {delta.global_added.join(", ") || "None"}</p>
        {preview.impact[id] && <p className="text-muted-foreground">Sessions {preview.impact[id].session_families} · Jobs {preview.impact[id].pending_or_running_jobs} · Created reports {preview.impact[id].created_reports} · Report recipients {preview.impact[id].report_recipients}. Access is rechecked before use.</p>}
      </section>)}
      {needsProof && <AdministrativePrompt operation="access"
        command={{revision:preview.revision,change:preview.command,preview_digest:preview.preview_digest}}
        proceed={receipt=>void apply(receipt)} cancel={()=>{setNeedsProof(false);setPreview(undefined);setDraft(undefined);}}/>}
      <div className="flex flex-wrap gap-2"><Button disabled={needsProof || busy || !!preview.dependencies.length || (preview.requires_entitlement && !preview.entitlement_available)} onClick={() => void apply()}>Confirm change</Button><Button variant="outline" disabled={busy} onClick={() => {setNeedsProof(false);setPreview(undefined);setDraft(undefined); requestAnimationFrame(()=>previewTrigger.current?.focus());}}>Cancel</Button></div>
    </CardContent></Card>}
    {!preview && draft && !busy && <Button variant="outline" onClick={() => void inspect(draft)}>Review again</Button>}
  </div>;
}

function Enrollment({revision, choices, client, refresh, entitled}: {
  revision: number; choices: AccessChoices; client: AccessClient; refresh: () => void; entitled: boolean;
}) {
  const [review, setReview] = useState<{digest: string; remaining: GlobalAccess}>();
  const [needsProof, setNeedsProof] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const start = useAccessOperation();
  const inventory = review?.remaining ?? choices.remaining;
  if (!inventory) return null;
  async function change(receipt?: string) {
    if (!client.enroll) return;
    const request = start();
    setBusy(true);
    setError("");
    try {
      const response = receipt
        ? await client.enroll(revision, review?.digest, request.signal, receipt)
        : await client.enroll(revision, review?.digest, request.signal);
      if (request.signal.aborted) return;
      if (!review && response.revision === revision && response.preview_digest && response.remaining) {
        setReview({digest: response.preview_digest, remaining: response.remaining});
      } else {
        setNeedsProof(false); setReview(undefined);
        refresh();
      }
    } catch (e) {
      if (review && !receipt && await confirmationRequired(e)) {
        if (!request.signal.aborted) setNeedsProof(true);
        return;
      }
      if (!request.signal.aborted) { setNeedsProof(false); setReview(undefined); setError(reviewError(e)); refresh(); }
    } finally { if (!request.signal.aborted) setBusy(false); }
  }
  return <details className="rounded-lg border p-4 text-sm space-y-3 break-words">
    <summary className="font-medium cursor-pointer">Protected enrollment · {choices.protected ? "Enabled" : "Off"}</summary>
    <p>New local and SSO employees start without data access. Existing accounts and global deliveries keep their current access.</p>
    <p>Global accounts · {inventory.accounts.map(x=>x.label).join(", ") || "None"}</p>
    <p>Service tokens · {inventory.automation.map(x=>x.label).join(", ") || "None"}</p>
    <p>Connectors · {inventory.connectors.map(x=>x.label).join(", ") || "None"}</p>
    <p>OIDC {inventory.oidc ? "configured" : "off"} · Common reports {inventory.common_reports}</p>
    <p>Alert channels · {inventory.channels.join(", ") || "None"}. Review recipients in Settings before enabling.</p>
    {!choices.protected && (!choices.may_enroll ? <p>A local recovery administrator must sign in with a password.</p> :
      <Button disabled={needsProof || !entitled || busy || !client.enroll} onClick={()=>void change()}>{review ? "Confirm protected enrollment" : "Review enrollment"}</Button>)}
    {review && needsProof && <AdministrativePrompt operation="enrollment" command={{revision,preview_digest:review.digest}}
      proceed={receipt=>void change(receipt)} cancel={()=>{setNeedsProof(false);setReview(undefined);}}/>}
    {review && <Button variant="outline" disabled={busy} onClick={()=>{setNeedsProof(false);setReview(undefined);}}>Cancel enrollment</Button>}
    {error && <p role="alert">{error}</p>}
  </details>;
}

function Proposal({change,choices,lists}:{change:AccessChange;choices?:AccessChoices;lists?:Lists}) {
  const mode = change.kind === "remove" ? "Remove " + names[change.target] : change.kind === "convert" ? "Convert account to managed" : (change.create ? "Create " : "Replace ") + names[change.kind];
  return <div className="rounded-md bg-muted p-3 text-sm space-y-1 break-all">
    <p className="font-medium">{mode}</p>
    {"name" in change && <p>{change.name} · {change.is_active?"Active":"Inactive"}</p>}
    {"actions" in change && <p>Actions: {change.actions.join(", ") || "None"}</p>}
    {"members" in change && <p>Members: {change.members.map(id=>labelOf(id,change.kind==="asset_group"?(choices?.assets??[]):(choices?.users??[]))).join(", ") || "Empty group"}</p>}
    {change.kind==="assignment" && <p>Recipient {labelOf(change.user_id??change.user_group_id??"",[...(choices?.users??[]),...(lists?.user_group??[])])} · Role {labelOf(change.role_id,lists?.role??[])} · Scope {labelOf(change.asset_group_id,lists?.asset_group??[])} · {change.is_active?"Active":"Inactive"}</p>}
    {(change.kind==="remove"||change.kind==="convert") && <p>Object {change.id}</p>}
  </div>;
}

function labelOf(id: string, items: ({id: string; name?: string; label?: string} | Assignment)[]) {
  const row = items.find(item => item.id === id);
  return row ? ("name" in row && row.name) || ("label" in row && row.label) || id : id;
}
function ActionRows({actions}: {actions: ActionsByAsset}) {
  const rows = Object.entries(actions);
  return rows.length ? <ul className="list-disc pl-5 text-sm break-all">{rows.map(([action, ids]) => <li key={action}>{action}: {ids.join(", ") || "Empty scope"}</li>)}</ul> : <p className="text-sm text-muted-foreground">None</p>;
}
function SourceRows({account}: {account: Configured}) {
  return <ul className="text-sm space-y-1 break-all">{Object.entries(account.sources).map(([id, source]) => <li key={id}>Assignment {id} · {source.delegated ? "Delegated" : source.origin === "external" ? "External membership" : "Independent"} {source.state} {source.ends_at} · {source.group ? "Group " + source.group : "Direct"} · Scope {source.scope}<ActionRows actions={source.actions}/></li>)}</ul>;
}

function CreateForm({kind, choices, lists, catalog, onPreview, busy, existing}: {existing?: NamedObject | Assignment; kind: ObjectKind; choices: AccessChoices; lists: Lists; catalog: {action: AccessAction; requires: AccessAction[]}[]; onPreview: (change: AccessChange) => Promise<void>; busy: boolean}) {
  const [name,setName] = useState(existing && "name" in existing ? existing.name : "");
  const [active,setActive] = useState(existing?.is_active??true);
  const [replaceConfirmed,setReplaceConfirmed]=useState(false);
  const [members,setMembers] = useState<string[]>(existing && "members" in existing ? existing.members ?? [] : []);
  const [actions,setActions] = useState<AccessAction[]>(existing && "actions" in existing ? existing.actions ?? [] : []);
  const [role,setRole] = useState(existing&&"role_id" in existing?existing.role_id:"");
  const [scope,setScope] = useState(existing&&"asset_group_id" in existing?existing.asset_group_id:"");
  const [subject,setSubject] = useState(existing&&"user_id" in existing?(existing.user_id??existing.user_group_id??""):"");
  const [group,setGroup] = useState(!!(existing&&"user_group_id" in existing&&existing.user_group_id));
  const [temporary,setTemporary] = useState(false);
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if(existing&&kind!=="assignment"&&!replaceConfirmed)return;
    const id = existing?.id??crypto.randomUUID();
    if (kind === "assignment") {
      if (!role || !scope || !subject) return;
      const fields = new FormData(e.currentTarget);
      const period = temporary ? {starts_at: fields.get("from")+"Z", ends_at: fields.get("to")+"Z", basis: String(fields.get("basis"))} : {};
      void onPreview({...period,kind,id,create:!existing,is_active:active,role_id:role,asset_group_id:scope,user_id:group?null:subject,user_group_id:group?subject:null});
      return;
    }
    const base = {id,create:!existing,is_active:active,name:name.trim(),description:existing&&"description" in existing?existing.description:null};
    if (!base.name) return;
    void onPreview(kind === "role" ? {...base,kind,actions} : {...base,kind,members});
  }
  return <form onSubmit={submit}><fieldset disabled={busy} className="space-y-3">
    {kind === "assignment" ? <>
      {!existing && <label className="flex gap-2 text-sm"><input type="checkbox" checked={temporary} onChange={e=>setTemporary(e.target.checked)}/> Temporary assignment</label>}
      {temporary && <PeriodFields/>}
      <label className="flex gap-2 items-center text-sm"><input type="checkbox" checked={group} onChange={e => {setGroup(e.target.checked);setSubject("");}}/> Assign to a user group</label>
      <label className="block text-sm">Recipient<select required className={field} value={subject} onChange={e => setSubject(e.target.value)}><option value="">Select recipient</option>{(group ? lists.user_group.filter(i => i.is_active) : choices.users).map(i => <option key={i.id} value={i.id}>{labelOf(i.id,group?lists.user_group:choices.users)}</option>)}</select></label>
      <label className="block text-sm">Role<select required className={field} value={role} onChange={e => setRole(e.target.value)}><option value="">Select role</option>{lists.role.filter(i => i.is_active).map(i => <option key={i.id} value={i.id}>{labelOf(i.id,lists.role)}</option>)}</select></label>
      <label className="block text-sm">Asset group<select required className={field} value={scope} onChange={e => setScope(e.target.value)}><option value="">Select scope</option>{lists.asset_group.filter(i => i.is_active).map(i => <option key={i.id} value={i.id}>{labelOf(i.id,lists.asset_group)}</option>)}</select></label>
    </> : <>
      <label className="block text-sm">Name<input required maxLength={120} className={field} value={name} onChange={e => setName(e.target.value)}/></label>
      {kind === "role" ? <>
        <label className="block text-sm">Role template<select className={field} defaultValue="" onChange={e => setActions(templates[e.target.value] ?? [])}><option value="">Custom role</option>{Object.keys(templates).map(t => <option key={t}>{t}</option>)}</select></label>
        <fieldset className="space-y-2"><legend className="text-sm font-medium">Permissions</legend>{catalog.map(item => <label key={item.action} className="flex gap-2 items-start text-sm"><input type="checkbox" checked={actions.includes(item.action)} onChange={e => setActions(old => e.target.checked ? [...new Set([...old,item.action])] : old.filter(a => a !== item.action))}/><span>{item.action}{item.requires.length > 0 && <span className="block text-xs text-muted-foreground">Requires {item.requires.join(", ")}</span>}</span></label>)}</fieldset>
      </> : <fieldset className="space-y-2"><legend className="font-medium text-sm">Members</legend>{(kind === "asset_group" ? choices.assets : choices.users).map(i => <label key={i.id} className="flex gap-2 text-sm"><input type="checkbox" checked={members.includes(i.id)} onChange={e => setMembers(old => e.target.checked ? [...old,i.id] : old.filter(id => id !== i.id))}/>{i.label}</label>)}</fieldset>}
    </>}
    {existing&&<label className="flex gap-2 text-sm"><input type="checkbox" checked={active} onChange={e=>setActive(e.target.checked)}/> Active</label>}
    {existing&&kind!=="assignment"&&<label className="flex gap-2 text-sm"><input type="checkbox" checked={replaceConfirmed} onChange={e=>setReplaceConfirmed(e.target.checked)}/> Replace the entire list with my selections</label>}
    <Button type="submit" disabled={busy||(!!existing&&kind!=="assignment"&&!replaceConfirmed)}>Preview change</Button>
  </fieldset></form>;
}
