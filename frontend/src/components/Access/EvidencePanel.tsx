import { useEffect, useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { evidenceStatus, evidenceQuery, evidencePreview, evidenceApply, type EvidenceStatus as Status, type EvidencePage as Page, type EvidencePreview as Preview } from "@/lib/accessHttp";
import { confirmLegacy } from "@/lib/accessHttp";
import { saveAccessFile, useAccessOperation } from "./AccessContext";

const field = "w-full min-w-0 rounded-md border border-input bg-background p-2 text-sm";
const when = (d: number) => new Date(d).toISOString().slice(0,16);
const labels: Record<string,string> = {
  query:"Inspect history",case:"Create case",hold:"Place hold",release:"Release hold",archive:"Enable archiving",
  download:"Download case",revoke:"Revoke copy",segment:"Export segment",resume:"Resume delivery",pause:"Pause delivery",
  replay:"Replay event",destination:"Set destination",retention:"Extend retention",checkpoint:"Verify checkpoint",
  reconcile:"Reconcile recovery",
};

export function EvidencePanel() {
  const [status, setStatus] = useState<Status>();
  const [preview, setPreview] = useState<Preview>();
  const [page, setPage] = useState<Page & {ref:string}>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const start = useAccessOperation();
  const opener = useRef<HTMLButtonElement>(null);
  const prompt = useRef<HTMLHeadingElement>(null);
  const first = useRef(Date.now());

  function clear() {
    start().abort();
    setPage(undefined); setPreview(undefined); setStatus(undefined); setMessage(""); setBusy(false);
  }
  useEffect(() => {
    window.addEventListener("pagehide", clear);
    window.addEventListener("pageshow", clear);
    document.addEventListener("visibilitychange", clear);
    return () => {
      window.removeEventListener("pagehide", clear);
      window.removeEventListener("pageshow", clear);
      document.removeEventListener("visibilitychange", clear);
    };
  }, []);
  useEffect(() => {
    if (!preview) return;
    prompt.current?.focus();
    const id = window.setTimeout(clear, Math.max(1, Date.parse(preview.expires_at) - Date.now()));
    return () => window.clearTimeout(id);
  }, [preview]);
  useEffect(() => {
    if (!page) return;
    const id = window.setTimeout(clear, 60000);
    return () => window.clearTimeout(id);
  }, [page]);

  async function run(fn:(signal: AbortSignal)=>Promise<void>) {
    const {signal} = start();
    setBusy(true); setMessage("");
    try { await fn(signal); }
    catch {
      if (!signal.aborted) {
        setPage(undefined); setPreview(undefined); setStatus(undefined);
        setMessage("Could not verify access or complete this operation. Refresh and check its status before retrying.");
      }
    } finally { if (!signal.aborted) setBusy(false); }
  }
  async function load(signal: AbortSignal) {
    const {data} = await evidenceStatus(signal);
    if (!signal.aborted) setStatus(data);
  }
  function propose(kind:string, values:object={}, scope="Current installation") {
    setPage(undefined); setPreview(undefined);
    void run(async signal => {
      const {data} = await evidencePreview(kind,values,signal);
      if (!signal.aborted) setPreview({...data,kind,scope});
    });
  }
  async function readPage(signal:AbortSignal, ref:string, cursor?:string) {
    const {data} = await evidenceQuery({ref,cursor},signal);
    if (!signal.aborted) setPage({...data,ref});
  }
  function apply(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!preview) return;
    const input = new FormData(e.currentTarget);
    e.currentTarget.reset();
    const {kind,digest,preview_ref} = preview;
    void run(async signal => {
      const {receipt} = await confirmLegacy({purpose:"policy",challenge:digest},
        String(input.get("password")),String(input.get("code")),signal);
      if (signal.aborted) return;
      const binary = kind==="download" || kind==="segment";
      const {data} = await evidenceApply(kind,{digest,preview_ref},receipt,signal);
      if (signal.aborted) return;
      setPreview(undefined);
      if (data instanceof Blob && binary) saveAccessFile(data,"audit-evidence.zip");
      else if (data instanceof Blob || binary) throw new Error("Unexpected response");
      else if (kind==="query") await readPage(signal,preview_ref);
      else setMessage(data.state==="second_admin_required"?"Hold retained. A different administrator must confirm.":
        data.state==="queued"?"Case queued. Refresh to check availability.":"Operation recorded.");
      if (!signal.aborted) await load(signal);
    });
  }
  function select(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const kind = (e.nativeEvent as SubmitEvent).submitter?.getAttribute("value");
    if (!kind) return;
    const startTime = new Date(form.get("start")+"Z").toISOString();
    const endTime = new Date(form.get("end")+"Z").toISOString();
    const selector: Record<string,string> = {start:startTime,end:endTime};
    for (const key of ["category","action","actor","stage","outcome","operation"]) {
      const value=String(form.get(key) ?? "").trim();
      if (value) selector[key]=value;
    }
    if (kind==="hold" && Object.keys(selector).some(k=>!["start","end","category"].includes(k))) {
      setMessage("Holds cover an entire class and period. Clear the other filters first."); return;
    }
    propose(kind,{selector},Object.values(selector).join(" · "));
  }
  const may = (kind:string) => status?.actions.includes(kind);
  const button = (kind:string, target?:string) => may(kind) &&
    <Button type="button" variant="outline" size="sm" onClick={()=>propose(kind,target?{target}:{},target)}>{labels[kind]}</Button>;
  const cancel=()=>{setPreview(undefined);opener.current?.focus();};
  return <section className="space-y-3 rounded-lg border p-4 text-sm [overflow-wrap:anywhere]" aria-label="Audit evidence"
    onKeyDown={e=>{if(e.key==="Escape"){clear();opener.current?.focus();}}}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="text-base font-semibold">Audit evidence</h2>
      <Button type="button" ref={opener} variant="outline" disabled={busy}
        onClick={()=>{clear(); void run(load);}}>{status?"Refresh evidence":"Open evidence"}</Button>
    </div>
    <p role="status">{busy?"Verifying…":message}</p>
    {status && <p className="text-muted-foreground">Policy {status.revision} · {status.frozen?"Recovery quarantine":"Local history"} ·
      {" "}{status.checkpoint?"External checkpoint "+status.number:"No external checkpoint"} · {status.archiving?"Archiving on":"Archiving off"}</p>}
    {preview && <form className="space-y-3 rounded-md bg-muted p-3" onSubmit={apply}>
      <h3 ref={prompt} tabIndex={-1} className="font-semibold">Review · {labels[preview.kind]}</h3>
      <p>{preview.scope}</p>
      <p>{preview.count} matching records · Policy {preview.revision} · Expires {preview.expires_at}</p>
      {preview.prior_purges!=null && <p>Earlier purge batches may affect this period ({preview.prior_purges}).</p>}
      {preview.kind==="release" && <p>Two different administrators must confirm. Eligible records can then be permanently removed.</p>}
      {preview.kind==="destination" && <p>A new destination starts paused. Earlier jobs stay with their original destination.</p>}
      <div className="grid gap-3 md:grid-cols-2">
        <label>Password<input className={field} type="password" autoComplete="off" required name="password"/></label>
        <label>Authenticator code<input className={field} required inputMode="numeric" pattern="[0-9]{6}" autoComplete="off" name="code"/></label>
      </div>
      <Button disabled={busy} type="submit">Confirm action</Button>{" "}
      <Button disabled={busy} type="button" variant="outline" onClick={cancel}>Cancel</Button>
    </form>}
    {status && !preview && <fieldset className="min-w-0 space-y-3" disabled={busy}>
      {may("query") && <form onSubmit={select} className="space-y-3">
        <p>Up to 31 days and 10,000 events. Missing records do not prove inactivity. Reads may be disabled or sampled.</p>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <label>From UTC<input className={field} type="datetime-local" name="start" required defaultValue={when(first.current-86400000)}/></label>
          <label>Until UTC, exclusive<input className={field} type="datetime-local" name="end" required defaultValue={when(first.current)}/></label>
          <label>Class<input className={field} name="category" maxLength={48}/></label>
          <label>Action<input className={field} name="action" maxLength={120}/></label>
          <label>Operation ID<input className={field} name="operation" maxLength={36}/></label>
          {Object.entries({actor:["human","host","system","service","provisioning"],outcome:["success","denied","failed","pending","unknown"],stage:["observed","committed","authorized","requested","rejected"]}).map(([key,options])=>
            <label className="capitalize" key={key}>{key}<select className={field} name={key}><option value="">All</option>{options.map(v=><option key={v}>{v}</option>)}</select></label>)}
        </div>
        <div className="flex flex-wrap gap-2">{["query","case","hold"].map(k=>may(k)&&<Button key={k} type="submit" value={k} variant="outline">{labels[k]}</Button>)}</div>
      </form>}
      {page && <div className="space-y-2" aria-label="History">
        {page.rows.map(row=><div key={row.event} className="border-t pt-2"><strong>{row.action} · {row.outcome}</strong>
          <p>{row.occurred_at} · {row.actor_kind} · {row.stage} · {row.coverage}</p><p>Operation {row.operation ?? "unknown"}</p></div>)}
        {!page.rows.length && <p>No matching events in this snapshot.</p>}
        {page.next && <Button type="button" onClick={()=>void run(s=>readPage(s,page.ref,page.next))}>Next page</Button>}
      </div>}
      <details><summary className="cursor-pointer font-medium">Cases and archive</summary>
        <p>Share the trusted public key separately. Revoking a copy cannot recall a file already issued.</p>
        {status.bundles.map(i=><div className="space-y-2 border-t py-2" key={i.id}>{i.number?"Segment "+i.number:"Case"} · {i.id} · {i.state} {i.expires}
          <div className="flex flex-wrap gap-2">{i.state==="sealed"?button("segment",i.id):i.state==="ready"&&<>{button("download",i.id)}{button("revoke",i.id)}</>}</div></div>)}
        {!status.archiving && button("archive")}
        {["checkpoint","reconcile"].map(k=>may(k)&&<form key={k} onSubmit={e=>{
          e.preventDefault();const statement=String(new FormData(e.currentTarget).get("statement"));propose(k,{statement},"Signed custodian statement");
        }}><label>Signed {k} statement<textarea required name="statement" maxLength={16384} className={field}/></label>
          <Button variant="outline">{labels[k]}</Button></form>)}
      </details>
      <details><summary className="cursor-pointer font-medium">Retention and holds · {status.holds.length}</summary>
        <p>Class extensions in days. Zero keeps records indefinitely.</p>
        {Object.entries(status.periods).map(([k,v])=><p key={k}>{k} · {v}</p>)}
        {may("retention")&&<form onSubmit={e=>{e.preventDefault();const f=new FormData(e.currentTarget);
          const category=String(f.get("category"));const days=Number(f.get("days"));propose("retention",{category,days},category+" · "+days+" days");}}>
          <label>Event class<input required className={field} name="category"/></label>
          <label>Days<input required type="number" min="0" max="3650" name="days" className={field}/></label>
          <Button variant="outline">Extend retention</Button></form>}
        {status.holds.map(h=><div key={h.id} className="border-t py-2"><p>{h.category||"All classes"} · {h.start} – {h.end} · {h.id}</p>{button("release",h.id)}</div>)}
        {status.more_holds && <p>Only the first 100 holds are shown.</p>}
      </details>
      <details><summary className="cursor-pointer font-medium">Syslog TLS · {status.paused?"Paused":"Enabled"}</summary>
        <p>{status.destination||"No destination"} · Generation {status.generation} · {status.usage.count} outstanding · {status.usage.bytes} bytes</p>
        {status.usage.warning && <p role="alert">Queue nearing capacity. Review delivery before adding work.</p>}
        {status.gap && <p role="alert">Coverage gap since {status.gap}. Reconcile before resuming.</p>}
        {status.queue.map(q=><p key={q.state}>{q.state==="transport_written"?"Written to transport":q.state} · {q.count} · {q.since}</p>)}
        <p>A transport write does not establish receipt or storage.</p>
        {status.failures.map(f=><p key={f.id}>{f.reason} · {f.tries} attempts · {f.id} {f.state==="dead"&&!status.usage.restricted&&button("replay",f.id)}</p>)}
        {may("destination") && !status.usage.restricted && status.destinations.map(destination=>
          <Button key={destination} variant="outline" type="button" onClick={()=>propose("destination",{destination},destination)}>Select {destination}</Button>)}
        {status.destination && button(status.paused?"resume":"pause")}
      </details>
    </fieldset>}
  </section>;
}
