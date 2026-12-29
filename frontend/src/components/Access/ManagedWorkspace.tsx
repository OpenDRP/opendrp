import { formatDateTime, localEquivalent, TIME_ZONE_HINT } from "@/lib/datetime";
import { useEffect, useState, type FormEvent } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { APP_NAME } from "@/lib/appMeta";
import { useAuthStore } from "@/store/auth";
import { accessMessage, saveAccessFile, useAccessOperation, useAccess } from "./AccessContext";
import { ConfirmationPrompt, confirmationRequired } from "./ConfirmationPrompt";
import { DelegationPanel } from "./DelegationPanel";
import { RestrictedReports } from "./RestrictedReports";
import type { AccessClient, AccessQuery, Dataset, OwnAccess, ScopedDashboard, ScopedPage, ScopedRow } from "@/types/access";

const datasets: {path: string; label: string; key: Dataset}[] = [
  {path:"assets",label:"Assets",key:"assets"}, {path:"phishing",label:"Phishing",key:"phishing"},
  {path:"breaches",label:"Breaches",key:"breaches"}, {path:"dns-security",label:"DNS Security",key:"dns"},
  {path:"exposure",label:"Exposure",key:"exposure"}, {path:"findings",label:"Findings",key:"findings"},
];
const field = "rounded-md border border-input bg-background px-3 py-2 text-sm w-full";
export function ManagedWorkspace({client,profile}: {client: AccessClient; profile: OwnAccess}) {
  const {pathname} = useLocation();
  const user = useAuthStore(s=>s.user);
  const enabled = profile.license === "active" || profile.license === "grace";
  const links = enabled ? datasets.filter(d => profile.actions.includes(d.key === "assets" ? "assets.read" : "findings.read")) : [];
  const [section, ...parts] = pathname.split("/").filter(Boolean);
  const dataset = links.find(d => d.path === section);
  const status = !enabled ? profile.license === "unavailable" ? "Access policy is temporarily unavailable." : profile.license === "community" ? "Access management is unavailable in this edition." : "Your subscription has ended. Your assignments are retained."
    : !profile.assigned ? "No access has been assigned to your account." : !profile.actions.length ? "No data permissions are available." : "";
  let content;
  if (section === "security" && !parts.length) content = <Outlet />;
  else if (status) content = <Card><CardHeader><CardTitle as="h2">Your access</CardTitle></CardHeader><CardContent><p role="status">{status}</p><p className="mt-2 text-sm text-muted-foreground">You can still manage your own account security.</p></CardContent></Card>;
  else if ((!section || section === "dashboard") && profile.actions.includes("dashboard.read")) content = <ScopedOverview client={client} revision={profile.revision}/>;
  else if (section === "reports" && profile.actions.includes("reports.read") && !parts.length) content = <RestrictedReports client={client} profile={profile}/>;
  else if (dataset && parts.length <= (dataset.key === "assets" ? 1 : 0)) content = <ScopedCollection key={pathname} client={client} profile={profile} dataset={dataset.key} title={dataset.label} id={parts[0]}/>;
  else content = <p role="alert">You do not have access to this page.</p>;
  return <div className="min-h-screen bg-background">
    <header className="flex flex-wrap justify-between items-center gap-3 border-b bg-card p-4"><span className="font-semibold">{APP_NAME} Platform</span><div className="flex flex-wrap gap-3 items-center text-sm"><span className="break-all">{user?.email}</span><Link className="underline" to="/security">My security</Link><Link className="underline" to="/logout">Logout</Link></div></header>
    <div className="md:flex">
      <nav aria-label="Your navigation" className="md:w-56 shrink-0 border-b md:border-r p-3 flex md:flex-col flex-wrap gap-2">
        {enabled && profile.actions.includes("dashboard.read") && <MenuLink to="/dashboard">Dashboard</MenuLink>}
        {links.map(item => <MenuLink key={item.path} to={"/"+item.path}>{item.label}</MenuLink>)}
        {enabled && profile.actions.includes("reports.read") && <MenuLink to="/reports">Reports</MenuLink>}
        <MenuLink to="/security">My security</MenuLink>
      </nav>
      <main className="flex-1 min-w-0 p-4 md:p-6 max-w-7xl">
        <div className="mb-5 space-y-1"><h1 className="text-xl font-semibold">Your workspace</h1>
          {profile.license === "grace" && <p role="status" className="text-sm">Your subscription is in its grace period.{profile.grace_end && <> Access ends <time dateTime={profile.grace_end}>{profile.grace_end}</time>.</>}</p>}
          {enabled && <p className="text-sm text-muted-foreground break-words">Your scopes: {profile.scopes.map(s=>s.label).join(", ") || "No available scopes"}</p>}
        </div>
        {profile.external_identity_status === "verified" && profile.external_access_until && <p className="text-sm">External membership is verified until <time dateTime={profile.external_access_until}>{formatDateTime(profile.external_access_until)} UTC</time>.</p>}
        {profile.external_identity_status === "reauthentication_required" && <p role="status" className="text-sm">No current external membership is verified. Sign in with SSO again if your administrator has approved external access.</p>}
        {profile.external_identity_status === "pending" && <p role="status" className="text-sm">External access is awaiting administrator approval.</p>}
        {profile.external_identity_status === "unavailable" && <p role="status" className="text-sm">External identity is unavailable. Contact your administrator.</p>}
        {profile.next_change && <p className="mb-3 text-sm">Next access check <time dateTime={profile.next_change}>{formatDateTime(profile.next_change)} UTC</time> · Local equivalent <time title={TIME_ZONE_HINT}>{localEquivalent(profile.next_change)}</time></p>}
        {enabled && profile.may_delegate && <DelegationPanel revision={profile.revision}/>}
        {content}
      </main>
    </div>
  </div>;
}
function MenuLink({to,children}: {to:string;children:string}) {
  return <NavLink to={to} className={({isActive})=> "rounded-md px-3 py-2 text-sm "+(isActive?"bg-primary text-primary-foreground":"hover:bg-accent")}>{children}</NavLink>;
}

function ScopedOverview({client,revision}:{client:AccessClient;revision:number}) {
  const [data,setData]=useState<ScopedDashboard>();
  const [error,setError]=useState("");
  const [reload,setReload]=useState(0);
  const access=useAccess();
  const refresh=access.kind==="ready"?access.refresh:undefined;
  useEffect(()=>{
    const c=new AbortController();setData(undefined);setError("");
    void client.dashboard(c.signal).then(value=>{
      if(c.signal.aborted)return;
      if(value.revision!==revision){setError("Access changed. Refresh your workspace.");refresh?.();return;}
      setData(value);
    }).catch(e=>{if(!c.signal.aborted){setError(accessMessage(e));refresh?.();}});
    return ()=>c.abort();
  },[client,revision,reload,refresh]);
  return <section className="space-y-3"><h2 className="text-lg font-semibold">Dashboard</h2>
    <Button variant="outline" onClick={()=>{setData(undefined);setReload(n=>n+1);}}>Refresh</Button>
    {error?<p role="alert">{error}</p>:data?<div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{Object.entries(data.modules).map(([key,value])=><Card key={key}><CardHeader><CardTitle as="h3">{datasets.find(d=>d.key===key)?.label??key}</CardTitle></CardHeader><CardContent><p className="text-3xl font-semibold">{value.total}</p>{value.series.length>0&&<details className="mt-3 text-sm"><summary>Daily status counts</summary><ul className="mt-2 space-y-1">{value.series.map((point,i)=><li key={i}>{point.day} · {point.status} · {point.count}</li>)}</ul></details>}</CardContent></Card>)}</div>:<p role="status">Loading dashboard…</p>}
  </section>;
}

function ScopedCollection({client,profile,dataset,title,id}: {client:AccessClient; profile:OwnAccess;dataset:Dataset;title:string;id?:string}) {
  const [search,setSearch]=useState("");
  const [filter,setFilter]=useState("");
  const [status,setStatus]=useState("");
  const [sensitive,setSensitive]=useState(false);
  const [offset,setOffset]=useState(0);
  const [related,setRelated]=useState<Dataset>("findings");
  const [assetVisible,setAssetVisible]=useState(false);
  function submit(e:FormEvent){e.preventDefault();setFilter(search);setOffset(0);}
  const query: AccessQuery={dataset,revision:profile.revision,search:filter,status:status||undefined,sensitive,limit:25,offset};
  return <section className="space-y-3"><h2 className="text-lg font-semibold">{id?"Asset details":title}</h2>
    {!id?<form className="flex flex-wrap items-end gap-3" onSubmit={submit}>
      <label className="text-sm flex-1 min-w-32">Search<input className={field} maxLength={128} value={search} onChange={e=>setSearch(e.target.value)}/></label>
      <Button type="submit">Search</Button>
      {profile.actions.includes("sensitive.read") && <label className="text-sm flex items-center gap-2"><input type="checkbox" checked={sensitive} onChange={e=>{setSensitive(e.target.checked);setOffset(0);}}/> Include permitted sensitive fields</label>}
    </form>:<div className="flex flex-wrap gap-3"><Link className="underline text-sm" to="/assets">Back to assets</Link>{profile.actions.includes("sensitive.read")&&<label className="text-sm flex gap-2"><input type="checkbox" checked={sensitive} onChange={e=>{setAssetVisible(false);setSensitive(e.target.checked);}}/> Include permitted sensitive fields</label>}</div>}
    <ScopedResults key={JSON.stringify([query,id])} client={client} profile={profile} query={query} id={id} onVisible={id?setAssetVisible:undefined} onStatus={v=>{setStatus(v);setOffset(0);}} onOffset={setOffset}/>
    {id && assetVisible && profile.actions.includes("findings.read") && <section className="space-y-2"><h3 className="font-semibold">Related findings</h3><label className="text-sm">Dataset<select className={field} value={related} onChange={e=>setRelated(e.target.value as Dataset)}>{datasets.filter(d=>d.key!=="assets").map(d=><option key={d.key} value={d.key}>{d.label}</option>)}</select></label><ScopedResults key={related+id} client={client} profile={profile} query={{dataset:related,revision:profile.revision,related:id,limit:25}}/></section>}
  </section>;
}
function ScopedResults({client,profile,query,id,onStatus,onOffset,onVisible}:{client:AccessClient;profile:OwnAccess;query:AccessQuery;id?:string;onStatus?:(s:string)=>void;onOffset?:(n:number)=>void;onVisible?:(visible:boolean)=>void}) {
  const [page,setPage]=useState<ScopedPage>();
  const [detail,setDetail]=useState<ScopedRow>();
  const [facets,setFacets]=useState<Record<string,number>>({});
  const [error,setError]=useState("");
  const [notice,setNotice]=useState("");
  const [confirmation,setConfirmation]=useState<"export" | "sensitive">();
  const [reload,setReload]=useState(0);
  const start=useAccessOperation();
  const access=useAccess();
  const refresh=access.kind==="ready"?access.refresh:undefined;
  function clear(){setPage(undefined);setDetail(undefined);setFacets({});onVisible?.(false);}
  const serialized=JSON.stringify(query);
  useEffect(()=>{
    const c=new AbortController();clear();setError("");setConfirmation(undefined);
    const request=JSON.parse(serialized) as AccessQuery;
    const load=id?client.detail(request,id,c.signal).then(item=>{if(!c.signal.aborted){setDetail(item);onVisible?.(true);}}):
      Promise.all([client.page(request,c.signal), client.facets(request.sensitive?{...request,sensitive:false}:request,c.signal)]).then(([p,f])=>{
        if(c.signal.aborted)return;
        if(p.revision!==request.revision||f.revision!==request.revision)throw {response:{status:409}};
        setPage(p);setFacets(f.statuses);
      });
    void load.catch(async e=>{
      const confirm = request.sensitive && client.confirmSensitive && await confirmationRequired(e);
      if (!c.signal.aborted) {
        clear();
        if (confirm) setConfirmation("sensitive");
        else {setError(accessMessage(e));refresh?.();}
      }
    });
    return ()=>c.abort();
  },[client,id,serialized,reload,refresh,onVisible]);
  async function exportRows(receipt?: string){
    const c=start();setError("");setConfirmation(undefined);
    try{const csv=await (receipt?client.export({...query,offset:0},c.signal,receipt):client.export({...query,offset:0},c.signal));if(!c.signal.aborted)saveAccessFile(new Blob([csv],{type:"text/csv"}),"restricted.csv");}
    catch(e){
      const confirm=client.confirmExport && await confirmationRequired(e);
      if(!c.signal.aborted){
        if(confirm)setConfirmation("export");
        else{clear();setError(accessMessage(e));refresh?.();}
      }
    }
  }
  async function showSensitive(receipt: string) {
    const c=start();setConfirmation(undefined);setError("");clear();
    try {
      if(id){
        const row=await client.detail(query,id,c.signal,receipt);
        if(!c.signal.aborted){setDetail(row);onVisible?.(true);}
      }else{
        const [p,f]=await Promise.all([client.page(query,c.signal,receipt),
          client.facets({...query,sensitive:false},c.signal)]);
        if(c.signal.aborted)return;
        if(p.revision!==query.revision||f.revision!==query.revision)throw {response:{status:409}};
        setPage(p);setFacets(f.statuses);
      }
    }catch(e){
      const confirm=client.confirmSensitive && await confirmationRequired(e);
      if(!c.signal.aborted){if(confirm)setConfirmation("sensitive");else{setError(accessMessage(e));refresh?.();}}
    }
  }
  async function triage(row:ScopedRow,status:string){
    const dataset=query.dataset;
    if(dataset!=="breaches"&&dataset!=="findings"&&dataset!=="exposure")return;
    const c=start();setError("");
    try{await client.triage(dataset,[row.id],status,query.revision,c.signal);if(!c.signal.aborted){clear();setNotice("Status updated.");setReload(n=>n+1);}}
    catch(e){if(!c.signal.aborted){clear();setError(accessMessage(e));refresh?.();}}
  }
  return <Card><CardContent className="pt-4 space-y-3">
    <div className="flex flex-wrap gap-2 items-center"><Button size="sm" variant="outline" onClick={()=>{clear();setReload(n=>n+1);}}>Refresh</Button>
      {!id && page && onStatus && <label className="text-sm">Status<select className={field} value={query.status??""} onChange={e=>onStatus(e.target.value)}><option value="">All</option>{[...new Set([...Object.keys(facets),...(query.status?[query.status]:[])])].map(s=><option key={s} value={s}>{s}</option>)}</select></label>}
      {!id && page && profile.actions.includes("exports.create") && ["assets","breaches","dns","phishing"].includes(query.dataset) && <Button size="sm" variant="outline" onClick={()=>void exportRows()}>Export CSV</Button>}
    </div>
    {confirmation==="export" && client.confirmExport && <ConfirmationPrompt title="Confirm CSV export" oidc={{operation:"export",command:{...query,offset:0}}}
      issue={(password,code,signal)=>client.confirmExport!({...query,offset:0},password,code,signal)}
      proceed={receipt=>void exportRows(receipt)} cancel={()=>setConfirmation(undefined)}/>}
    {confirmation==="sensitive" && client.confirmSensitive && <ConfirmationPrompt title="Confirm sensitive data access" oidc={{operation:id?"sensitive-detail":"sensitive-page",command:{query,item:id}}}
      issue={(password,code,signal)=>client.confirmSensitive!(id?"detail":"page",query,id,password,code,signal)}
      proceed={receipt=>void showSensitive(receipt)} cancel={()=>{setConfirmation(undefined);setError("Sensitive data hidden.");}}/>}
    {error?<p role="alert">{error}</p>:detail?<Row item={detail}/>:page?<><p className="text-sm" role="status">{page.total} visible records</p>
      {!page.items.length && <p className="text-sm text-muted-foreground">No records in your available scope.</p>}
      <div className="divide-y">{page.items.map(i=><div key={i.id} className="py-3"><Row item={i} assetLink={query.dataset==="assets"}/>
        {i.can_triage === true&&profile.actions.includes("findings.triage")&&["breaches","findings","exposure"].includes(query.dataset)&&i.status!=="investigating"&&<Button size="sm" variant="outline" onClick={()=>void triage(i,"investigating")}>Mark investigating</Button>}</div>)}</div>
      {onOffset&&<div className="flex flex-wrap gap-2"><Button variant="outline" size="sm" disabled={!query.offset} onClick={()=>onOffset(Math.max(0,(query.offset??0)-25))}>Previous</Button><Button size="sm" variant="outline" disabled={(query.offset??0)+25>=page.total} onClick={()=>onOffset((query.offset??0)+25)}>Next</Button></div>}
    </>:<p role="status">Loading records…</p>}
    {notice&&<p role="status">{notice}</p>}
  </CardContent></Card>;
}
function Row({item,assetLink=false}:{item:ScopedRow;assetLink?:boolean}) {
  return <div className="text-sm space-y-1 break-words">
    {assetLink?<Link className="font-medium underline" to={"/assets/"+encodeURIComponent(item.id)}>{item.label??"Restricted asset"}</Link>:<p className="font-medium">{item.label??"Restricted record"}</p>}
    <p className="text-muted-foreground">{item.kind} · {item.status} {item.level&&"· "+item.level}</p>
    {item.contact&&<p className="break-all">{item.contact}</p>}{item.origin&&<p className="break-all">{item.origin}</p>}
    {item.record_type&&<p>{item.record_type}</p>}{item.date&&<p>{item.date}</p>}{item.classes?.length? <p>{item.classes.join(", ")}</p>:null}
  </div>;
}
