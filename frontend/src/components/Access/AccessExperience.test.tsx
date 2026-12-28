import { delegationHttp } from "@/lib/accessHttp";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as notifications from "@/components/ui/use-toast";
import { MemoryRouter } from "react-router";
import { AccessProvider, useAccess } from "./AccessContext";
import { ManagedWorkspace } from "./ManagedWorkspace";
import AccessManagementPage from "@/pages/AccessManagementPage";
import { useAuthStore } from "@/store/auth";
import type { User } from "@/types/api";
import type { AccessAction, AccessChange, AccessClient, AccessPreview, Configured, OwnAccess, ScopedPage, NamedObject, Assignment, ObjectKind } from "@/types/access";

const member: User = {id:"north-user",email:"north@example.invalid",role:"viewer",is_active:true,rate_limit_minutes:0,created_at:"2026-01-01",updated_at:"2026-01-01"};
const admin: User = {...member,id:"admin",email:"admin@example.invalid",role:"admin"};
const actions: AccessAction[] = ["assets.read","findings.read","dashboard.read","reports.read","reports.generate","sensitive.read","exports.create"];
const scope: OwnAccess = {subject:member.id,installation:"installation",revision:1,mode:"managed",administrator:false,license:"active",actions,assigned:true,scopes:[{id:"north",label:"North"}]};
const row={id:"north-id",kind:"domain",status:"active",label:"North.example"};
const configured:Configured={mode:"managed",role:"viewer",active:true,credential_ready:true,global_capabilities:["self_service"],sources:{},actions:{"assets.read":["north-id"]}};
const previewFor=(change:AccessChange,revision:number):AccessPreview=>({revision,command:change,preview_digest:"a".repeat(64),requires_entitlement:false,entitlement_available:true,dependencies:[],affected:{[member.id]:{before:{...configured,actions:{}},after:configured,added:configured.actions,lost:{},global_added:[],global_lost:[]}},impact:{[member.id]:{session_families:1,pending_or_running_jobs:2,created_reports:3,report_recipients:1}},impact_policy:"revalidate_sessions_jobs_and_artifacts_before_use"});
function fixture(initial:OwnAccess=scope) {
  let profile=initial;
  const port:AccessClient={
    profile:vi.fn(async()=>profile),
    choices:vi.fn(async()=>({assets:[{id:"north-id",label:"North"},{id:"shared-id",label:"Shared"}],users:[{id:member.id,label:"North employee"}],convertible:[]})),
    actions:vi.fn(async()=>actions.map(action=>({action,requires:[]}))),
    list:vi.fn(async()=>({revision:profile.revision,items:[],has_more:false})),
    preview:vi.fn(async(revision,change)=>previewFor(change,revision)),
    apply:vi.fn(async(revision,_change,digest)=>({revision,preview_digest:digest})),
    effective:vi.fn(async()=>({revision:profile.revision,configured,entitlement_available:true,effective_actions:configured.actions})),
    page:vi.fn(async()=>({revision:profile.revision,total:1,items:[row]})),
    detail:vi.fn(async()=>row),
    facets:vi.fn(async()=>({revision:profile.revision,statuses:{active:1},suggestions:["North.example"]})),
    dashboard:vi.fn(async()=>({revision:profile.revision,modules:{assets:{total:1,series:[]}}})),
    export:vi.fn(async()=>"label\r\nNorth.example\r\n"),
    triage:vi.fn(async()=>1),
    reportCapabilities:vi.fn(async()=>[{group:"north",revision:profile.revision,generate:true,executive:true,sensitive:false}]),
    reports:vi.fn(async()=>[{id:"report-north",created:"2026-12-27T00:00:00Z",template:"standard" as const,status:"ready" as const}]),
    jobs:vi.fn(async()=>[{id:"job-north",created:"2026-12-27T00:00:00Z",status:"cancelled" as const}]),
    submit:vi.fn(async()=>"report-2"),
    download:vi.fn(async()=>new Blob(["%PDF-synthetic"],{type:"application/pdf"})),
    remove:vi.fn(async()=>{}),
  };
  return {port,setProfile:(value:OwnAccess)=>{profile=value;}};
}
function signIn(user:User=member,token="first"){useAuthStore.setState({user,token,isHydrated:true});}
function TestWorkspace(){const access=useAccess();return access.kind==="ready"?<ManagedWorkspace profile={access.profile} client={access.client}/>:<p>{access.kind==="loading"?"Checking context":"Context unavailable"}</p>;}
function mount(port:AccessClient,path="/assets",management=false){
  return render(<MemoryRouter initialEntries={[path]}><AccessProvider client={port}>{management?<AccessManagementPage/>:<TestWorkspace/>}</AccessProvider></MemoryRouter>);
}
function updateContext(){act(()=>window.dispatchEvent(new Event("focus")));}

describe("isolated EAM experience — service response fixtures",()=>{
  beforeEach(()=>{useAuthStore.getState().clearAuth();signIn();});
  it("uses only scoped rows and totals, search and continuation",async()=>{
    const {port}=fixture();mount(port);
    expect(await screen.findByText("North.example")).toBeVisible();
    expect(screen.getByText("1 visible records")).toBeVisible();
    expect(screen.queryByText(/South|Orphan/)).toBeNull();
    fireEvent.change(screen.getByLabelText("Search"),{target:{value:"North"}});
    fireEvent.click(screen.getByRole("button",{name:"Search"}));
    await waitFor(()=>expect(port.page).toHaveBeenLastCalledWith(expect.objectContaining({search:"North",revision:1}),expect.any(AbortSignal)));
    expect(screen.getByRole("button",{name:"Next"})).toBeDisabled();
    fireEvent.click(screen.getByLabelText("Include permitted sensitive fields"));
    await waitFor(()=>expect(port.page).toHaveBeenLastCalledWith(expect.objectContaining({sensitive:true}),expect.any(AbortSignal)));
    expect(localStorage.getItem("North.example")).toBeNull();
  });
  it("unmounts private views before a browser history snapshot", async () => {
    const {port} = fixture();
    mount(port);
    expect(await screen.findByText("North.example")).toBeVisible();
    act(() => { window.dispatchEvent(new PageTransitionEvent("pagehide", {persisted: true})); });
    expect(screen.queryByText("North.example")).toBeNull();
    await act(async () => { window.dispatchEvent(new Event("focus")); });
    expect(screen.queryByText("North.example")).toBeNull();
  });
  it("discards an old response across a new user and a policy revision",async()=>{
    const f=fixture();let finish:(page:ScopedPage)=>void=()=>{};
    vi.mocked(f.port.page).mockImplementationOnce(()=>new Promise(resolve=>{finish=resolve;}));
    mount(f.port);await waitFor(()=>expect(f.port.page).toHaveBeenCalled());
    f.setProfile({...scope,subject:"south-user",revision:2,scopes:[{id:"south",label:"South"}]});
    vi.mocked(f.port.page).mockResolvedValue({revision:2,total:1,items:[{...row,id:"south",label:"South.example"}]});
    act(()=>signIn({...member,id:"south-user",email:"south@example.invalid"},"second"));
    expect(await screen.findByText("South.example")).toBeVisible();
    await act(async()=>finish({revision:1,total:1,items:[row]}));
    expect(screen.queryByText("North.example")).toBeNull();
    f.setProfile({...scope,subject:"south-user",revision:3,actions:[],assigned:false,scopes:[]});updateContext();
    expect(await screen.findByText("No access has been assigned to your account.")).toBeVisible();
    expect(screen.queryByText("South.example")).toBeNull();
  });
  it("clears visible records after denial and never falls through on a private direct link",async()=>{
    const {port}=fixture();mount(port);
    expect(await screen.findByText("North.example")).toBeVisible();
    vi.mocked(port.page).mockRejectedValue({response:{status:403}});
    fireEvent.click(screen.getByRole("button",{name:"Refresh"}));
    expect(await screen.findByText("Access is no longer available.")).toBeVisible();
    expect(screen.queryByText("North.example")).toBeNull();
  });
  it("checks the individual asset, renders only the safe projection and handles 404",async()=>{
    const {port}=fixture();
    vi.mocked(port.detail).mockRejectedValue({response:{status:404}});
    mount(port,"/assets/south-id");
    expect(await screen.findByText("This item is unavailable.")).toBeVisible();
    expect(port.detail).toHaveBeenCalledWith(expect.objectContaining({dataset:"assets"}),"south-id",expect.any(AbortSignal));
    expect(screen.queryByText("South.example")).toBeNull();
  });
  it("keeps only security and logout after expiration or a missing entitlement",async()=>{
    const {port}=fixture({...scope,license:"expired"});mount(port,"/reports");
    expect(await screen.findByText(/Your subscription has ended/)).toBeVisible();
    expect(screen.getByRole("link",{name:"Logout"})).toBeVisible();
    expect(screen.queryByRole("link",{name:"Reports"})).toBeNull();
    expect(port.reports).not.toHaveBeenCalled();
  });
  it("uses the isolated archive, explicit audience and template capability",async()=>{
    const {port}=fixture();mount(port,"/reports");
    expect(await screen.findByText("Available documents")).toBeVisible();
    expect(screen.getByText("My report jobs")).toBeVisible();
    expect(screen.queryByLabelText("Include permitted sensitive fields")).toBeNull();
    fireEvent.change(screen.getByLabelText("Template"),{target:{value:"executive_v1"}});
    fireEvent.click(screen.getByRole("button",{name:"Request report"}));
    await waitFor(()=>expect(port.submit).toHaveBeenCalledWith({group:"north",recipients:[member.id],sensitive:false,template:"executive_v1"},expect.any(AbortSignal),scope.revision));
    expect(await screen.findByRole("button",{name:"Download PDF"})).toBeVisible();
    vi.mocked(port.download).mockRejectedValue({response:{status:404}});
    fireEvent.click(screen.getByRole("button",{name:"Download PDF"}));
    expect(await screen.findByText("This item is unavailable.")).toBeVisible();
    expect(screen.queryByRole("button",{name:"Download PDF"})).toBeNull();
  });
  it("requires the exact server preview and accepts keyboard form submission",async()=>{
    signIn(admin);
    const {port}=fixture({...scope,subject:admin.id,mode:"legacy",administrator:true});
    mount(port,"/access-management",true);
    const name=await screen.findByLabelText("Name");
    fireEvent.change(name,{target:{value:"North assets"}});
    fireEvent.click(screen.getByRole("checkbox",{name:"North"}));
    fireEvent.click(screen.getByRole("button",{name:"Preview change"}));
    const heading=await screen.findByRole("heading",{name:"Review change"});
    expect(heading).toHaveFocus();
    expect(screen.getByText(/Sessions 1 · Jobs 2/)).toBeVisible();
    expect(port.apply).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Name")).toBeDisabled();
    fireEvent.click(screen.getByRole("button",{name:"Confirm change"}));
    const submitted=vi.mocked(port.preview).mock.calls[0][1];
    expect(submitted).toMatchObject({kind:"asset_group",name:"North assets",members:["north-id"]});
    await waitFor(()=>expect(port.apply).toHaveBeenCalledWith(1,submitted,"a".repeat(64),expect.any(AbortSignal)));
  });
  it("does not apply a stale confirmation again or ignore dependency denials",async()=>{
    signIn(admin);
    const {port}=fixture({...scope,subject:admin.id,mode:"legacy",administrator:true});
    vi.mocked(port.preview).mockImplementationOnce(async(rev,change)=>({...previewFor(change,rev),dependencies:["assignment-one"]}));
    mount(port,"/access-management",true);
    fireEvent.change(await screen.findByLabelText("Name"),{target:{value:"North"}});
    fireEvent.click(screen.getByRole("button",{name:"Preview change"}));
    expect(await screen.findByText(/Remove dependent assignments first/)).toBeVisible();
    expect(screen.getByRole("button",{name:"Confirm change"})).toBeDisabled();
    fireEvent.click(screen.getByRole("button",{name:"Cancel"}));
    fireEvent.click(screen.getByRole("button",{name:"Preview change"}));
    await screen.findByRole("heading",{name:"Review change"});
    vi.mocked(port.apply).mockRejectedValue({response:{status:409}});
    fireEvent.click(screen.getByRole("button",{name:"Confirm change"}));
    expect(await screen.findByText(/Access or data changed/)).toBeVisible();
    expect(screen.queryByRole("button",{name:"Confirm change"})).toBeNull();
    expect(port.apply).toHaveBeenCalledTimes(1);
  });
  it("keeps the review instruction when a server conflict replaces the entire draft", async () => {
    signIn(admin);
    const starting = {...scope,subject:admin.id,mode:"legacy" as const,administrator:true};
    const f = fixture(starting);
    const notice = vi.spyOn(notifications, "toast");
    try {
      vi.mocked(f.port.apply).mockImplementationOnce(async () => {
        f.setProfile({...starting, revision:2});
        throw {response:{status:409}};
      });
      mount(f.port, "/access-management", true);
      fireEvent.change(await screen.findByLabelText("Name"), {target:{value:"Draft scope"}});
      fireEvent.click(screen.getByRole("button", {name:"Preview change"}));
      fireEvent.click(await screen.findByRole("button", {name:"Confirm change"}));
      expect(await screen.findByText(/Policy revision 2/)).toBeVisible();
      expect(await screen.findByLabelText("Name")).toHaveValue("");
      expect(screen.queryByRole("button", {name:"Confirm change"})).toBeNull();
      expect(notice).toHaveBeenCalledWith({variant:"destructive", title:"Review required",
        description:"Access or data changed. Review the current state and try again."});
    } finally {
      notice.mockRestore();
    }
  });
  it("walks through group, role, assignment, explanation and revoke using server responses",async()=>{
    signIn(admin);
    let current={...scope,subject:admin.id,mode:"legacy" as const,administrator:true};
    const f=fixture(current);
    const objects:Record<ObjectKind,(NamedObject|Assignment)[]>={asset_group:[],user_group:[],role:[],assignment:[]};
    vi.mocked(f.port.list).mockImplementation(async kind=>({revision:current.revision,items:objects[kind],has_more:false}));
    vi.mocked(f.port.apply).mockImplementation(async(revision,change,digest)=>{
      if(change.kind==="remove")objects[change.target]=objects[change.target].filter(item=>item.id!==change.id);
      else if(change.kind==="assignment")objects.assignment.push(change);
      else if(change.kind!=="convert")objects[change.kind].push({...change,version:1});
      current={...current,revision:revision+1};f.setProfile(current);
      return {revision:current.revision,preview_digest:digest};
    });
    mount(f.port,"/access-management",true);
    async function confirm(){
      fireEvent.click(screen.getByRole("button",{name:"Preview change"}));
      await screen.findByRole("heading",{name:"Review change"});
      fireEvent.click(screen.getByRole("button",{name:"Confirm change"}));
      await waitFor(()=>expect(screen.getByText("Policy revision "+current.revision+" · Subscription active")).toBeVisible());
      await screen.findByRole("button",{name:"Asset groups"});
    }
    fireEvent.change(await screen.findByLabelText("Name"),{target:{value:"North assets"}});
    fireEvent.click(screen.getByRole("checkbox",{name:"North"}));
    await confirm();
    fireEvent.click(screen.getByRole("button",{name:"User groups"}));
    fireEvent.change(await screen.findByLabelText("Name"),{target:{value:"North team"}});
    fireEvent.click(screen.getByRole("checkbox",{name:"North employee"}));
    await confirm();
    fireEvent.click(screen.getByRole("button",{name:"Roles"}));
    fireEvent.change(await screen.findByLabelText("Name"),{target:{value:"Reader"}});
    fireEvent.change(screen.getByLabelText("Role template"),{target:{value:"Reader"}});
    await confirm();
    fireEvent.click(screen.getByRole("button",{name:"Assignments"}));
    fireEvent.click(await screen.findByLabelText("Assign to a user group"));
    fireEvent.change(screen.getByLabelText("Recipient"),{target:{value:objects.user_group[0].id}});
    fireEvent.change(screen.getByLabelText("Role"),{target:{value:objects.role[0].id}});
    fireEvent.change(screen.getByLabelText("Asset group"),{target:{value:objects.asset_group[0].id}});
    await confirm();
    fireEvent.change(await screen.findByLabelText("Employee"),{target:{value:member.id}});
    fireEvent.click(screen.getByRole("button",{name:"Explain access"}));
    expect(await screen.findByText("Effective permissions")).toBeVisible();
    fireEvent.click(screen.getByRole("button",{name:"Assignments"}));
    fireEvent.click(await screen.findByRole("button",{name:"Revoke"}));
    await screen.findByRole("heading",{name:"Review change"});
    fireEvent.click(screen.getByRole("button",{name:"Confirm change"}));
    await waitFor(()=>expect(objects.assignment).toHaveLength(0));
    expect(f.port.apply).toHaveBeenCalledTimes(5);
  });
  it("offers a status mutation only with an explicit row capability",async()=>{
    const f=fixture({...scope,actions:[...scope.actions,"findings.triage"]});
    vi.mocked(f.port.page).mockResolvedValue({revision:1,total:2,items:[{...row,id:"north",label:"North",can_triage:true},{...row,id:"shared",label:"Shared"}]});
    mount(f.port,"/breaches");
    expect(await screen.findByText("Shared")).toBeVisible();
    expect(screen.getAllByRole("button",{name:"Mark investigating"})).toHaveLength(1);
    fireEvent.click(screen.getByRole("button",{name:"Mark investigating"}));
    await waitFor(()=>expect(f.port.triage).toHaveBeenCalledWith("breaches",["north"],"investigating",1,expect.any(AbortSignal)));
  });
  it("renders only server-scoped dashboard totals and the grace message",async()=>{
    const {port}=fixture({...scope,license:"grace"});mount(port,"/dashboard");
    expect(await screen.findByText("Your subscription is in its grace period.")).toBeVisible();
    expect(await screen.findByRole("heading",{name:"Assets"})).toBeVisible();
    expect(screen.queryByText(/South|Orphan/)).toBeNull();
  });
  it("aborts late restricted downloads when the signed-in session changes",async()=>{
    const {port}=fixture();
    let complete:(blob:Blob)=>void=()=>{};
    vi.mocked(port.download).mockImplementationOnce(()=>new Promise(resolve=>{complete=resolve;}));
    mount(port,"/reports");
    fireEvent.click(await screen.findByRole("button",{name:"Download PDF"}));
    const signal=vi.mocked(port.download).mock.calls[0][1];
    const sameUser=useAuthStore.getState().user!;
    act(()=>useAuthStore.getState().setSession({user:sameUser,access_token:"replacement",token_type:"bearer",expires_in:300}));
    expect(signal.aborted).toBe(true);
    await act(async()=>complete(new Blob(["old"])));
    expect(screen.queryByText("old")).toBeNull();
  });
  it("shows a safe restricted boundary when access expires and after renewal reopens only the server scope",async()=>{
    const f=fixture();mount(f.port);
    expect(await screen.findByText("North.example")).toBeVisible();
    f.setProfile({...scope,license:"expired",revision:2,actions:[],scopes:[]});updateContext();
    expect(await screen.findByText(/Your subscription has ended/)).toBeVisible();
    expect(screen.queryByText("North.example")).toBeNull();
    f.setProfile({...scope,revision:3,scopes:[{id:"shared",label:"Shared"}]});
    vi.mocked(f.port.page).mockResolvedValue({revision:3,total:1,items:[{...row,id:"shared",label:"Shared.example"}]});
    updateContext();
    expect(await screen.findByText("Shared.example")).toBeVisible();
    expect(screen.queryByText("North.example")).toBeNull();
  });
  it("offers no global data when the configured context cannot be verified",async()=>{
    const {port}=fixture();
    vi.mocked(port.profile).mockRejectedValue(new Error("offline"));
    mount(port);
    expect(await screen.findByText("Context unavailable")).toBeVisible();
    expect(port.page).not.toHaveBeenCalled();
  });
});


describe("Temporary access in the isolated composition",()=>{
  beforeEach(()=>{useAuthStore.getState().clearAuth();signIn();});
  it("clears the scoped page on a time boundary even without a new policy revision",async()=>{
    const {port,setProfile}=fixture({...scope,next_change:"2027-01-01T09:00:01Z",server_time:"2027-01-01T09:00:00Z"});
    vi.useFakeTimers();
    try{
      mount(port);
      await act(async()=>{await vi.advanceTimersByTimeAsync(0);});
      expect(screen.getByText("North.example")).toBeVisible();
      setProfile({...scope,assigned:false,actions:[],scopes:[]});
      await act(async()=>{await vi.advanceTimersByTimeAsync(1000);});
      expect(screen.queryByText("North.example")).toBeNull();
      expect(screen.getByText(/No access has been assigned/)).toBeVisible();
    }finally{vi.useRealTimers();}
  });
  it("drops the delegate editor and candidate list when a new server decision removes authority",async()=>{
    const {port,setProfile}=fixture({...scope,may_delegate:true});
    const list=vi.spyOn(delegationHttp,"list").mockImplementation(async path=>({
      revision:1,has_more:false,items:path==="me"?[{
        id:"limit",role:"Shift",area:"Elm",actions:["assets.read"],max_seconds:600,usable:true,
        starts_at:"2027-01-01T08:00:00Z",ends_at:"2027-01-01T12:00:00Z"
      }]:path.startsWith("candidates")?[{label:"Shift employee",id:"recipient"}]:[],
    }));
    try{
      mount(port);
      fireEvent.click(await screen.findByRole("button",{name:"Delegate access"}));
      fireEvent.change(await screen.findByLabelText(/Approved limit/),{target:{value:"limit"}});
      expect(await screen.findByText("Shift employee")).toBeInTheDocument();
      fireEvent.click(screen.getByLabelText("Start when confirmed"));
      expect(screen.queryByLabelText("Start (UTC)")).toBeNull();
      setProfile({...scope,revision:2});
      updateContext();
      await waitFor(()=>expect(screen.queryByText("Shift employee")).toBeNull());
      expect(screen.queryByText("Delegate access")).toBeNull();
    }finally{list.mockRestore();}
  });
});


describe("Delegation confirmation boundaries",()=>{
  const from="2027-01-01T08:00:00Z",to="2027-01-01T12:00:00Z";
  const limit={id:"limit",version:1,role:"Shift",area:"Elm",actions:["assets.read"],max_seconds:600,usable:true,
    delegate_id:member.id,people_id:"people",starts_at:from,ends_at:to,closed:false};
  const issued={id:"grant",limit_id:"limit",recipient_id:"other",version:2,starts_at:from,ends_at:to,state:"active"};
  function mockLists(){
    return vi.spyOn(delegationHttp,"list").mockImplementation(async path=>({
      revision:1,has_more:false,items:path==="limits"?[limit,{...limit,id:"closed",closed:true},{...limit,id:"future",usable:false}]
        :path==="history"||path==="issued"?[issued,{...issued,id:"done",state:"expired"}]:[limit],
    }));
  }
  beforeEach(()=>useAuthStore.getState().clearAuth());
  it("shows remaining sources and does not post an earlier confirmation after conflict",async()=>{
    signIn(admin);
    const {port}=fixture({...scope,subject:admin.id,mode:"legacy",administrator:true});
    vi.mocked(port.choices).mockResolvedValue({assets:[],users:[{id:member.id,label:"Shift lead"}],convertible:[],may_enroll:true});
    const lists=mockLists();
    const preview=vi.spyOn(delegationHttp,"preview").mockResolvedValue({
      revision:1,change:{kind:"withdraw"},target_id:"limit",valid_until:to,preview_digest:"x",
      effect:{terminated:["grant"],affected:{other:{before:configured,after:configured,added:{},lost:configured.actions,
        global_lost:[],global_added:[]}},remaining:{accounts:[]}},
    });
    const apply=vi.spyOn(delegationHttp,"apply").mockRejectedValue({response:{status:409}});
    try{
      mount(port,"/access-management",true);
      fireEvent.click(await screen.findByRole("button",{name:"Delegation limits"}));
      const buttons=await screen.findAllByRole("button",{name:"Withdraw limit"});
      expect(buttons).toHaveLength(2);
      expect(screen.getAllByRole("button",{name:"Revoke grant"})).toHaveLength(1);
      fireEvent.click(buttons[0]);
      expect(await screen.findByText(/Remaining sources · north|Remaining sources · None/)).toBeVisible();
      expect(screen.getByText(/Lost permissions · assets.read/)).toBeVisible();
      fireEvent.click(screen.getByRole("button",{name:"Confirm decision"}));
      expect(await screen.findByText(/Access or data changed/)).toBeVisible();
      expect(screen.queryByText("Confirm decision")).toBeNull();
      expect(apply).toHaveBeenCalledTimes(1);
    }finally{lists.mockRestore();preview.mockRestore();apply.mockRestore();}
  });
  it("previews only the selected grant and lets the delegate cancel without applying",async()=>{
    signIn();
    const {port}=fixture({...scope,may_delegate:true});
    const lists=mockLists();
    const preview=vi.spyOn(delegationHttp,"preview").mockResolvedValue({
      revision:1,change:{kind:"revoke"},target_id:"grant",valid_until:to,preview_digest:"x",effect:{},
    });
    const apply=vi.spyOn(delegationHttp,"apply");
    try{
      mount(port);
      fireEvent.click(await screen.findByRole("button",{name:"Delegate access"}));
      fireEvent.click(await screen.findByRole("button",{name:"Revoke grant"}));
      expect(await screen.findByText("Confirm revoke")).toHaveFocus();
      expect(preview).toHaveBeenCalledWith(false,{revision:1,change:{kind:"revoke",target_id:"grant",version:2,reason:"access_removed"}},expect.any(AbortSignal));
      fireEvent.click(screen.getByRole("button",{name:"Cancel"}));
      expect(screen.queryByText("Confirm decision")).toBeNull();
      expect(apply).not.toHaveBeenCalled();
    }finally{lists.mockRestore();preview.mockRestore();apply.mockRestore();}
  });
});
