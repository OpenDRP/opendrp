import {act, render, screen, cleanup, fireEvent} from "@testing-library/react";
import {MemoryRouter} from "react-router";
import {afterEach, beforeEach, expect, it, vi} from "vitest";
import {CustomerWorkspace} from "./CustomerWorkspace";
import {openScreen} from "./customerClient";

const env=vi.hoisted(()=>({user:{id:"A",role:"viewer"},sessionVersion:2,token:"synthetic",online:true}));
vi.mock("@/store/auth",()=>({useAuthStore:Object.assign((selector:(s:typeof env)=>unknown)=>selector(env),{
  getState:()=>env,subscribe:()=>()=>{},
})}));
const json=(value:unknown)=>new Response(JSON.stringify(value),{headers:{"Content-Type":"application/json"}});
const api=vi.fn(async (path:string, _options?:RequestInit)=>{
  switch(path.split("/").pop()){
    case "me": return json({screen:"local",version:5,until:new Date(Date.now()+120000).toISOString(),online:env.online,role:"member",package:"support"});
    case "appearance":return json({name:"Service Alpha",slots:[]});
    case "overview":return json({counts:{asset:2},asOf:new Date().toISOString()});
    default:return json({items:[]});
  }
});
beforeEach(()=>{
  env.online=true;env.sessionVersion=2;env.user.role="viewer";
  Object.assign(HTMLDialogElement.prototype,{showModal(this:HTMLDialogElement){this.setAttribute("open","");}});
  vi.stubGlobal("fetch",api);
});
afterEach(()=>{cleanup();vi.unstubAllGlobals();api.mockClear();});
function mount(){render(<MemoryRouter><CustomerWorkspace/></MemoryRouter>);}
it("clears the approved screen before restoring a page",async()=>{
  mount();
  await screen.findByText("Service Alpha");
  expect(api.mock.calls[0][0]).toBe("/api/v1/customer/me");
  act(()=>window.dispatchEvent(new Event("pagehide")));
  expect(screen.queryByText("Service Alpha")).toBeNull();
  expect(screen.getByText("Check access")).toBeTruthy();
});
it("does not request projections or logos while the provider is offline",async()=>{
  env.online=false;
  mount();
  await screen.findByText("No available items.");
  expect(api.mock.calls.map(([url])=>url)).toEqual(["/api/v1/customer/me","/api/v1/customer/tickets"]);
  expect(screen.queryByText("Request clarification")).toBeNull();
});
it("rejects late responses even when the transport ignores cancellation",async()=>{
  const live=openScreen();
  const response=live.request("me");
  env.sessionVersion++;
  await expect(response).rejects.toThrow();
  await expect(live.request("tickets",{})).rejects.toThrow();
  expect(api.mock.calls.length).toBe(1);
  live.close();
});
it("closes on refusal without refreshing or repeating a command",async()=>{
  mount();
  await screen.findByText("Request clarification");
  api.mockResolvedValueOnce(new Response("",{status:403}));
  fireEvent.click(screen.getByText("Request clarification"));
  await screen.findByText("Check access");
  expect(api.mock.calls.filter(([path])=>path.endsWith("tickets"))).toHaveLength(1);
  expect(screen.queryByText("Service Alpha")).toBeNull();
});

const route=(fn:(path:string,body:Record<string,unknown>)=>unknown)=>{
  api.mockImplementation(async (path,opts)=>{
    const key=path.split("/customer/")[1];
    const data=fn(key,JSON.parse(String(opts?.body??"{}")));
    if(data instanceof Response)return data;
    if(data!==undefined)return json(data);
    if(key==="me")return json({screen:"verified",version:1,until:new Date(Date.now()+120000).toISOString(),online:true,role:"member",package:"support"});
    if(key==="appearance")return json({name:"Beta",slots:[],palette:"forest"});
    if(key==="overview")return json({asOf:new Date().toISOString(),counts:{asset:1,case:1,finding:1},contact:"local_desk"});
    if(key==="confirm")return json({receipt:"one-use"});
    if(key.includes("preview"))return json({challenge:"binding",preview:"pending",expires:new Date().toISOString()});
    return json({items:[]});
  });
};
function click(text:string){
  fireEvent.click(screen.getByRole("button",{name:text}));
}
async function prove(){
  fireEvent.change(await screen.findByLabelText("Current password"),{target:{value:"synthetic"}});
  fireEvent.change(screen.getByLabelText("Authenticator code"),{target:{value:"999888"}});
  click("Confirm");
}
it("walks a projected inventory across pages and registers a local request",async()=>{
  route((url,body)=>{
    if(url==="cards/query"){
      if(body.cursor)return {items:[{alias:"Public 2",ref:"second",monitoring:"active"}]};
      if(body.kind==="case")return {items:[{ref:"case1",stage:"Open case",priority:"normal"}]};
      if(body.kind==="finding")return {items:[{ref:"f1",category:"Finding card",level:"review"}]};
      return {items:[{alias:"Public 1",ref:"first",monitoring:"active"}],next:"opaque"};
    }
    if(url==="tickets" && body.key)return {ref:"ticket-a"};
  });
  mount();await screen.findByText("local desk",{exact:false});
  click("Cases");await screen.findByText("Open case");
  click("Findings");await screen.findByText("Finding card");
  click("Assets");await screen.findByText("Public 1");
  click("Next page");await screen.findByText("Public 2");
  click("First page");await screen.findByText("Public 1");
  click("Request review");await screen.findByText(/Registered locally/);
  const opts=api.mock.calls.at(-1)?.[1];
  expect(JSON.parse(String(opts?.body))).toMatchObject({category:"verify",card:"first"});
  expect(opts?.redirect).toBe("error");
});
it("marks a local notification and ignores raw extra fields",async()=>{
  route(path=>path==="notifications"?[{ref:"note",kind:"response",time:new Date().toISOString(),secret:"NEVER_RENDER"}]:undefined);
  mount();await screen.findByText("Beta");click("Updates");
  await screen.findByText("response");
  expect(screen.queryByText("NEVER_RENDER")).toBeNull();
  click("Mark read");await screen.findByText("No available items.");
  expect(api.mock.calls.at(-1)?.[0]).toMatch(/notifications\/note\/seen/);
});
it("never preloads a report and releases object URLs with the screen",async()=>{
  const release=vi.fn();
  vi.stubGlobal("URL",class extends URL {
    static createObjectURL(){return "blob:synthetic";}
    static revokeObjectURL=release;
  });
  const anchor=vi.spyOn(HTMLAnchorElement.prototype,"click").mockImplementation(()=>{});
  route(path=>{
    if(path==="appearance")return {name:"Beta",slots:["brand"]};
    if(path==="appearance/brand")return new Response("png",{headers:{"Content-Type":"image/png"}});
    if(path==="reports/query")return {items:[{ref:"report",template:"executive_v1",approvedAt:new Date().toISOString()}]};
    if(path==="reports/report/download")return new Response("pdf",{headers:{"Content-Type":"application/pdf"}});
  });
  mount();await screen.findByAltText("brand mark");
  click("Documents");await screen.findByText("executive v1");
  expect(api.mock.calls.some(([p])=>p.includes("download"))).toBe(false);
  click("Download PDF");await screen.findByText("Download this report");click("Cancel");
  expect(anchor).not.toHaveBeenCalled();
  click("Download PDF");await prove();
  await screen.findByText("Report downloaded.");
  expect(anchor).toHaveBeenCalledOnce();
  expect(new Headers(api.mock.calls.at(-1)?.[1]?.headers).get("X-Reauthentication-Receipt")).toBe("one-use");
  act(()=>window.dispatchEvent(new Event("offline")));
  expect(release).toHaveBeenCalled();
  anchor.mockRestore();
});
it.each([["member","proposed","dispute"],["member","waiting","clarify"],["coordinator","assigned","handover"],
  ["coordinator","in_progress","propose"],["coordinator","handed_over","respond"],["coordinator","disputed","respond"]])
  ("limits %s actions at %s to the current ticket version",async(role,status,op)=>{
    const row={ref:"task",version:7,status,category:"Verification"};
    route(path=>{
      if(path==="me")return {screen:"screen",version:3,until:new Date(Date.now()+90000).toISOString(),online:true,role,package:"support"};
      if(path==="tickets")return {items:[row]};
      if(path==="tickets/task")return {...row,visibleEvents:["registered","handover","ask"].map(code=>({at:new Date().toISOString(),code})),
        goals:[{kind:"reaction",due:new Date().toISOString(),status:"running"}]};
    });
    mount();await screen.findByText("Beta");
    if(role==="member")click("Requests");
    await screen.findByText("View timeline");click("View timeline");
    await screen.findByText(/Handover recorded by coordinator/);
    expect(screen.queryByText(role==="member"?"respond":"accept")).toBeNull();
    if(screen.queryByLabelText("Evidence reference"))fireEvent.change(screen.getByLabelText("Evidence reference"),{target:{value:"evidence"}});
    click(op);await prove();
    await screen.findByText(role==="member"?"Request clarification":"View timeline");
    const posted=api.mock.calls.find(([path])=>path.endsWith("/actions"));
    expect(JSON.parse(String(posted?.[1]?.body))).toMatchObject({action:op,expectedVersion:7});
  });
it("previews a versioned setting and clears the single display invitation",async()=>{
  env.user.role="admin";
  route(path=>{
    if(path==="admin/query")return {period:"current",members:[{ref:"one",kind:"member"}],routing:[{ref:"two",status:"registered"}],version:9,frozen:false};
    if(path==="admin/apply")return {invitation:"example-invitation",expires:new Date().toISOString(),ref:"new"};
  });
  mount();await screen.findByText("Review change");
  const select=screen.getByRole("combobox",{name:"Operation"});
  for(const value of ["record_mandate","publish_theme","admit","publish_card","invite"]){
    fireEvent.change(select,{target:{value}});
    expect((select as HTMLSelectElement).value).toBe(value);
  }
  fireEvent.change(screen.getByLabelText("New employee email"),{target:{value:"new@example.org"}});
  click("Review change");await prove();
  await screen.findByText("example-invitation");
  const request=api.mock.calls.find(([path])=>path.endsWith("admin/apply"));
  expect(JSON.parse(String(request?.[1]?.body))).toMatchObject({preview:"pending",command:{op:"invite",version:9}});
  click("Clear and continue");await screen.findByText("Review change");
  expect(screen.queryByText("example-invitation")).toBeNull();
});
it("blocks documents of another media type and discards an aborted request",async()=>{
  const current=openScreen();
  api.mockResolvedValueOnce(new Response("unknown",{headers:{"Content-Type":"text/html"}}));
  await expect(current.request("reports/id/download",{},"one","application/pdf")).rejects.toThrow();
  current.close();
  await expect(current.request("me")).rejects.toThrow();
});
