import {act, fireEvent, render, screen, cleanup} from "@testing-library/react";
import {afterEach, beforeEach, expect, it, vi} from "vitest";
import {Operations} from "./Operations";

const env = vi.hoisted(()=>({get:vi.fn(),post:vi.fn(),enabled:true}));
vi.mock("@/lib/api",()=>({api:env}));
vi.mock("@/lib/accessHttp",async()=>({...await vi.importActual<typeof import("@/lib/accessHttp")>("@/lib/accessHttp"),confirmLegacy:vi.fn(async()=>({receipt:"example"}))}));
vi.mock("./AccessContext",()=>({
  useAccess:()=>({kind:"ready",profile:{operations:env.enabled}}),
  useAccessOperation:()=>{
    let active: AbortController | undefined;
    return ()=>{ active?.abort(); active=new AbortController();return active; };
  },
  saveAccessFile:vi.fn(),
}));
beforeEach(()=>{
  Object.assign(HTMLDialogElement.prototype,{
    showModal(this:HTMLDialogElement){this.setAttribute("open","");},
    close(this:HTMLDialogElement){this.removeAttribute("open");},
  });
  env.enabled=true;
  env.get.mockResolvedValue({data:{authority:"one",available:true,actions:["read"],
    now:"2026-01-01T01:00:00Z",expires:"2026-01-01T02:00:00Z"}});
});
afterEach(()=>{cleanup();vi.clearAllMocks();});

it("does not request status in the standard composition",()=>{
  env.enabled=false;
  render(<Operations/>);
  expect(env.get).not.toHaveBeenCalled();
  expect(screen.queryByText("Operations")).toBeNull();
});

it("discards issued rows on pagehide and refetches authority on pageshow",async()=>{
  env.post.mockResolvedValue({data:{items:[{id:"123",code:"EO-CAFE",phase:"working",priority:1}]}});
  render(<Operations/>);
  fireEvent.click(await screen.findByRole("button",{name:"Operations"}));
  await screen.findByText("EO-CAFE");
  expect(screen.getByText("All times are UTC")).toBeTruthy();
  fireEvent(window,new Event("pagehide"));
  expect(screen.queryByText("EO-CAFE")).toBeNull();
  env.get.mockRejectedValueOnce(new Error());
  await act(async()=>{window.dispatchEvent(new Event("pageshow"));});
  expect(screen.queryByText("Operations")).toBeNull();
});

const all=["read","work","coordinate","prioritize","export","metrics","sensitive","create"];
const row={id:"row",code:"EO-FACE",version:8,priority:2,phase:"working",owner:"staff",team:"team"};
const issued={ref:"key",before:[row],after:{priority:1},count:1,digest:"hash",expires:new Date(Date.now()+60000).toISOString(),purpose:"sensitive"};
function prepare(){
  env.get.mockImplementation(async (url:string)=>({data:url.endsWith("status")?{
    authority:"view",available:true,admin:true,actions:all,now:"2026-12-01T05:00:00Z",expires:"2026-12-01T05:15:00Z",
  }:{...row,actions:all,changed:true,timeline:{items:[{seq:8,kind:"note",note:"checked"}]},clocks:[{goal:"ack",state:"met",due:"2026-12-01T12:30:00Z"}],signals:[{kind:"dns",id:"a"}],tasks:[{id:"job",status:"doing",code:"patch"}]}}));
  env.post.mockImplementation(async(url:string)=>{
    if(url.endsWith("preview"))return {data:issued};
    if(url.endsWith("apply"))return {data:new Blob(),headers:{"content-type":"text/csv"}};
    if(url.endsWith("reports"))return {data:{values:{K01:3,K02:{current:{P1:2}},K05:{median:null}}}};
    if(url.endsWith("signals"))return {data:{items:[{id:"src",version:"h",kind:"dns"}]}};
    if(url.endsWith("incidents")||url.endsWith("commands")||url.endsWith("tasks"))return {data:{id:"row"}};
    return {data:{items:[row],cursor:"more"}};
  });
  render(<Operations/>);
}
async function button(name:string){
  const item=await screen.findByRole("button",{name});
  await act(async()=>{fireEvent.click(item);});
}
function enter(name:string,value:string){
  fireEvent.change(screen.getByLabelText(name),{target:{value}});
}
async function submit(name:string){
  const item=await screen.findByRole("button",{name});
  await act(async()=>{fireEvent.submit(item.closest("form")!);});
}
it("binds task versions, assignment previews and decisions to the selected case",async()=>{
  prepare();
  await button("Operations");
  await button("Next page");
  await button("EO-FACE");
  expect(screen.getByText(/requires review/)).toBeTruthy();
  expect(screen.getByText(/checked/)).toBeTruthy();
  enter("Task action","complete");
  enter("Task ID","job");
  await submit("Update task");
  expect(env.post.mock.calls.some(c=>String(c[0]).endsWith("/job/commands")&&c[2].headers["If-Match"]==='"8"')).toBe(true);
  enter("Decision","risk_propose");
  enter("Risk expiry","2026-12-21T09:00");
  await submit("Continue");
  expect(env.post.mock.calls.some(c=>c[0]==="/operations/decisions/preview"&&c[1].kind==="risk_propose")).toBe(true);
  await button("Cancel");
  await submit("Preview priority");
  await button("Cancel");
  await submit("Preview assignment");
  await button("Cancel");
  await button("Back to incidents");
  await button("Close");
});
it("checks a signal and keeps raw data out of the declaration",async()=>{
  prepare();
  await button("Operations");
  await button("My queue");
  await button("Review");
  await button("Declare");
  await submit("Find signals");
  fireEvent.click(screen.getByRole("checkbox"));
  enter("Group ID","team");
  enter("Impact code","confirmed");
  await submit("Declare incident");
  expect(env.post.mock.calls.find(c=>c[0]==="/operations/incidents")?.[1].signals).toEqual([{id:"src",version:"h",kind:"dns"}]);
  await screen.findByText(/checked/);
  await button("Settings");
  enter("Asset IDs","a, b");
  enter("Person ID","user");
  fireEvent.click(screen.getByLabelText("read"));
  await submit("Preview access");
  expect(env.post.mock.calls.at(-1)?.[1].assets).toEqual(["a","b"]);
  await button("Cancel");
  enter("P1","1 2 3 4");
  await submit("Preview policy");
  expect(env.post.mock.calls.at(-1)?.[1].levels[0]).toEqual([1,2,3,4]);
});
it("requires a separate confirmation for export and handles errors",async()=>{
  prepare();
  await button("Operations");
  await button("Reports");
  await button("management");
  expect(screen.getByText("Insufficient data")).toBeTruthy();
  await submit("Preview CSV");
  enter("Password","synthetic");
  enter("Authenticator code","000000");
  await submit("Confirm and apply");
  expect(env.post.mock.calls.some(c=>c[0]==="/operations/exports/apply"&&c[2].headers["X-Reauthentication-Receipt"]==="example")).toBe(true);
  env.post.mockRejectedValueOnce(new Error());
  await submit("Search");
  expect(screen.getByText(/Access or data changed/)).toBeTruthy();
  expect(screen.queryByText("EO-FACE")).toBeNull();
});

it("drops a delayed registry response after network loss and revoked access", async () => {
  let resolve!: (value: {data: {items: typeof row[]}}) => void;
  const delayed = new Promise<{data: {items: typeof row[]}}>(done => { resolve = done; });
  env.post.mockReturnValueOnce(delayed);
  render(<Operations/>);
  fireEvent.click(await screen.findByRole("button", {name: "Operations"}));
  expect(env.post).toHaveBeenCalledTimes(1);
  fireEvent(window, new Event("offline"));
  expect(screen.queryByRole("dialog")).toBeNull();
  env.get.mockResolvedValueOnce({data: {
    authority: "revoked", available: false, actions: [],
    now: "2026-01-01T01:01:00Z", expires: "2026-01-01T02:00:00Z",
  }});
  await act(async () => { window.dispatchEvent(new Event("online")); });
  await act(async () => { resolve({data: {items: [row]}}); await delayed; });
  expect(screen.queryByText(row.code)).toBeNull();
  expect(screen.queryByText("Operations")).toBeNull();
  expect(env.post).toHaveBeenCalledTimes(1);
});

it("requires a fresh status before disclosing the registry after focus", async () => {
  env.post.mockResolvedValueOnce({data: {items: [row]}});
  render(<Operations/>);
  fireEvent.click(await screen.findByRole("button", {name: "Operations"}));
  await screen.findByText(row.code);
  env.get.mockRejectedValueOnce(new Error("no connection"));
  await act(async () => { window.dispatchEvent(new Event("focus")); });
  expect(screen.queryByText(row.code)).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(env.get).toHaveBeenCalledTimes(2);
});

it("routes failed deliveries to recovery with their exact intent",async()=>{
  prepare();
  env.get.mockResolvedValue({data:{
    authority:"view",available:true,admin:true,actions:all,revision:3,
    now:"2026-12-01T05:00:00Z",expires:"2026-12-01T05:15:00Z",
    health:{backlog:1,gaps:0,failures:["failed-intent"],frozen:false},
  }});
  await act(async()=>{window.dispatchEvent(new Event("pageshow"));});
  await button("Operations");
  await button("Settings");
  await button("Review failed delivery");
  expect(env.post.mock.calls.some(([path,payload])=>
    path==="/operations/recovery/preview" && payload.kind==="replay" && payload.proof==="failed-intent"
  )).toBe(true);
});
