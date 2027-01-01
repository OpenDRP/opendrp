import {act, fireEvent, render, screen, cleanup} from "@testing-library/react";
import {afterEach, expect, it, vi} from "vitest";
import {MemoryRouter} from "react-router";
import {Workspace} from "./ServicePanel";

const service=vi.hoisted(()=>({get:vi.fn(),post:vi.fn()}));
vi.mock("@/lib/api",()=>({api:service}));
afterEach(()=>{cleanup();vi.resetAllMocks();});
const ref="05113204-ca29-4c59-b136-c0eb62dc1703";
function start(){
  render(<MemoryRouter><Workspace mode="representative" admin={false}/></MemoryRouter>);
  fireEvent.change(screen.getByLabelText("Approved request"),{target:{value:ref}});
  fireEvent.change(screen.getByLabelText("Meeting code"),{target:{value:"opaque"}});
  fireEvent.click(screen.getByText("Open once"));
}
it("clears the projection synchronously before caching",async()=>{
  service.post.mockResolvedValue({data:{expires:new Date(Date.now()+50000).toISOString()}});
  service.get.mockResolvedValue({data:{code:"CASE-12",state:"open",priority:2,due:null,extra:"hidden"}});
  start();
  await screen.findByText("CASE-12");
  expect(screen.queryByText("hidden")).toBeNull();
  act(()=>{window.dispatchEvent(new Event("pagehide"));});
  expect(screen.queryByText("CASE-12")).toBeNull();
  expect(service.get.mock.calls[0][0]).toBe("/service-view/"+ref);
});
it("ignores late grant replies after a context change",async()=>{
  let settle:(value:object)=>void=()=>{};
  service.post.mockImplementation(()=>new Promise(resolve=>{settle=resolve;}));
  start();
  act(()=>{window.dispatchEvent(new Event("offline"));});
  await act(async()=>{settle({data:{expires:new Date(Date.now()+10000).toISOString()}});});
  expect(service.get).not.toHaveBeenCalled();
  expect((screen.getByLabelText("Meeting code") as HTMLInputElement).value).toBe("");
});
it("never asks a customer for the provider directory",async()=>{
  service.get.mockResolvedValue({data:{state:"unpaired"}});
  render(<MemoryRouter><Workspace mode="customer" admin/></MemoryRouter>);
  fireEvent.click(screen.getByText("Check current state"));
  await screen.findByText("unpaired");
  expect(service.get).toHaveBeenCalledTimes(1);
  expect(service.get.mock.calls[0][0]).toBe("/service-link/status");
});

it("reviews a provider command, uses one receipt and clears the secret",async()=>{
  service.get.mockResolvedValueOnce({data:{items:[{ref,version:3,state:"prepared",code:"Org A"}],cursor:"more"}})
    .mockResolvedValueOnce({data:{used:2,limit:4,reserved:1}});
  service.post.mockResolvedValueOnce({data:{preview:ref,impact:"offer",state:"registered",action:"offer",expires:"soon"}})
    .mockResolvedValueOnce({data:{receipt:"test"}})
    .mockResolvedValueOnce({data:{version:4,state:"prepared",secret:"one_time_only"}});
  render(<MemoryRouter><Workspace mode="provider" admin/></MemoryRouter>);
  fireEvent.click(screen.getByText("Check current state"));
  fireEvent.click(await screen.findByText(/Org A/));
  expect(await screen.findByText(/2 of 4 seats/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Action"),{target:{value:"offer"}});
  fireEvent.click(screen.getByText("Preview"));
  await screen.findByText("Review offer");
  expect(service.post.mock.calls[0][1]).toMatchObject({op:"offer",link:ref,version:3});
  fireEvent.change(screen.getByLabelText("Local password"),{target:{value:"demo"}});
  fireEvent.change(screen.getByLabelText("Authenticator code"),{target:{value:"123456"}});
  fireEvent.click(screen.getByText("Confirm and apply"));
  await screen.findByText("one_time_only");
  expect(service.post.mock.calls[2][2].headers["X-Reauthentication-Receipt"]).toBe("test");
  expect(JSON.stringify(service.post.mock.calls[2][1])).not.toContain("demo");
  fireEvent.click(screen.getByText("Hide"));
  expect(screen.queryByText("one_time_only")).toBeNull();
});
it("filters operator tasks and refuses an invalid meeting reference",async()=>{
  service.get.mockResolvedValueOnce({data:{items:[{ref,version:3,state:"connected",code:"Customer A"}]}})
    .mockResolvedValueOnce({data:[{ref,operator:ref,purpose:"urgent",state:"accepted",ends:"soon"}]});
  render(<MemoryRouter><Workspace mode="provider" admin={false}/></MemoryRouter>);
  fireEvent.click(screen.getByText("Check current state"));
  fireEvent.click(await screen.findByText(/Customer A/));
  expect(await screen.findByText(/urgent · accepted/)).toBeTruthy();
  expect(screen.queryByText("release")).toBeNull();
  fireEvent.change(screen.getByLabelText("Approved request"),{target:{value:"bad"}});
  fireEvent.click(screen.getByText("Create meeting code"));
  await screen.findByText(/Access unavailable/);
  expect(service.post).not.toHaveBeenCalled();
  service.post.mockResolvedValueOnce({data:{code:"another_code"}});
  fireEvent.change(screen.getByLabelText("Approved request"),{target:{value:ref}});
  fireEvent.click(screen.getByText("Create meeting code"));
  await screen.findByText("another_code");
  fireEvent.keyDown(window,{key:"Escape"});
  expect(screen.queryByText("another_code")).toBeNull();
});
it("does not keep stale requests after a failed refresh",async()=>{
  service.get.mockResolvedValueOnce({data:{link:ref,version:1,state:"paired",quarantine:true,requests:[{ref,operator:ref,purpose:"review",state:"expired",ends:"now"}]}})
    .mockRejectedValueOnce(Error("offline"));
  render(<MemoryRouter><Workspace mode="customer" admin/></MemoryRouter>);
  fireEvent.click(screen.getByText("Check current state"));
  await screen.findByText("Quarantined");
  fireEvent.change(screen.getByLabelText("Action"),{target:{value:"accept"}});
  expect(screen.getByLabelText("Local case reference")).toBeTruthy();
  fireEvent.click(screen.getByText("Check current state"));
  await screen.findByText(/Access unavailable/);
  expect(screen.queryByText("Requests")).toBeNull();
});
