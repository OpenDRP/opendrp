import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { reviewHttp, type ReviewEntry, type ReviewPlan } from "@/lib/accessHttp";
import { ReviewsPanel } from "./ReviewsPanel";

const at="2032-02-01T08:00:00Z";
const user={actions:{"assets.read":["X"]},sources:{path:{version:1,state:"active",group:"P",ends_at:at},
  second:{version:2,state:"active",delegated:true,paths:["a","b"]},third:{version:3,state:"pending"}}};
const facts={catalogs:{role:{name:"North reader",version:1}},actions:["assets.read"],assets:["X"],
  subjects:{employee:user},starts_at:at,ends_at:at};
const first:ReviewEntry={id:"one",kind:"grant",target_id:"grant-one",created_at:at,due_at:at,version:3,revision:7,
  state:"overdue",overdue:true,can_keep:true,can_revoke:true,snapshot:{facts},changes:[]};
const effect={targets:["one","two"],terminated:["first"],affected:{employee:{lost:{"assets.read":["N"]},before:user,after:user}}};
const load=(items:ReviewEntry[]=[first])=>{
  vi.spyOn(reviewHttp,"list").mockResolvedValue({revision:7,items,has_more:false});
  vi.spyOn(reviewHttp,"options").mockResolvedValue({revision:7,enabled:true,has_more:false,items:[
    {id:"t",label:"North",version:1,reviewers:[{id:"admin",label:"Second admin"}]},
    {id:"none",label:"South",version:3,reviewers:[]}
  ]});
  vi.spyOn(reviewHttp,"preview").mockImplementation(async (revision,change)=>({
    revision,change,preview_digest:"digest",valid_until:at,effect
  }));
  vi.spyOn(reviewHttp,"apply").mockResolvedValue({revision:7,target_id:"result"});
  const refresh=vi.fn();
  const view=render(<ReviewsPanel revision={7} refresh={refresh}/>);
  fireEvent.click(screen.getByText("Access reviews"));
  return {view,refresh};
};
afterEach(()=>vi.restoreAllMocks());

it("shows versions, overlapping paths and explicit confirmation for overdue reviews",async()=>{
  load();
  fireEvent.click(await screen.findByText("Keep access"));
  const confirm=await screen.findByText("Confirm review");
  expect(document.activeElement?.textContent).toContain("Review preview");
  expect(reviewHttp.apply).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  expect(await screen.findByText(/Review saved/)).toBeInTheDocument();
  expect(reviewHttp.apply).toHaveBeenCalledOnce();
});

it("binds bulk revocation to the selected reviews and clears stale consent",async()=>{
  load([first,{...first,id:"two",state:"pending",overdue:false}]);
  const checks=await screen.findAllByLabelText("Select for revocation");
  for(const box of checks)fireEvent.click(box);
  fireEvent.click(screen.getByText("Preview revocation (2)"));
  fireEvent.click(await screen.findByText("Cancel"));
  fireEvent.click(checks[1]);
  fireEvent.click(screen.getByText("Preview revocation (1)"));
  vi.mocked(reviewHttp.apply).mockRejectedValueOnce({response:{status:409}});
  fireEvent.click(await screen.findByText("Confirm review"));
  expect(await screen.findByRole("alert")).toHaveTextContent("Access or data changed");
  expect(screen.queryByText("Confirm review")).toBeNull();
  expect(reviewHttp.preview).toHaveBeenCalledWith(7,{kind:"revoke",reviews:["one","two"],reason:"no_longer_required"},expect.anything());
  fireEvent.click(screen.getAllByText("Revoke access")[0]);
  expect(await screen.findByText(/Terminated grants/)).toBeInTheDocument();
});

it("schedules one version only with an independent reviewer",async()=>{
  load([]);
  expect(await screen.findByText("No reviews assigned.")).toBeInTheDocument();
  fireEvent.click(screen.getByText("Request independent review"));
  fireEvent.change(screen.getByLabelText("Source type"),{target:{value:"grant"}});
  const select=await screen.findByLabelText("Source");
  fireEvent.change(select,{target:{value:"none"}});
  expect(screen.getByText(/No independent/)).toBeInTheDocument();
  fireEvent.change(select,{target:{value:"t"}});
  fireEvent.change(screen.getByLabelText("Reviewer"),{target:{value:"admin"}});
  fireEvent.change(screen.getByLabelText(/Review due/),{target:{value:"2032-02-01T08:00"}});
  fireEvent.click(screen.getByText("Preview request"));
  expect(await screen.findByText("Confirm review")).toBeInTheDocument();
  expect(reviewHttp.preview).toHaveBeenCalledWith(7,expect.objectContaining({target:"grant",target_id:"t",reviewer_id:"admin"}),expect.anything());
});

it("renders historical and changed subjects without enabling a decision",async()=>{
  load([{...first,can_keep:false,can_revoke:false,changes:["facts"],current:{facts},state:"stale"},
    {...first,id:"done",can_keep:false,can_revoke:false,changes:["revision"],state:"completed",
      result:{at,decision:"keep",revision:7,reason:"required",effect}}]);
  expect(await screen.findByText(/Request a new review/)).toBeInTheDocument();
  expect(screen.queryByText("Keep access")).toBeNull();
  fireEvent.click(screen.getByText("Refresh reviews"));
  await waitFor(()=>expect(reviewHttp.list).toHaveBeenCalledTimes(2));
});

it("ignores an old preview after closing the panel",async()=>{
  load();
  const button=await screen.findByText("Revoke access");
  let finish!:(p:ReviewPlan)=>void;
  vi.mocked(reviewHttp.preview).mockImplementationOnce(()=>new Promise(resolve=>{finish=resolve;}));
  fireEvent.click(button);
  fireEvent.click(screen.getByText("Access reviews"));
  finish({revision:7,valid_until:at,preview_digest:"x",effect,change:{kind:"revoke",reviews:["one"],reason:"no_longer_required"}});
  expect(vi.mocked(reviewHttp.preview).mock.calls[0][2].aborted).toBe(true);
  expect(screen.queryByText("Confirm review")).toBeNull();
});
