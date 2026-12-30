import { act, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it, vi } from "vitest";
import { EvidencePanel } from "./EvidencePanel";
import { api } from "@/lib/api";
import { confirmLegacy, evidencePreview, evidenceApply, evidenceQuery } from "@/lib/accessHttp";

vi.mock("@/lib/api",()=>({api:{get:vi.fn(),post:vi.fn()}}));
vi.mock("@/lib/accessHttp",async load=>({...await load<typeof import("@/lib/accessHttp")>(),confirmLegacy:vi.fn()}));
const status = {
  revision:4, actions:["query","case","hold","release","pause"], number:0, archiving:false,
  periods:{}, bundles:[], queue:[{state:"transport_written",count:3,since:"UTC"}], failures:[],
  usage:{count:0,bytes:0}, holds:[{id:"held-event",start:"Jan",end:"Feb"}],
};
const preview={count:2,preview_ref:"preview",revision:7,digest:"d".repeat(64)};
beforeEach(()=>{
  vi.resetAllMocks();
  vi.mocked(api.get).mockResolvedValue({data:status});
  vi.mocked(api.post).mockResolvedValue({data:{...preview,expires_at:new Date(Date.now()+300000).toISOString()}});
});

it("only offers permitted controls and drops state on navigation",async()=>{
  const user=userEvent.setup();
  render(<EvidencePanel/>);
  expect(api.get).not.toHaveBeenCalled();
  await user.click(screen.getByText("Open evidence"));
  expect(await screen.findByText(/Written to transport/)).toBeInTheDocument();
  expect(screen.queryByText("Enable archiving")).not.toBeInTheDocument();
  await user.click(screen.getByText(/Retention and holds/));
  await user.click(screen.getByText("Release hold"));
  expect(await screen.findByText(/Two different administrators/)).toBeInTheDocument();
  await user.click(screen.getByText("Cancel"));
  expect(screen.getByText("Refresh evidence")).toHaveFocus();
  fireEvent(window,new Event("pagehide"));
  expect(screen.queryByText(/held-event/)).not.toBeInTheDocument();
});

it("binds confirmation to the preview and consumes the receipt once",async()=>{
  const user=userEvent.setup();
  render(<EvidencePanel/>);
  await user.click(screen.getByText("Open evidence"));
  await user.click(await screen.findByText("Create case"));
  await user.type(await screen.findByLabelText("Password"),"synthetic");
  await user.type(screen.getByLabelText("Authenticator code"),"123456");
  vi.mocked(confirmLegacy).mockResolvedValue({receipt:"opaque",expires_at:"later"});
  vi.mocked(api.post).mockResolvedValueOnce({data:{state:"queued"}});
  await user.click(screen.getByText("Confirm action"));
  expect(await screen.findByText(/Case queued/)).toBeInTheDocument();
  expect(confirmLegacy).toHaveBeenCalledWith({purpose:"policy",challenge:preview.digest},"synthetic","123456",expect.anything());
  expect(api.post).toHaveBeenLastCalledWith("/audit/evidence/cases/apply",{preview_ref:"preview",digest:preview.digest},
    expect.objectContaining({headers:{"X-Reauthentication-Receipt":"opaque"}}));
});

it("ignores a delayed response after pagehide",async()=>{
  let deliver!:(v:{data:typeof status})=>void;
  vi.mocked(api.get).mockImplementationOnce(()=>new Promise(resolve=>{deliver=resolve;}));
  render(<EvidencePanel/>);
  fireEvent.click(screen.getByText("Open evidence"));
  fireEvent(window,new Event("pagehide"));
  await act(async()=>deliver({data:status}));
  expect(screen.queryByText(/held-event/)).not.toBeInTheDocument();
});

it.each([
  ["query", "queries"], ["case", "cases"], ["hold", "controls"], ["release", "controls"],
  ["download", "downloads"], ["segment", "segments"], ["reconcile", "reconciliation"],
  ["revoke", "revocations"], ["pause", "controls"], ["destination", "controls"],
])("binds the %s confirmation to its own endpoint and keeps the receipt out of the body", async (kind, route) => {
  const controller = new AbortController();
  const { signal } = controller;
  const body = { digest: preview.digest, preview_ref: preview.preview_ref };
  await evidencePreview(kind, {}, signal);
  expect(api.post).toHaveBeenCalledWith("/audit/evidence/" + route + "/preview", { kind }, { signal });
  await evidenceApply(kind, body, "one-use", signal);
  const options = { signal, headers: { "X-Reauthentication-Receipt": "one-use" } };
  expect(api.post).toHaveBeenLastCalledWith("/audit/evidence/" + route + "/apply", body,
    ["segment", "download"].includes(kind) ? { ...options, responseType: "blob" } : options);
});

it("sends the next cursor only in a cancellable request body", async () => {
  const controller = new AbortController();
  const query = { ref: "local-case", cursor: "next-row" };
  await evidenceQuery(query, controller.signal);
  controller.abort();
  expect(api.post).toHaveBeenCalledWith("/audit/evidence/queries", query, { signal: controller.signal });
  expect(controller.signal.aborted).toBe(true);
});
