import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SessionPolicyPanel } from "./SessionPolicyPanel";
import { sessionPolicyHttp, sessionPolicyTransitionHttp, type SessionPolicyEntry } from "@/lib/accessHttp";
import { ConfirmationPrompt, confirmationRequired } from "./ConfirmationPrompt";

vi.mock("@/lib/accessHttp", () => ({
  sessionPolicyHttp: {
    list: vi.fn(), preview: vi.fn(), apply: vi.fn(), provider: vi.fn(),
    confirmProvider: vi.fn(), providerPreview: vi.fn(), providerApply: vi.fn(),
  },
  sessionPolicyTransitionHttp: { confirm: vi.fn(), preview: vi.fn(), apply: vi.fn() },
}));

const expiry = "2027-01-01T00:00:00Z";
const profile = {
  provider_key: "synthetic", issuer: "https://identity.example.invalid", client_id: "synthetic-client",
  version: 1, enabled: true, accepted_acr: ["approved"], required_amr: ["pwd", "otp"], max_age_seconds: 300,
};
function panel(entitled = true) {
  const refresh = vi.fn();
  render(<SessionPolicyPanel revision={7} users={[]} groups={[]} entitled={entitled} refresh={refresh}/>);
  return refresh;
}


const draft: SessionPolicyEntry = {
  id: "draft", version: 2, phase: "draft", selector: "managed", selector_id: null, role: null,
  idle_minutes: 30, absolute_hours: 8, proof_minutes: 10, factors: ["local_totp"],
  operations: ["export"], effective_at: expiry, transition_end: expiry,
};

function transitionMocks() {
  vi.mocked(sessionPolicyHttp.list).mockResolvedValue({ revision: 7, items: [draft] });
  vi.mocked(sessionPolicyTransitionHttp.confirm).mockResolvedValue({receipt: "transition-receipt", expires_at: expiry});
  vi.mocked(sessionPolicyTransitionHttp.preview).mockResolvedValue({
    digest: "transition-preview", expiry, phase: "draft", version: 2,
    impact: { affected_users: 2, active_families: 1, local_recovery_candidate_exists: true },
  });
  vi.mocked(sessionPolicyTransitionHttp.apply).mockResolvedValue({id: draft.id, phase: "scheduled", version: 3, revision: 8});
}

async function openTransition(user: ReturnType<typeof userEvent.setup>, action: "Schedule" | "Retire") {
  await user.click(screen.getByRole("button", {name: "Session policies"}));
  await user.click(await screen.findByRole("button", {name: action}));
  const heading = screen.getByRole("heading", {name: action === "Schedule" ? "Review scheduled activation" : "Review terminal retirement"});
  const section = within(heading.closest("section")!);
  await user.type(section.getByLabelText("Local password"), "synthetic-password");
  await user.type(section.getByLabelText("Authenticator code"), "123456");
  return section;
}

describe("closed session policy administration", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(sessionPolicyHttp.list).mockResolvedValue({ revision: 7, items: [] });
    vi.mocked(sessionPolicyHttp.provider).mockResolvedValue(profile);
    vi.mocked(sessionPolicyHttp.preview).mockResolvedValue({
      digest: "preview", expiry, impact: { affected_users: 2, active_families: 1, local_recovery_candidate_exists: true },
    });
    vi.mocked(sessionPolicyHttp.apply).mockResolvedValue({id: "draft", revision: 8, phase: "draft"});
    vi.mocked(sessionPolicyHttp.confirmProvider).mockResolvedValue({receipt: "synthetic-receipt", expires_at: expiry});
    vi.mocked(sessionPolicyHttp.providerPreview).mockResolvedValue({digest: "provider-preview", expiry, affected_families: 3, version: 1});
    vi.mocked(sessionPolicyHttp.providerApply).mockResolvedValue({version: 2, revision: 8, enabled: true});
  });

  it("saves only the reviewed draft", async () => {
    const user = userEvent.setup(), refresh = panel();
    await user.click(screen.getByRole("button", {name: "Session policies"}));
    await user.click(await screen.findByRole("button", {name: "Preview draft"}));
    expect(await screen.findByText("2 accounts · 1 active families")).toBeInTheDocument();
    expect(sessionPolicyHttp.apply).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", {name: "Save draft"}));
    await waitFor(() => expect(refresh).toHaveBeenCalledTimes(1));
    expect(sessionPolicyHttp.apply).toHaveBeenCalledWith(7, expect.objectContaining({
      selector: "managed", idle_minutes: 30, absolute_hours: 8,
    }), expect.objectContaining({digest: "preview"}), expect.any(AbortSignal));
  });

  it("clears credentials and obtains a fresh preview before applying a one-time provider receipt", async () => {
    const user = userEvent.setup(), refresh = panel();
    await user.click(screen.getByRole("button", {name: "Session policies"}));
    const password = await screen.findByLabelText("Local password");
    const code = screen.getByLabelText("Authenticator code");
    await user.type(password, "synthetic-password");
    await user.type(code, "123456");
    await user.click(screen.getByRole("button", {name: "Confirm and preview"}));
    expect(await screen.findByText("3 current IdP-assured families will be revoked.")).toBeInTheDocument();
    expect(password).toHaveValue("");
    expect(code).toHaveValue("");
    expect(sessionPolicyHttp.providerApply).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", {name: "Apply reviewed profile"}));
    await waitFor(() => expect(refresh).toHaveBeenCalledTimes(1));
    expect(sessionPolicyHttp.providerApply).toHaveBeenCalledWith(7, expect.objectContaining({expected_version: 1}),
      expect.objectContaining({digest: "provider-preview"}), "synthetic-receipt", expect.any(AbortSignal));
  });
  it("schedules a reviewed draft only after fresh confirmation and explicit approval", async () => {
    transitionMocks();
    const user = userEvent.setup(), refresh = panel();
    const section = await openTransition(user, "Schedule");
    await user.click(section.getByRole("button", {name: "Confirm and preview transition"}));
    const approve = await section.findByRole("button", {name: "Approve schedule"});
    expect(section.getByLabelText("Local password")).toHaveValue("");
    expect(section.getByLabelText("Authenticator code")).toHaveValue("");
    expect(sessionPolicyTransitionHttp.apply).not.toHaveBeenCalled();
    await user.click(approve);
    await waitFor(() => expect(refresh).toHaveBeenCalledTimes(1));
    expect(sessionPolicyTransitionHttp.apply).toHaveBeenCalledWith(7, expect.objectContaining({
      id: draft.id, expected_version: 2, operation: "schedule", effective_at: expect.any(String), transition_end: expect.any(String),
    }), expect.objectContaining({digest: "transition-preview"}), "transition-receipt", expect.any(AbortSignal));
  });

  it("allows reviewed retirement without entitlement, discards a conflicted preview, and does not repeat it", async () => {
    transitionMocks();
    vi.mocked(sessionPolicyTransitionHttp.apply).mockRejectedValueOnce({response: {status: 409}});
    const user = userEvent.setup(), refresh = panel(false);
    const section = await openTransition(user, "Retire");
    expect(screen.queryByRole("button", {name: "Schedule"})).not.toBeInTheDocument();
    expect(screen.queryByRole("button", {name: "Preview draft"})).not.toBeInTheDocument();
    await user.click(section.getByRole("button", {name: "Confirm and preview transition"}));
    await user.click(await section.findByRole("button", {name: "Confirm retirement"}));
    expect(await section.findByRole("alert")).toHaveTextContent("Access or data changed");
    expect(section.queryByRole("button", {name: "Confirm retirement"})).not.toBeInTheDocument();
    expect(sessionPolicyTransitionHttp.apply).toHaveBeenCalledTimes(1);
    expect(refresh).toHaveBeenCalledTimes(1);
    await user.click(section.getByRole("button", {name: "Cancel"}));
    expect(screen.queryByRole("heading", {name: "Review terminal retirement"})).not.toBeInTheDocument();
  });

  it("keeps a failed proof out of the transition preview", async () => {
    transitionMocks();
    vi.mocked(sessionPolicyTransitionHttp.confirm).mockRejectedValueOnce({response: {status: 403}});
    const user = userEvent.setup();
    panel();
    const section = await openTransition(user, "Schedule");
    await user.click(section.getByRole("button", {name: "Confirm and preview transition"}));
    expect(await section.findByRole("alert")).toHaveTextContent("Access is no longer available");
    expect(sessionPolicyTransitionHttp.preview).not.toHaveBeenCalled();
    expect(sessionPolicyTransitionHttp.apply).not.toHaveBeenCalled();
  });

});

describe("purpose-bound confirmation prompt", () => {
  it("recognizes only the specific refusal from a JSON or download response", async () => {
    expect(await confirmationRequired({response: {status: 403, data: {detail: "reauthentication_required"}}})).toBe(true);
    expect(await confirmationRequired({response: {status: 403, data: '{"detail":"reauthentication_required"}'}})).toBe(true);
    expect(await confirmationRequired({response: {status: 403, data: "malformed"}})).toBe(false);
    expect(await confirmationRequired({response: {status: 403, data: {detail: "other"}}})).toBe(false);
    expect(await confirmationRequired({response: {status: 403, data: null}})).toBe(false);
    expect(await confirmationRequired({response: {status: 401, data: {detail: "reauthentication_required"}}})).toBe(false);
    expect(await confirmationRequired(undefined)).toBe(false);
  });

  it.each([true, false])("requires a separate reviewed action and rejects expired proof (%s)", async fresh => {
    const user = userEvent.setup(), proceed = vi.fn(), cancel = vi.fn();
    const issue = vi.fn().mockResolvedValue({
      receipt: "purpose-receipt",
      expires_at: new Date(Date.now() + (fresh ? 60000 : -60000)).toISOString(),
    });
    render(<ConfirmationPrompt title="Confirm export" issue={issue} proceed={proceed} cancel={cancel}/>);
    const password = screen.getByLabelText("Local password"), code = screen.getByLabelText("Authenticator code");
    await user.type(password, "synthetic-password");
    await user.type(code, "123456");
    await user.click(screen.getByRole("button", {name: "Confirm identity"}));
    const next = await screen.findByRole("button", {name: "Continue reviewed operation"});
    expect(proceed).not.toHaveBeenCalled();
    await user.click(next);
    if (fresh) {
      expect(proceed).toHaveBeenCalledWith("purpose-receipt");
      expect(proceed).toHaveBeenCalledTimes(1);
    } else {
      expect(await screen.findByRole("alert")).toHaveTextContent("Confirmation expired");
      expect(proceed).not.toHaveBeenCalled();
    }
    await user.click(screen.getByRole("button", {name: "Cancel"}));
    expect(cancel).toHaveBeenCalledTimes(1);
  });

  it("shows the refusal and clears submitted credentials", async () => {
    const user = userEvent.setup(), proceed = vi.fn();
    render(<ConfirmationPrompt title="Confirm export" issue={vi.fn().mockRejectedValue({response: {status: 403}})}
      proceed={proceed} cancel={vi.fn()}/>);
    const password = screen.getByLabelText("Local password"), code = screen.getByLabelText("Authenticator code");
    await user.type(password, "synthetic-password");
    await user.type(code, "123456");
    await user.click(screen.getByRole("button", {name: "Confirm identity"}));
    expect(await screen.findByRole("alert")).toHaveTextContent("Access is no longer available");
    expect(password).toHaveValue("");
    expect(code).toHaveValue("");
    expect(proceed).not.toHaveBeenCalled();
  });
});
