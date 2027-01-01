import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { useAuthStore } from "@/store/auth";
import type { User } from "@/types/api";
import LicenseSection from "./LicenseSection";

const mocks = vi.hoisted(() => ({ get: vi.fn(), preview: vi.fn(), activate: vi.fn(), pending: vi.fn(), restore: vi.fn() }));
vi.mock("@/lib/api", () => ({
  waitForPendingRefresh: mocks.pending, restoreSession: mocks.restore,
  endpoints: { getLicense: mocks.get, previewLicense: mocks.preview, activateLicense: mocks.activate },
}));
const admin: User = {
  id: "admin", email: "admin@example.test", full_name: "Example", role: "admin", is_active: true,
  rate_limit_minutes: 0, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
};

function adopt(user: User) {
  const session = { user, access_token: "synthetic", token_type: "bearer" as const, expires_in: 900 };
  useAuthStore.getState().setSession(session);
  return session;
}

const community = {
  edition: "community", state: "community", deployment_id: "example-installation",
  version: 1, expires_at: null, display_name: null, license_id: null,
  grace_end: null, days_remaining: null, limits: {}, features: [], activation_available: true,
};
const enterprise = { ...community, edition: "enterprise", state: "active",
  expires_at: "2027-02-01T00:00:00Z", display_name: "Example", days_remaining: 31 };

beforeEach(() => {
  vi.resetAllMocks();
  adopt(admin);
  useAuthStore.setState({ isHydrated: true });
  mocks.restore.mockResolvedValue(null);
  mocks.get.mockResolvedValue(community);
  mocks.preview.mockResolvedValue({ license: enterprise, fingerprint: "synthetic-hash" });
  mocks.activate.mockResolvedValue({ ...enterprise, version: 2 });
});

it("provides Community and confirms a separate verified license", async () => {
  render(<LicenseSection />);
  expect(await screen.findByText("OpenDRP Community")).toBeVisible();
  expect(screen.getByText("No activation is required.")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Activate license" }));
  fireEvent.change(screen.getByLabelText("Signed license document"), { target: { value: "synthetic" } });
  fireEvent.click(screen.getByRole("button", { name: "Verify license" }));
  await screen.findByText("Verified license");
  expect(mocks.activate).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Confirm activation" }));
  await screen.findByText("OpenDRP Enterprise");
  expect(screen.getByRole("button", { name: "Replace license" })).toHaveFocus();
  expect(mocks.activate).toHaveBeenCalledWith("synthetic", 1, "synthetic-hash");
  expect(screen.queryByLabelText("Signed license document")).not.toBeInTheDocument();
});

it("loads a bounded local file for the same verification flow", async () => {
  render(<LicenseSection />);
  fireEvent.click(await screen.findByRole("button", { name: "Activate license" }));
  const file = new File(["synthetic-file"], "example.license", { type: "text/plain" });
  Object.defineProperty(file, "text", { value: async () => "synthetic-file" });
  fireEvent.change(screen.getByLabelText("Or choose a license file"), { target: { files: [file] } });
  await waitFor(() => expect(screen.getByLabelText("Signed license document")).toHaveValue("synthetic-file"));
  fireEvent.click(screen.getByRole("button", { name: "Verify license" }));
  await screen.findByText("Verified license");
  expect(mocks.preview).toHaveBeenCalledWith("synthetic-file");
  expect(window.localStorage.getItem("synthetic-file")).toBeNull();
});

it("invalidates a preview when the document changes and clears on cancel", async () => {
  render(<LicenseSection />);
  fireEvent.click(await screen.findByRole("button", { name: "Activate license" }));
  const field = screen.getByLabelText("Signed license document");
  fireEvent.change(field, { target: { value: "first" } });
  fireEvent.click(screen.getByRole("button", { name: "Verify license" }));
  await screen.findByText("Verified license");
  fireEvent.change(field, { target: { value: "second" } });
  expect(screen.queryByRole("button", { name: "Confirm activation" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByRole("button", { name: "Activate license" })).toHaveFocus();
  expect(field).toHaveValue("");
  fireEvent.click(screen.getByRole("button", { name: "Activate license" }));
  expect(screen.getByLabelText("Signed license document")).toHaveValue("");
});

it("keeps the document out of error output and refreshes after an uncertain activation", async () => {
  mocks.activate.mockRejectedValue(new Error("sensitive synthetic document"));
  render(<LicenseSection />);
  fireEvent.click(await screen.findByRole("button", { name: "Activate license" }));
  fireEvent.change(screen.getByLabelText("Signed license document"), { target: { value: "synthetic" } });
  fireEvent.click(screen.getByRole("button", { name: "Verify license" }));
  fireEvent.click(await screen.findByRole("button", { name: "Confirm activation" }));
  await screen.findByRole("alert");
  await waitFor(() => expect(mocks.get).toHaveBeenCalledTimes(2));
  await screen.findByText("OpenDRP Community");
  expect(screen.getByRole("button", { name: "Refresh license status" })).toHaveFocus();
  expect(screen.queryByText("sensitive synthetic document")).not.toBeInTheDocument();
});

function deferred<T>() {
  let resolve!: (result: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

async function edit() {
  render(<LicenseSection />);
  fireEvent.click(await screen.findByRole("button", { name: "Activate license" }));
  const field = screen.getByLabelText("Signed license document");
  expect(field).toHaveFocus();
  fireEvent.change(field, { target: { value: "private-draft" } });
  return field;
}

const historyEvent = (name: string) => fireEvent(window, new PageTransitionEvent(name, { persisted: true }));

it.each(["viewer", "other", "same", "logout"])("clears before freezing and rechecks the cookie on return (%s)", async who => {
  const field = await edit();
  fireEvent.click(screen.getByText("Verify license"));
  await screen.findByText("Verified license");
  const wait = deferred<void>();
  mocks.pending.mockReturnValue(wait.promise);
  if (who !== "logout") mocks.restore.mockImplementation(async () => adopt({
    ...admin, id: who === "same" ? admin.id : who, role: who === "viewer" ? "viewer" : "admin",
  }));
  historyEvent("pagehide");
  expect(field).toHaveValue("");
  expect(field.textContent).toBe("");
  expect(screen.queryByText("Verified license")).toBeNull();
  expect(screen.queryByText("example-installation")).toBeNull();
  expect(useAuthStore.getState().token).toBeNull();
  historyEvent("pageshow");
  expect(mocks.restore).not.toHaveBeenCalled();
  expect(mocks.get).toHaveBeenCalledTimes(1);
  await act(async () => wait.resolve());
  expect(mocks.restore).toHaveBeenCalledTimes(1);
  expect(mocks.get).toHaveBeenCalledTimes(who === "viewer" || who === "logout" ? 1 : 2);
  expect(screen.queryByLabelText("Signed license document")).toBeNull();
  expect(screen.queryByText("Verified license")).toBeNull();
});

it("respects a logout received while the previous cookie rotation finishes", async () => {
  await edit();
  const wait = deferred<void>();
  mocks.pending.mockReturnValue(wait.promise);
  historyEvent("pagehide");
  historyEvent("pageshow");
  act(() => useAuthStore.getState().clearAuth());
  await act(async () => wait.resolve());
  expect(mocks.restore).not.toHaveBeenCalled();
  expect(useAuthStore.getState().isHydrated).toBe(true);
  expect(screen.queryByText("example-installation")).toBeNull();
});

it.each(["file", "read", "preview", "put"])("ignores a late %s from an earlier page lifetime", async operation => {
  const field = await edit();
  const late = deferred<unknown>();
  if (operation === "file") {
    const file = new File(["private-draft"], "example.license");
    Object.defineProperty(file, "text", { value: () => late.promise });
    fireEvent.change(screen.getByLabelText("Or choose a license file"), { target: { files: [file] } });
  } else if (operation === "read") {
    mocks.get.mockReturnValueOnce(late.promise);
    fireEvent.click(screen.getByText("Refresh license status"));
  } else {
    if (operation === "preview") mocks.preview.mockReturnValueOnce(late.promise);
    fireEvent.click(screen.getByText("Verify license"));
    if (operation === "put") {
      mocks.activate.mockReturnValueOnce(late.promise);
      fireEvent.click(await screen.findByText("Confirm activation"));
    }
  }
  historyEvent("pagehide");
  mocks.restore.mockImplementation(async () => adopt(admin));
  historyEvent("pageshow");
  fireEvent.click(await screen.findByText("Activate license"));
  await act(async () => late.resolve(operation === "file" ? "private-draft" :
    operation === "preview" ? { license: enterprise, fingerprint: "old" } : enterprise));
  expect(field).toHaveValue("");
  expect(screen.getByLabelText("Signed license document")).toHaveValue("");
  expect(screen.queryByText("OpenDRP Enterprise")).toBeNull();
  expect(screen.queryByText("Verified license")).toBeNull();
  expect(screen.queryByText("License saved.")).toBeNull();
  expect(mocks.activate).toHaveBeenCalledTimes(operation === "put" ? 1 : 0);
});

it("discards an older successful read after a more recent refusal", async () => {
  const field = await edit();
  const late = deferred<unknown>();
  mocks.get.mockReturnValueOnce(late.promise).mockRejectedValueOnce({ response: { status: 403 } });
  fireEvent.click(screen.getByText("Refresh license status"));
  fireEvent.click(screen.getByText("Refresh license status"));
  await screen.findByRole("alert");
  await act(async () => late.resolve(enterprise));
  expect(field).toHaveValue("");
  expect(screen.queryByText("Deployment ID")).toBeNull();
  expect(screen.getByText("Refresh license status")).toHaveFocus();
});

it.each([401, 403])("drops the draft and the card on preview refusal %i", async status => {
  mocks.preview.mockRejectedValue({ response: { status } });
  const field = await edit();
  fireEvent.click(screen.getByText("Verify license"));
  await screen.findByRole("alert");
  expect(field).toHaveValue("");
  expect(screen.queryByText("Deployment ID")).toBeNull();
  expect(mocks.activate).not.toHaveBeenCalled();
});
