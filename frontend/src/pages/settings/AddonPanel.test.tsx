import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { AddonPanel, PackageCatalog } from "./AddonPanel";

const mocks = vi.hoisted(() => ({ addonStatus: vi.fn(), addonConsent: vi.fn() }));
vi.mock("@/lib/api", () => ({ endpoints: mocks }));
const status = {
  state: "unconfigured", fingerprint: "abc", approved: false, can_consent: true,
  can_activate: false, coverage: [], last_result: "no_data", reason: "Verify entitlement",
  record: { access: "BYOK", commercial: "licensed", version: "0.1.0", function: "breaches-hibp",
    plan: "Verified license", data: ["email"], recipients: ["example.test"], terms: "https://example.test" },
};
beforeEach(() => {
  vi.clearAllMocks();
  mocks.addonStatus.mockResolvedValue(status);
  mocks.addonConsent.mockResolvedValue({});
});
function show(manage = false) {
  render(<QueryClientProvider client={new QueryClient()}><AddonPanel manage={manage} /></QueryClientProvider>);
}
it.each([true, false])("only shows the installed HIBP version (manage: %s)", async (manage) => {
  mocks.addonStatus.mockResolvedValue({ ...status, state: "not_installed", fingerprint: null, can_consent: false });
  show(manage);
  await screen.findByText("Not installed");
  expect(screen.queryByText(/0\.1\.0/)).toBeNull();
  mocks.addonStatus.mockResolvedValue({ ...status, record: { ...status.record, version: "0.1.1" } });
  show(manage);
  expect(await screen.findByText(/Installed v0\.1\.1/)).toBeVisible();
});
it("shows coverage to a viewer without operator controls", async () => {
  show();
  expect(await screen.findByText("No active HIBP coverage")).toBeInTheDocument();
  expect(screen.getByText(/No scan data/)).toBeInTheDocument();
  expect(screen.queryByRole("button")).toBeNull();
});
it("scopes admin consent to the selected release and hides activation without entitlement", async () => {
  show(true);
  fireEvent.click(await screen.findByRole("button", { name: "Allow listed data transfer" }));
  await waitFor(() => expect(mocks.addonConsent).toHaveBeenCalledWith("abc", true));
  expect(screen.queryByText(/connectors activate/)).toBeNull();
});
it.each([
  ["offline", "Connection lost"], ["degraded", "Degraded"], ["disabled", "Disabled"],
  ["blocked", "Access blocked"], ["not_installed", "Not installed"],
])("distinguishes %s from a successful empty scan", async (state, text) => {
  mocks.addonStatus.mockResolvedValue({ ...status, state, can_consent: false });
  show(true);
  expect(await screen.findByText(text)).toBeInTheDocument();
  expect(screen.queryByText(/No matches/)).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
});
it("limits active coverage to the selected function", async () => {
  mocks.addonStatus.mockResolvedValue({ ...status, state: "running", coverage: ["breaches-hibp"], last_result: "zero_matches" });
  show();
  expect(await screen.findByText(/Active coverage · breaches-hibp/)).toBeInTheDocument();
  expect(screen.getByText(/No matches/)).toBeInTheDocument();
});

it("keeps blocked functions grouped and separate from live coverage", () => {
  render(<PackageCatalog failed={false} rows={[{
    package: "sample", functions: ["first", "second"], state: "blocked",
    reason: "License required", plans: [], last_result: "no_data", coverage: [],
    record: { ...status.record, package: "sample", api: "Sample", reviewed: "", expires: "",
      basis: "", rate: "", storage: "", display: "", attribution: "" },
  }]} />);
  fireEvent.click(screen.getByText("Sample"));
  expect(screen.getByText("first, second")).toBeInTheDocument();
  expect(screen.getByText("License required")).toBeVisible();
  expect(screen.getByText("No active coverage")).toBeVisible();
  expect(screen.queryByRole("button")).toBeNull();
});
