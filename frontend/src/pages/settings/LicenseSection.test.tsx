import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import LicenseSection from "./LicenseSection";

const mocks = vi.hoisted(() => ({ get: vi.fn(), preview: vi.fn(), activate: vi.fn() }));
vi.mock("@/lib/api", () => ({
  endpoints: { getLicense: mocks.get, previewLicense: mocks.preview, activateLicense: mocks.activate },
}));
vi.mock("@/store/auth", () => ({ useAuthStore: () => "test-admin" }));

const community = {
  edition: "community", state: "community", deployment_id: "example-installation",
  version: 1, expires_at: null, display_name: null, license_id: null,
  grace_end: null, days_remaining: null, limits: {}, features: [], activation_available: true,
};
const enterprise = { ...community, edition: "enterprise", state: "active",
  expires_at: "2027-02-01T00:00:00Z", display_name: "Example", days_remaining: 31 };

beforeEach(() => {
  vi.resetAllMocks();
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
  expect(screen.queryByText("sensitive synthetic document")).not.toBeInTheDocument();
});
