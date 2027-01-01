import { useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { endpoints, waitForPendingRefresh } from "@/lib/api";
import { useAuthStore } from "@/store/auth";
import type { LicenseCard, LicensePreview } from "@/types/api";

const editionLabels = { community: "Community", enterprise: "Enterprise", mssp: "MSSP" };
function licenseError(error: unknown, fallback: string): string {
  const code = (error as { response?: { data?: { code?: string } } } | null)?.response?.data?.code;
  switch (code) {
    case "wrong_deployment": return "This license belongs to a different installation.";
    case "license_not_active": return "This license is outside its activation period.";
    case "unknown_signing_key": return "The signing key is not trusted by this installation.";
    case "invalid_signature": return "The license signature is invalid.";
    case "stale_sequence": return "This license is older than the accepted license.";
    case "incompatible_replacement": return "The replacement changes the customer, reduces the edition, term or limits.";
    case "license_conflict": return "Another administrator changed the license. Refresh and verify again.";
    case "audit_unavailable": return "The audit record could not be saved. No change was applied.";
    case "rate_limited": return "Too many attempts. Try again shortly.";
    case "document_too_large": return "The license document is too large.";
    case "activation_unavailable": return "Commercial activation is unavailable.";
    default: return fallback;
  }
}

const stateLabels = {
  community: "Active", active: "Active", grace: "Grace period",
  expired: "Expired", invalid: "Invalid", unavailable: "Unavailable",
};

export default function LicenseSection() {
  const context = useAuthStore(s => s.isHydrated && s.token && s.user?.role === "admin"
    ? s.sessionVersion + ":" + s.user.id : null);

  useLayoutEffect(() => {
    function hide() {
      // A frozen page can miss logout broadcasts. Drop the entire private
      // view before the snapshot, without logging out other tabs at the API.
      flushSync(() => {
        useAuthStore.setState({ isHydrated: false });
        useAuthStore.getState().clearAuth();
      });
      const version = useAuthStore.getState().sessionVersion;
      // RequireAuth has now unmounted this section. This one-shot listener
      // belongs to the document and must survive that unmount.
      window.addEventListener("pageshow", async () => {
        await waitForPendingRefresh();
        if (useAuthStore.getState().sessionVersion !== version) {
          // A newer login or logout wins, even while the old rotation settles.
          useAuthStore.setState({ isHydrated: true });
          return;
        }
        await useAuthStore.getState().restoreSession();
      }, { once: true });
    }
    window.addEventListener("pagehide", hide);
    return () => window.removeEventListener("pagehide", hide);
  }, []);

  return context ? <LicensePanel key={context} /> : null;
}

function LicensePanel() {
  const [card, setCard] = useState<LicenseCard>();
  const [document, setDocument] = useState("");
  const [preview, setPreview] = useState<LicensePreview>();
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);
  const editor = useRef<HTMLTextAreaElement>(null);
  const startButton = useRef<HTMLButtonElement>(null);
  const refreshButton = useRef<HTMLButtonElement>(null);
  const restoreFocus = useRef(false);
  const generation = useRef(0);
  const latestRead = useRef(0);

  useLayoutEffect(() => {
    if (!editing) {
      if (restoreFocus.current) (startButton.current ?? refreshButton.current)?.focus();
      restoreFocus.current = false;
      return;
    }
    const field = editor.current;
    const file = fileInput.current;
    field?.focus();
    return () => {
      if (field) field.value = field.defaultValue = "";
      if (file) file.value = "";
    };
  }, [editing]);

  function clear() {
    restoreFocus.current = true;
    latestRead.current += 1;
    generation.current += 1;
    setDocument("");
    setPreview(undefined);
    setEditing(false);
    setBusy(false);
    if (fileInput.current) fileInput.current.value = "";
  }

  async function refresh() {
    const current = ++latestRead.current;
    try {
      const result = await endpoints.getLicense();
      if (latestRead.current !== current) return;
      if (!result.activation_available && editor.current) clear();
      setCard(result);
    } catch {
      if (latestRead.current === current) {
        if (editor.current) clear();
        setMessage("");
        setCard(undefined);
        setError("License status is unavailable. Retry when the server is ready.");
      }
    }
  }

  useLayoutEffect(() => {
    void refresh();
    const timer = window.setInterval(() => { if (!window.document.hidden) void refresh(); }, 60_000);
    const onFocus = () => { void refresh(); };
    window.addEventListener("focus", onFocus);
    return () => {
      generation.current += 1;
      latestRead.current += 1;
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, []);

  async function readFile(file?: File) {
    const current = ++generation.current;
    setDocument("");
    setPreview(undefined);
    setError("");
    if (!file || file.size > 16 * 1024 + 2) {
      if (file) setError("Choose a license file no larger than 16 KiB.");
      return;
    }
    try {
      const value = await file.text();
      if (generation.current === current) setDocument(value);
    } catch {
      if (generation.current === current) setError("The license file could not be read.");
    }
  }

  async function check() {
    const current = generation.current;
    setBusy(true);
    setError("");
    try {
      const result = await endpoints.previewLicense(document);
      if (generation.current === current) setPreview(result);
    } catch (failure) {
      if (generation.current !== current) return;
      const status = (failure as { response?: { status?: number } } | null)?.response?.status;
      if (status === 401 || status === 403) {
        clear();
        setCard(undefined);
      }
      setError(licenseError(failure, "The license could not be verified. Check the document and installation ID."));
    } finally {
      if (generation.current === current) setBusy(false);
    }
  }

  async function activate() {
    if (!preview) return;
    const current = generation.current;
    setBusy(true);
    setError("");
    try {
      const result = await endpoints.activateLicense(document, preview.license.version, preview.fingerprint);
      if (generation.current !== current) return;
      setCard(result);
      setMessage("License saved.");
      clear();
    } catch (failure) {
      if (generation.current !== current) return;
      clear();
      setCard(undefined);
      setError(licenseError(failure, "Activation could not be confirmed. Check the current status before trying again."));
      void refresh();
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>License</CardTitle>
        <CardDescription>Manage the license for this installation.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        {message && <p role="status" className="text-sm">{message}</p>}
        {card && <>
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="font-semibold text-lg">{card.edition ? "OpenDRP " + editionLabels[card.edition] : "License status"}</h3>
            <span className="text-sm font-medium" role="status">{stateLabels[card.state]}</span>
          </div>
          {card.state === "community" && <p className="text-sm">No activation is required.</p>}
          <dl className="grid gap-3 text-sm sm:grid-cols-[max-content_1fr]">
            <dt className="text-muted-foreground">Deployment ID</dt>
            <dd className="flex flex-wrap items-center gap-2">
              <span className="break-all font-mono">{card.deployment_id}</span>
              <Button type="button" size="sm" variant="outline" onClick={async () => {
                try {
                  await navigator.clipboard.writeText(card.deployment_id);
                  setMessage("Deployment ID copied.");
                } catch {
                  setMessage("Select the deployment ID to copy it manually.");
                }
              }}>Copy ID</Button>
            </dd>
            <dt className="text-muted-foreground">Expiration</dt>
            <dd>{card.expires_at ?? (card.state === "community" ? "Never" : "Unknown")}</dd>
            {card.display_name && <><dt className="text-muted-foreground">Licensed to</dt><dd>{card.display_name}</dd></>}
            {card.state === "grace" && <><dt className="text-muted-foreground">Grace ends</dt><dd>{card.grace_end}</dd></>}
          </dl>
          {card.state === "active" && card.days_remaining !== null && card.days_remaining <= 30 &&
            <p role="status" className="text-sm">Your license expires in {card.days_remaining} day(s).</p>}
          {card.features.length > 0 && <ul className="list-disc pl-5 text-sm">{card.features.map(feature => <li key={feature}>{feature}</li>)}</ul>}
          {!card.activation_available && <p className="text-sm text-muted-foreground">Commercial activation is unavailable in this installation.</p>}
        </>}
        <Button ref={refreshButton} variant="outline" onClick={() => { setError(""); void refresh(); }}>Refresh license status</Button>
        {card && <>
          {card.activation_available && !editing && <Button ref={startButton} onClick={() => { setMessage(""); setError(""); setEditing(true); }}>
            {card.state === "community" ? "Activate license" : "Replace license"}
          </Button>}
          {editing && (
            <div className="space-y-3 border rounded-md p-4">
              <label htmlFor="license-document" className="block text-sm font-medium">Signed license document</label>
              <textarea ref={editor} id="license-document" className="w-full rounded-md border bg-background p-2 text-sm break-all"
                rows={4} value={document} autoComplete="off" spellCheck={false} maxLength={16386} disabled={busy}
                onChange={event => { generation.current += 1; setDocument(event.target.value); setPreview(undefined); setError(""); }} />
              <label htmlFor="license-file" className="block text-sm font-medium">Or choose a license file</label>
              <input id="license-file" ref={fileInput} type="file" accept=".license,text/plain" disabled={busy}
                className="block w-full text-sm" onChange={event => { void readFile(event.target.files?.[0]); }} />
              {preview && <div role="status" className="rounded-md border p-3 text-sm">
                <p className="font-medium">Verified license</p>
                <p>Edition {preview.license.edition && editionLabels[preview.license.edition]}</p>
                <p>Expires {preview.license.expires_at}</p>
                {preview.license.display_name && <p>Licensed to {preview.license.display_name}</p>}
              </div>}
              <div className="flex flex-wrap gap-2">
                {preview ? <Button disabled={busy} onClick={() => { void activate(); }}>Confirm activation</Button> :
                  <Button disabled={busy || !document} onClick={() => { void check(); }}>Verify license</Button>}
                <Button variant="outline" disabled={busy} onClick={clear}>Cancel</Button>
              </div>
            </div>
          )}
        </>}
      </CardContent>
    </Card>
  );
}
