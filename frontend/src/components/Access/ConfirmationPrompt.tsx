import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import type { LocalReceipt } from "@/types/access";
import { confirmAdministrative, type AdministrativeOperation, type OidcProofOperation } from "@/lib/accessHttp";
import { useAuthStore } from "@/store/auth";
import { isOidcSession, OidcContinuation } from "./OidcContinuation";
import { accessMessage, useAccessOperation } from "./AccessContext";

export async function confirmationRequired(error: unknown): Promise<boolean> {
  const response = (error as { response?: {status?: number; data?: unknown} })?.response;
  if (response?.status !== 403) return false;
  try {
    let data = response.data;
    if (data instanceof Blob) data = await data.text();
    if (typeof data === "string") data = JSON.parse(data);
    return typeof data === "object" && data !== null && "detail" in data &&
      data.detail === "reauthentication_required";
  } catch { return false; }
}

/** No automatic replay of a refused operation. The user explicitly continues. */
type PromptProps = {
  title:string;
  issue:(password:string,code:string,signal:AbortSignal)=>Promise<LocalReceipt>;
  proceed:(receipt:string)=>void;
  cancel:()=>void;
  oidc?:{operation:OidcProofOperation;command:unknown};
};

export function ConfirmationPrompt(props:PromptProps) {
  const method=useAuthStore(s=>isOidcSession(s.token));
  if(method && props.oidc)return <OidcContinuation {...props.oidc} proceed={props.proceed} cancel={props.cancel}/>;
  return <LocalConfirmationPrompt {...props}/>;
}
function LocalConfirmationPrompt({title,issue,proceed,cancel}:PromptProps) {
  const [proof, setProof] = useState<LocalReceipt>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const start = useAccessOperation();
  async function confirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const password = String(data.get("password")), code = String(data.get("code"));
    (form.elements.namedItem("password") as HTMLInputElement).value = "";
    (form.elements.namedItem("code") as HTMLInputElement).value = "";
    const c = start(); setBusy(true); setError("");
    try {
      const result = await issue(password, code, c.signal);
      if (!c.signal.aborted) setProof(result);
    } catch (e) { if (!c.signal.aborted) setError(accessMessage(e)); }
    finally { if (!c.signal.aborted) setBusy(false); }
  }
  function continueWithProof() {
    if (!proof || !Number.isFinite(Date.parse(proof.expires_at)) || Date.parse(proof.expires_at) <= Date.now()) {
      setProof(undefined);setError("Confirmation expired. Verify your identity again.");return;
    }
    const token = proof.receipt;
    setProof(undefined);
    proceed(token);
  }
  return <section className="rounded-md border p-3 space-y-3" aria-label={title}>
    <h3 className="font-semibold">{title}</h3>
    {error && <p role="alert" className="text-destructive">{error}</p>}
    {proof ? <Button type="button" onClick={continueWithProof}>Continue reviewed operation</Button> :
      <form onSubmit={confirm} className="space-y-2">
        <label className="block text-sm">Local password<input required disabled={busy} name="password" type="password" autoComplete="current-password" className="block w-full rounded border bg-background px-2 py-1"/></label>
        <label className="block text-sm">Authenticator code<input required disabled={busy} name="code" type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={6} className="block w-full rounded border bg-background px-2 py-1"/></label>
        <Button disabled={busy} type="submit">Confirm identity</Button>
      </form>}
    <Button type="button" variant="outline" onClick={cancel}>Cancel</Button>
  </section>;
}

export function AdministrativePrompt({operation, command, proceed, cancel}: {
  operation: AdministrativeOperation; command: unknown; proceed: (receipt: string)=>void; cancel: ()=>void;
}) {
  return <ConfirmationPrompt title="Confirm administrative change" oidc={{operation,command}}
    issue={(password, code, signal)=>confirmAdministrative(operation, command, password, code, signal)}
    proceed={proceed} cancel={cancel}/>;
}
