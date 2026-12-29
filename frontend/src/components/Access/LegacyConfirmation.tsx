import { useLayoutEffect, useRef, useState } from "react";
import { useLocation } from "react-router";
import axios, { type AxiosResponse, type InternalAxiosRequestConfig } from "axios";
import { Dialog, DialogContent, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { api } from "@/lib/api";
import { confirmLegacy } from "@/lib/accessHttp";
import { ConfirmationPrompt } from "./ConfirmationPrompt";
import { useAccess } from "./AccessContext";

type Challenge = { operation: string; purpose: string; challenge: string };
type Pending = { detail: Challenge; finish: (receipt?: string) => void };

export async function readChallenge(data: unknown): Promise<Challenge | undefined> {
  try {
    if (data instanceof Blob) data = await data.text();
    if (typeof data === "string") data = JSON.parse(data);
    const d = (data as { detail?: Challenge & { code?: string } })?.detail;
    if (d?.code === "reauthentication_required" && typeof d.operation === "string" &&
        typeof d.purpose === "string" && typeof d.challenge === "string" && /^[a-f0-9]{64}$/.test(d.challenge))
      return { operation: d.operation, purpose: d.purpose, challenge: d.challenge };
  } catch { /* A non-JSON refusal is never an authorization challenge. */ }
}

/** Mounted only in the isolated entry, inside the keyed session and policy boundary. */
export function LegacyConfirmation() {
  const access = useAccess();
  const location = useLocation();
  const [pending, setPending] = useState<Pending>();
  const active = useRef<Pending>();
  const enabled = access.kind === "ready" && access.profile.mode === "legacy";
  useLayoutEffect(() => {
    if (!enabled) return;
    let disposed = false;
    const request = api.interceptors.request.use(config => {
      if (config.method !== "get" || config.headers.has("X-Reauthentication-Receipt"))
        (config as InternalAxiosRequestConfig & { _authRetry?: boolean })._authRetry = true;
      return config;
    });
    const response = api.interceptors.response.use(undefined, async error => {
      const config: InternalAxiosRequestConfig | undefined = error?.config;
      if (error?.response?.status !== 403 || !config || config.headers.has("X-Reauthentication-Receipt"))
        throw error;
      const detail = await readChallenge(error.response.data);
      if (!detail || disposed || active.current || config.signal?.aborted) throw error;
      return new Promise<AxiosResponse>((resolve, reject) => {
        const abort = () => finish();
        const finish = (receipt?: string) => {
          if (active.current?.finish !== finish) return;
          active.current = undefined;
          config.signal?.removeEventListener?.("abort", abort);
          setPending(undefined);
          if (!receipt || disposed || config.signal?.aborted) {
            reject(new axios.CanceledError("Confirmation cancelled"));
            return;
          }
          // Use exactly the original serialized payload, including its query
          // and content type. Changed bytes require a new deliberate request.
          config.headers.set("X-Reauthentication-Receipt", receipt);
          resolve(api.request(config));
        };
        active.current = { detail, finish };
        config.signal?.addEventListener?.("abort", abort);
        setPending(active.current);
      });
    });
    return () => {
      disposed = true;
      active.current?.finish();
      api.interceptors.request.eject(request);
      api.interceptors.response.eject(response);
    };
  }, [enabled, location.key]);
  if (!pending || !enabled) return null;
  const { operation, purpose, challenge } = pending.detail;
  const command = { purpose, challenge };
  return <Dialog open onOpenChange={open => { if (!open) pending.finish(); }}>
    <DialogContent className="max-h-[90dvh] max-w-[min(28rem,94vw)] overflow-y-auto">
      <DialogTitle>Verify your identity</DialogTitle>
      <DialogDescription className="break-words">
        {operation} requires confirmation. Cancel if you did not request this operation.
      </DialogDescription>
      <ConfirmationPrompt title="Confirm this operation" oidc={{ operation: "global", command }}
        issue={(password, code, signal) => confirmLegacy(command, password, code, signal)}
        proceed={pending.finish} cancel={() => pending.finish()} />
    </DialogContent>
  </Dialog>;
}
