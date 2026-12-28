import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { flushSync } from "react-dom";
import { useAuthStore } from "@/store/auth";
import type { AccessClient, OwnAccess } from "@/types/access";

type State = { kind: "inactive" | "loading" | "unavailable" } |
  { kind: "ready"; profile: OwnAccess; client: AccessClient; refresh: () => void };
const AccessContext = createContext<State>({ kind: "inactive" });
export const useAccess = () => useContext(AccessContext);

export function accessMessage(error: unknown): string {
  const status = (error as { response?: { status?: number } })?.response?.status;
  if (status === 403) return "Access is no longer available.";
  if (status === 404) return "This item is unavailable.";
  if (status === 409) return "Access or data changed. Review the current state and try again.";
  if (status === 422) return "Review the selected values and required permissions.";
  return "The access service is temporarily unavailable.";
}

// The application supplies a client only when an integration boundary exists.
// A missing client preserves current Community routing. A configured client
// that fails to establish context must never fall back to global data.
export function AccessProvider({ client, children }: { client?: AccessClient; children: ReactNode }) {
  const user = useAuthStore(s => s.user);
  const token = useAuthStore(s => s.token);
  const sessionVersion = useAuthStore(s => s.sessionVersion);
  const current = useRef({ user: user?.id, token, client, sessionVersion, epoch: 0 });
  if (current.current.user !== user?.id || current.current.token !== token || current.current.client !== client || current.current.sessionVersion !== sessionVersion) {
    current.current = { user: user?.id, token, client, sessionVersion, epoch: current.current.epoch + 1 };
  }
  const epoch = current.current.epoch;
  if (!client || !user || !token || user.is_demo_guest || user.is_showcase) return <>{children}</>;
  return <BoundProvider key={epoch} client={client} subject={user.id}>{children}</BoundProvider>;
}

function BoundProvider({ client, subject, children }: { client: AccessClient; subject: string; children: ReactNode }) {
  const [profile, setProfile] = useState<OwnAccess>();
  const [suspended, setSuspended] = useState(false);
  const [failed, setFailed] = useState(false);
  const operation = useRef<AbortController>();
  const refresh = useCallback(() => {
    operation.current?.abort();
    const controller = new AbortController();
    operation.current = controller;
    void client.profile(controller.signal).then(next => {
      if (controller.signal.aborted) return;
      if (next.subject !== subject || !next.installation || next.revision < 1) throw new Error("Invalid context");
      setFailed(false);
      setProfile(next);
    }).catch(() => {
      if (!controller.signal.aborted) {
        setProfile(undefined);
        setFailed(true);
      }
    });
  }, [client, subject]);
  useEffect(() => {
    refresh();
    const interval = window.setInterval(refresh, 10_000);
    window.addEventListener("focus", refresh);
    // A frozen tab can outlive the session. Remove private UI before the
    // browser takes its history snapshot and hydrate from the current cookie.
    const hide = (event: PageTransitionEvent) => {
      if (!event.persisted) return;
      operation.current?.abort();
      flushSync(() => {
        setSuspended(true);
        setProfile(undefined);
      });
    };
    const show = (event: PageTransitionEvent) => {
      if (event.persisted) window.location.reload();
      else refresh();
    };
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", show);
    return () => {
      window.clearInterval(interval);
      window.removeEventListener("focus", refresh);
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", show);
      operation.current?.abort();
    };
  }, [refresh]);
  useEffect(() => {
    if (!profile?.next_change || !profile.server_time) return;
    const ms = Date.parse(profile.next_change) - Date.parse(profile.server_time);
    if (!Number.isFinite(ms)) return;
    const timeout = window.setTimeout(() => {
      setProfile(undefined);
      refresh();
    }, Math.max(1, Math.min(ms, 2_000_000_000)));
    return () => window.clearTimeout(timeout);
  }, [profile, refresh]);
  if (suspended) return null;
  const value: State = profile ? { kind: "ready", profile, client, refresh } : { kind: failed ? "unavailable" : "loading" };
  const key = profile ? JSON.stringify([profile.subject, profile.installation, profile.revision, profile.mode,
    profile.administrator, profile.license, profile.grace_end, profile.next_change, profile.external_access_until, profile.external_identity_status, profile.may_delegate, profile.assigned, profile.actions, profile.scopes]) : value.kind;
  return <AccessContext.Provider value={value}><ContextContent key={key}>{children}</ContextContent></AccessContext.Provider>;
}

function ContextContent({ children }: { children: ReactNode }) { return <>{children}</>; }

export function useAccessOperation() {
  const current = useRef<AbortController>();
  useLayoutEffect(() => {
    const unsubscribe = useAuthStore.subscribe((next, old) => {
      if (next.sessionVersion !== old.sessionVersion || next.user?.id !== old.user?.id || next.token !== old.token) current.current?.abort();
    });
    return () => {unsubscribe();current.current?.abort();};
  }, []);
  const start = () => {
    current.current?.abort();
    const controller = new AbortController();
    current.current = controller;
    return controller;
  };
  return start;
}

export function saveAccessFile(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}
