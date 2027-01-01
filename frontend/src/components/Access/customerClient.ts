import { useAuthStore } from "@/store/auth";

export type Context = {
  screen: string; version: number; role: "member" | "coordinator";
  until: string; online: boolean; package: "monitoring" | "support";
};
export type RecordRow = {
  ref: string; alias?: string; category?: string; kind?: string; template?: string;
  stage?: string; priority?: string; monitoring?: string; level?: string; approvedAt?: string;
  status?: string; version?: number; time?: string; localTarget?: string;
  goals?: {kind: string; status: string; due: string}[];
  visibleEvents?: {code: string; at: string}[];
};
export type Page = {items: RecordRow[]; next?: string};
export type Control = {version: number; frozen: boolean; period?: string; members: RecordRow[]; overdueUnassigned?: number; routing: RecordRow[]};
export type Preview = {challenge: string; purpose?: string; preview?: string; expires?: string};
export type Applied = {invitation?: string; ref?: string; expires?: string};

// Never refresh or replay a mutation in another session. A new screen
// owns its requests, in-memory files and session snapshot.
export function openScreen() {
  const {sessionVersion, user} = useAuthStore.getState();
  const subject = user?.id, role = user?.role;
  const controller = new AbortController();
  const urls = new Set<string>();
  const current = () => {
    const now = useAuthStore.getState();
    return !controller.signal.aborted && sessionVersion === now.sessionVersion &&
      subject === now.user?.id && role === now.user?.role &&
      !!now.token && document.visibilityState !== "hidden" && navigator.onLine;
  };
  const ensure = () => { if (!current()) throw new Error("Session changed"); };
  async function request<T>(path: string, body?: unknown, receipt?: string, mime?: string): Promise<T> {
    ensure();
    const headers = new Headers({Authorization: "Bearer " + useAuthStore.getState().token});
    if (receipt) headers.set("X-Reauthentication-Receipt", receipt);
    if (body !== undefined) {
      headers.set("Content-Type","application/json");
      const csrf = document.cookie.split("; ").find(v => v.startsWith("opendrp_csrf="));
      if (csrf) headers.set("X-CSRF-Token", csrf.slice("opendrp_csrf=".length));
    }
    const response = await fetch("/api/v1/customer/" + path, {
      method: body === undefined ? "GET" : "POST", headers, credentials:"same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal, cache: "no-store", redirect: "error", mode: "same-origin",
      referrerPolicy: "no-referrer",
    });
    ensure();
    if (!response.ok || (mime && response.headers.get("content-type")?.split(";")[0] !== mime))
      throw new Error("Authorization unavailable");
    const value = response.status === 204 ? undefined : mime ? await response.blob() : await response.json();
    ensure();
    return value as T;
  }
  function object(file: Blob) {
    ensure();
    const url = URL.createObjectURL(file);
    urls.add(url);
    return url;
  }
  function drop(url: string) { if (urls.delete(url)) URL.revokeObjectURL(url); }
  return {request, object, drop, current, close: () => {
    controller.abort();
    urls.forEach(drop);
  }};
}
export type Screen = ReturnType<typeof openScreen>;
