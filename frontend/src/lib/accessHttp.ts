import { api } from "./api";
import type { AccessClient, OwnAccess } from "@/types/access";

type Reply<K extends keyof AccessClient> = Awaited<ReturnType<NonNullable<AccessClient[K]>>>;
const pathId = (id: string) => {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    throw { response: { status: 404 } };
  }
  return id;
};

/** Used by the closed entry point only. No session, role or grant cache. */
export const accessHttp: AccessClient = {
  async profile(signal) {
    const p = (await api.get<OwnAccess>("/access/me", { signal })).data;
    if (!["managed", "legacy"].includes(p.mode) || !Number.isSafeInteger(p.revision) ||
        !Array.isArray(p.actions) || !Array.isArray(p.scopes) || typeof p.administrator !== "boolean") {
      throw new Error("Invalid access context");
    }
    return p;
  },
  choices: async signal =>
    (await api.get<Reply<"choices">>("/access/choices", { signal })).data,
  actions: async signal =>
    (await api.get<Reply<"actions">>("/access/actions", { signal })).data,
  list: async (kind, offset, signal) =>
    (await api.get<Reply<"list">>(`/access/objects/${kind}?offset=${offset}`, { signal })).data,
  preview: async (revision, change, signal) =>
    (await api.post<Reply<"preview">>("/access/preview", { revision, change }, { signal })).data,
  apply: async (revision, change, preview_digest, signal) =>
    (await api.post<Reply<"apply">>("/access/apply", { revision, change, preview_digest }, { signal })).data,
  enroll: async (revision, preview_digest, signal) =>
    (await api.post<Reply<"enroll">>("/access/enrollment", { revision, preview_digest }, { signal })).data,
  effective: async (id, signal) =>
    (await api.get<Reply<"effective">>(`/access/effective/${pathId(id)}`, { signal })).data,
  page: async (query, signal) =>
    (await api.post<Reply<"page">>("/access/page", query, { signal })).data,
  detail: async (query, id, signal) =>
    (await api.post<Reply<"detail">>(`/access/detail/${pathId(id)}`, query, { signal })).data,
  facets: async (query, signal) =>
    (await api.post<Reply<"facets">>("/access/facets", query, { signal })).data,
  dashboard: async signal =>
    (await api.get<Reply<"dashboard">>("/access/dashboard", { signal })).data,
  async export(query, signal) {
    const result = await api.post<string>("/access/export", query, { signal, responseType: "text" });
    if (!/^text\/csv(?:;|$)/i.test(String(result.headers["content-type"]))) throw new Error("CSV unavailable");
    return result.data;
  },
  triage: async (dataset, ids, status, revision, signal) =>
    (await api.post<Reply<"triage">>("/access/triage", { dataset, ids, status, revision }, { signal })).data,
  reportCapabilities: async signal =>
    (await api.get<Reply<"reportCapabilities">>("/access/reports/capabilities", { signal })).data,
  reports: async signal =>
    (await api.get<Reply<"reports">>("/access/reports", { signal })).data,
  jobs: async signal =>
    (await api.get<Reply<"jobs">>("/access/reports/jobs", { signal })).data,
  submit: async (request, signal, revision) =>
    (await api.post<Reply<"submit">>(`/access/reports?revision=${revision}`, request, { signal })).data,
  async download(id, signal) {
    const result = await api.get<Blob>(`/access/reports/${pathId(id)}/pdf`, { signal, responseType: "blob" });
    if (result.data.type !== "application/pdf" || !result.data.size) throw new Error("PDF unavailable");
    return result.data;
  },
  async remove(id, signal) {
    await api.delete<void>(`/access/reports/${pathId(id)}`, { signal });
  },
};
