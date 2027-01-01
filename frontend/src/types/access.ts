/** Internal UI transport for the staged EAM services. No production HTTP adapter
 * is registered by this module. The profile and choice projections must be
 * supplied by the integration boundary, with permissions resolved on the server.
 */
export type AccessAction = "assets.read" | "findings.read" | "findings.triage" |
  "dashboard.read" | "reports.read" | "reports.generate" | "exports.create" | "sensitive.read";
export type Dataset = "assets" | "breaches" | "dns" | "phishing" | "exposure" | "findings";
export type ObjectKind = "role" | "user_group" | "asset_group" | "assignment";
export type LicenseState = "community" | "active" | "grace" | "expired" | "unavailable";
export type ActionsByAsset = Partial<Record<AccessAction, string[]>>;
export interface OwnAccess {
  evidence?: boolean;
  operations?: boolean;
  service?: "provider" | "customer" | "representative";
  subject: string;
  installation: string;
  revision: number;
  mode: "legacy" | "managed";
  administrator: boolean;
  license: LicenseState;
  grace_end?: string | null;
  /** A safe server projection of current capabilities, including empty scopes. */
  actions: AccessAction[];
  assigned: boolean;
  may_delegate?: boolean;
  next_change?: string | null;
  external_access_until?: string | null;
  external_identity_status?: "pending" | "verified" | "reauthentication_required" | "unavailable" | null;
  server_time?: string | null;
  scopes: { id: string; label: string }[];
}
export type Choice = { id: string; label: string };
export type GlobalAccess = {
  accounts: Choice[]; automation: Choice[]; connectors: Choice[];
  channels: string[]; oidc: boolean; common_reports: number;
};
export type AccessChoices = {
  users: Choice[]; assets: Choice[]; convertible: Choice[]; revision?: number;
  remaining?: GlobalAccess; protected?: boolean; may_enroll?: boolean;
};
export type Named = { id: string; create: boolean; name: string; description: string | null; is_active: boolean };
export type NamedObject = { actions?: AccessAction[]; members?: string[]; id: string; name: string; description: string | null; is_active: boolean; version: number };
export type Assignment = { starts_at?: string | null; ends_at?: string | null; basis?: string | null; id: string; user_id: string | null; user_group_id: string | null; role_id: string; asset_group_id: string; is_active: boolean };
export type AccessChange =
  | (Named & { kind: "role"; actions: AccessAction[] })
  | (Named & { kind: "user_group" | "asset_group"; members: string[] })
  | (Assignment & { kind: "assignment"; create: boolean })
  | { kind: "remove"; id: string; target: ObjectKind }
  | { kind: "convert"; id: string };
export interface Configured {
  mode: "legacy" | "managed";
  role: string;
  active: boolean;
  credential_ready: boolean;
  global_capabilities: string[];
  sources: Record<string, { origin?: "external"; delegated?: boolean; state?: string; ends_at?: string | null; group: string | null; role: string; scope: string; actions: ActionsByAsset }>;
  actions: ActionsByAsset;
}
export type Impact = { session_families: number; pending_or_running_jobs: number; created_reports: number; report_recipients: number };
export interface AccessPreview {
  revision: number;
  command: AccessChange;
  preview_digest: string;
  requires_entitlement: boolean;
  entitlement_available: boolean;
  dependencies: string[];
  affected: Record<string, { before: Configured; after: Configured; added: ActionsByAsset; lost: ActionsByAsset; global_added: string[]; global_lost: string[] }>;
  impact: Record<string, Impact>;
  impact_policy: string;
  cascade?: Record<string, {terminated: string[]; paths: string[]; excluded: string[]}>;
}
export interface Effective { revision: number; configured: Configured; entitlement_available: boolean; effective_actions: ActionsByAsset }
export interface AccessQuery {
  dataset: Dataset; revision: number; related?: string; search?: string; status?: string; limit?: number; offset?: number; sensitive?: boolean;
}
export interface ScopedRow {
  id: string; label?: string; kind: string; status: string; level?: string; contact?: string; origin?: string;
  date?: string; created_at?: string; record_type?: string; score?: number; classes?: string[];
  /** Optional per-row capability from a verified integration projection. */
  can_triage?: boolean;
}
export interface ScopedPage { revision: number; total: number; items: ScopedRow[] }
export interface ScopedDashboard { revision: number; modules: Partial<Record<Dataset, { total: number; series: { day: string; status: string; count: number }[] }>> }
export interface ArchiveCapability { group: string; revision: number; generate: boolean; executive: boolean; sensitive: boolean }
export type RestrictedEntry = { id: string; created: string; template: "standard" | "executive_v1"; status: "queued" | "ready" | "cancelled" };
export type PrivateJob = Pick<RestrictedEntry, "id" | "created" | "status">;
export type ArchiveRequest = { group: string; recipients: string[]; sensitive: boolean; template: RestrictedEntry["template"] };

/** The methods mirror the internal service operations. No bearer or authorization
 * decision is accepted from the browser. Fresh server context and abort support
 * are required of the adapter. The ordinary entry point stays disconnected.
 */
export type LocalReceipt = { receipt: string; expires_at: string };

export interface AccessClient {
    confirmExport?(query: AccessQuery, password: string, code: string, signal: AbortSignal): Promise<LocalReceipt>;
    confirmSensitive?(operation: "page" | "detail" | "facets", query: AccessQuery, item: string | undefined, password: string, code: string, signal: AbortSignal): Promise<LocalReceipt>;
    confirmReportSubmit?(request: ArchiveRequest, revision: number, password: string, code: string, signal: AbortSignal): Promise<LocalReceipt>;
    confirmReportDownload?(id: string, password: string, code: string, signal: AbortSignal): Promise<LocalReceipt>;
  enroll?(revision: number, digest: string | undefined, signal: AbortSignal, receipt?: string): Promise<{ revision: number; preview_digest?: string; remaining?: GlobalAccess }>;
  profile(signal: AbortSignal): Promise<OwnAccess>;
  choices(signal: AbortSignal): Promise<AccessChoices>;
  actions(signal: AbortSignal): Promise<{ action: AccessAction; requires: AccessAction[] }[]>;
  list(kind: ObjectKind, offset: number, signal: AbortSignal): Promise<{ revision: number; items: (NamedObject | Assignment)[]; has_more: boolean }>;
  preview(revision: number, change: AccessChange, signal: AbortSignal): Promise<AccessPreview>;
  apply(revision: number, change: AccessChange, digest: string, signal: AbortSignal, receipt?: string): Promise<{ revision: number; preview_digest: string }>;
  effective(subject: string, signal: AbortSignal): Promise<Effective>;
  page(query: AccessQuery, signal: AbortSignal, receipt?: string): Promise<ScopedPage>;
  detail(query: AccessQuery, id: string, signal: AbortSignal, receipt?: string): Promise<ScopedRow>;
  facets(query: AccessQuery, signal: AbortSignal, receipt?: string): Promise<{ revision: number; statuses: Record<string, number>; suggestions: string[] }>;
  dashboard(signal: AbortSignal): Promise<ScopedDashboard>;
  export(query: AccessQuery, signal: AbortSignal, receipt?: string): Promise<string>;
  triage(dataset: "findings" | "breaches" | "exposure", ids: string[], status: string, revision: number, signal: AbortSignal): Promise<number>;
  reportCapabilities(signal: AbortSignal): Promise<ArchiveCapability[]>;
  reports(signal: AbortSignal): Promise<RestrictedEntry[]>;
  jobs(signal: AbortSignal): Promise<PrivateJob[]>;
  submit(request: ArchiveRequest, signal: AbortSignal, revision: number, receipt?: string): Promise<string>;
  download(id: string, signal: AbortSignal, receipt?: string): Promise<Blob>;
  remove(id: string, signal: AbortSignal): Promise<void>;
}

export type Grant = {id: string; version: number; recipient_id: string; limit_id: string; state: string; starts_at: string; ends_at: string};
export type Limit = {id: string; delegate_id?: string; version: number; closed: boolean; role: string; area: string;
  actions: string[]; starts_at: string; ends_at: string; max_seconds: number; usable: boolean; people_id?: string};
export type Review = {revision: number; valid_until: string; preview_digest: string; target_id: string;
  change: Record<string, string | number>; effect: {terminated?: string[]; affected?: AccessPreview["affected"];
  snapshot?: {people: string[]; assets: string[]; actions: string[]}; remaining?: {accounts: Choice[]}}};
