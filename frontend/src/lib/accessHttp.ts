import { api } from "./api";
import type { AccessClient, LocalReceipt, OwnAccess, Review } from "@/types/access";

type Reply<K extends keyof AccessClient> = Awaited<ReturnType<NonNullable<AccessClient[K]>>>;
const pathId = (id: string) => {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    throw { response: { status: 404 } };
  }
  return id;
};

const proofHeaders = (receipt?: string) => receipt ? {"X-Reauthentication-Receipt": receipt} : undefined;

export type AdministrativeOperation = "enrollment" | "access" | "delegation-limit" | "delegation-grant" | "review" | "identity" | "scim";
export const confirmLegacy = async (command: {purpose: string; challenge: string},
  password: string, code: string, signal: AbortSignal) =>
  (await api.post<LocalReceipt>("/access/reauth/global", {
    command, password, totp_code: code,
  }, {signal})).data;

export const confirmAdministrative = async (operation: AdministrativeOperation, command: unknown,
  password: string, code: string, signal: AbortSignal) =>
  (await api.post<LocalReceipt>("/access/reauth/administrative", {
    operation, command, password, totp_code: code,
  }, {signal})).data;

/** Used by the closed entry point only. No session, role or grant cache. */
export const accessHttp: AccessClient = {
  async profile(signal) {
    const { data: p, headers } = await api.get<OwnAccess>("/access/me", { signal });
    if (!["managed", "legacy"].includes(p.mode) || !Number.isSafeInteger(p.revision) ||
        !Array.isArray(p.actions) || !Array.isArray(p.scopes) || typeof p.administrator !== "boolean") {
      throw new Error("Invalid access context");
    }
    return headers?.["x-audit-evidence"] === "1" ? { ...p, evidence: true } : p;
  },
  choices: async signal =>
    (await api.get<Reply<"choices">>("/access/choices", { signal })).data,
  actions: async signal =>
    (await api.get<Reply<"actions">>("/access/actions", { signal })).data,
  list: async (kind, offset, signal) =>
    (await api.get<Reply<"list">>(`/access/objects/${kind}?offset=${offset}`, { signal })).data,
  preview: async (revision, change, signal) =>
    (await api.post<Reply<"preview">>("/access/preview", { revision, change }, { signal })).data,
  apply: async (revision, change, preview_digest, signal, receipt) =>
    (await api.post<Reply<"apply">>("/access/apply", { revision, change, preview_digest }, { signal, headers: proofHeaders(receipt) })).data,
  enroll: async (revision, preview_digest, signal, receipt) =>
    (await api.post<Reply<"enroll">>("/access/enrollment", { revision, preview_digest }, { signal, headers: proofHeaders(receipt) })).data,
  effective: async (id, signal) =>
    (await api.get<Reply<"effective">>(`/access/effective/${pathId(id)}`, { signal })).data,
  page: async (query, signal, receipt) =>
    (await api.post<Reply<"page">>("/access/page", query, { signal, headers: proofHeaders(receipt) })).data,
  detail: async (query, id, signal, receipt) =>
    (await api.post<Reply<"detail">>(`/access/detail/${pathId(id)}`, query, { signal, headers: proofHeaders(receipt) })).data,
  facets: async (query, signal, receipt) =>
    (await api.post<Reply<"facets">>("/access/facets", query, { signal, headers: proofHeaders(receipt) })).data,
  dashboard: async signal =>
    (await api.get<Reply<"dashboard">>("/access/dashboard", { signal })).data,
  async export(query, signal, receipt) {
    const result = await api.post<string>("/access/export", query, { signal, responseType: "text", headers: proofHeaders(receipt) });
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
  submit: async (request, signal, revision, receipt) =>
    (await api.post<Reply<"submit">>(`/access/reports?revision=${revision}`, request, { signal, headers: proofHeaders(receipt) })).data,
  async download(id, signal, receipt) {
    const result = await api.get<Blob>(`/access/reports/${pathId(id)}/pdf`, { signal, responseType: "blob", headers: proofHeaders(receipt) });
    if (result.data.type !== "application/pdf" || !result.data.size) throw new Error("PDF unavailable");
    return result.data;
  },
  confirmExport: async (query, password, code, signal) =>
    (await api.post<Reply<"confirmExport">>("/access/reauth/export", {query, password, totp_code: code}, {signal})).data,
  confirmSensitive: async (operation, query, item, password, code, signal) =>
    (await api.post<Reply<"confirmSensitive">>("/access/reauth/sensitive", {operation, query, item, password, totp_code: code}, {signal})).data,
  confirmReportSubmit: async (request, revision, password, code, signal) =>
    (await api.post<Reply<"confirmReportSubmit">>("/access/reauth/report-submit", {request, revision, password, totp_code: code}, {signal})).data,
  confirmReportDownload: async (id, password, code, signal) =>
    (await api.post<Reply<"confirmReportDownload">>("/access/reauth/report-download", {report: pathId(id), password, totp_code: code}, {signal})).data,
  async remove(id, signal) {
    await api.delete<void>(`/access/reports/${pathId(id)}`, { signal });
  },
};


type DecisionPage<T> = {revision:number;items:T[];has_more:boolean};
type Receipt = {revision:number;target_id:string};
export const delegationHttp = {
  async list<T>(path:string,offset:number,signal:AbortSignal) {
    const params = {offset};
    if(path==="history")return (await api.get<DecisionPage<T>>("/access/delegation/limits",{signal,params:{offset,history:true}})).data;
    if(path==="limits")return (await api.get<DecisionPage<T>>("/access/delegation/limits",{signal,params})).data;
    if(path==="me")return (await api.get<DecisionPage<T>>("/access/delegation/me",{signal,params})).data;
    if(path==="issued")return (await api.get<DecisionPage<T>>("/access/delegation/issued",{signal,params})).data;
    const limit_id = pathId(path.split("=")[1]??"");
    return (await api.get<DecisionPage<T>>("/access/delegation/candidates",{signal,params:{offset,limit_id}})).data;
  },
  async preview(local:boolean,body:unknown,signal:AbortSignal){
    return local ? (await api.post<Review>("/access/delegation/limits/preview",body,{signal})).data
      : (await api.post<Review>("/access/delegation/grants/preview",body,{signal})).data;
  },
  async apply(local:boolean,body:unknown,signal:AbortSignal,receipt?:string){
    const config={signal,headers:proofHeaders(receipt)};
    return local ? (await api.post<Receipt>("/access/delegation/limits/apply",body,config)).data
      : (await api.post<Receipt>("/access/delegation/grants/apply",body,config)).data;
  }
};

export type TargetKind = "assignment" | "grant" | "limit";
export type ReviewCommand =
  | {kind:"open"; target:TargetKind; target_id:string; reviewer_id:string; due_at:string}
  | {kind:"keep" | "revoke"; reviews:string[]; reason:"required" | "no_longer_required"};
type SubjectRights = {actions:Record<string,string[]>; sources:Record<string,{
  version:number; state:string; group?:string; origin?: "external"; delegated?:boolean; ends_at?:string; paths?:string[]}>};
export type ReviewFacts = {catalogs:Record<string,{name:string;version:number}>; actions:string[];
  starts_at?:string; ends_at?:string; assets:string[]; subjects:Record<string,SubjectRights>};
export type ReviewEntry = {id:string; kind:TargetKind; version:number; revision:number; due_at:string;
  state:"pending"|"completed"|"stale"|"overdue"; overdue:boolean; can_keep:boolean; can_revoke:boolean;
  target_id:string; created_at:string; snapshot:{facts:ReviewFacts}; changes:string[];
  current?:{facts?:ReviewFacts}; result?:{decision:string;at:string;revision:number;reason:string;effect:ReviewEffect}};
type ReviewEffect = {targets?:string[]; terminated?:string[];
  affected?:Record<string,{lost:Record<string,string[]>;before:SubjectRights;after:SubjectRights}>};
export type ReviewPlan = {revision:number; change:ReviewCommand; valid_until:string; preview_digest:string;
  effect:ReviewEffect};
export type ReviewOption = {id:string;label:string;version:number;reviewers:{id:string;label:string}[]};
export const reviewHttp = {
  list: async (offset:number,signal:AbortSignal) =>
    (await api.get<DecisionPage<ReviewEntry>>("/access/reviews",{params:{offset},signal})).data,
  options: async (kind:TargetKind,offset:number,signal:AbortSignal) =>
    (await api.get<DecisionPage<ReviewOption> & {enabled:boolean}>("/access/reviews/options",{params:{kind,offset},signal})).data,
  preview: async (revision:number,change:ReviewCommand,signal:AbortSignal) =>
    (await api.post<ReviewPlan>("/access/reviews/preview",{revision,change},{signal})).data,
  apply: async (plan:ReviewPlan,request_id:string,signal:AbortSignal,receipt?:string) => {
    const {revision,change,valid_until,preview_digest}=plan;
    return (await api.post<Receipt>("/access/reviews/apply",{revision,change,valid_until,preview_digest,request_id},
      {signal,headers:proofHeaders(receipt)})).data;
  }
};

export type IdentityCommand =
  | {kind:"bind"; id:string; user_id:string; issuer:string; subject:string; independently_verified:true}
  | {kind:"map"; id:string; group_id:string; external_group:string}
  | {kind:"admit"|"revoke_link"|"disable_mapping"|"enable_mapping"|"retire_source"|"approve_source"|"suspend_provider"|"resume_provider"|"quarantine"; id:string};
export type IdentityInventory = {
  revision:number; installation:string; provider_configured:boolean; provider_suspended:boolean;
  links:{id:string;user_id:string|null;issuer:string;state:string;version:number}[];
  mappings:{id:string;group_id:string;external_group:string;enabled:boolean;version:number}[];
  sources:{id:string;user_id:string|null;mapping_id:string;state:string;valid_until:string;version:number}[];
};
export type IdentityPlan = {revision:number;operation:string;target_id:string;preview_digest:string;
  affected:import("@/types/access").AccessPreview["affected"]};
export const identityHttp = {
  list: async (signal:AbortSignal) =>
    (await api.get<IdentityInventory>("/access/identity",{signal})).data,
  preview: async (revision:number,change:IdentityCommand,signal:AbortSignal) =>
    (await api.post<IdentityPlan>("/access/identity/preview",{revision,change},{signal})).data,
  apply: async (revision:number,change:IdentityCommand,preview_digest:string,signal:AbortSignal,receipt?:string) =>
    (await api.post<Receipt>("/access/identity/apply",{revision,change,preview_digest},{signal,headers:proofHeaders(receipt)})).data,
};


export type SessionPolicyCommand = {
  id: string; selector: "managed" | "installation" | "legacy_role" | "manual_group" | "user";
  selector_id: string | null; role: "admin" | "analyst" | "viewer" | null;
  idle_minutes: number; absolute_hours: number; proof_minutes: number;
  factors: ("local_totp" | "verified_idp")[]; operations: string[];
  effective_at: string; transition_end: string;
};
export type SessionPolicyEntry = SessionPolicyCommand & { version: number; phase: "draft" | "scheduled" | "enforced" | "retired" };
type SessionPolicyPlan = { digest: string; expiry: string; impact: {
  affected_users: number; active_families: number; local_recovery_candidate_exists: boolean;
}};
export type ProviderAssurance = {
  provider_key: string; issuer: string; client_id: string; version: number; enabled: boolean;
  accepted_acr: string[]; required_amr: string[]; max_age_seconds: number;
};
export type ProviderAssuranceCommand = Omit<ProviderAssurance, "provider_key" | "issuer" | "client_id" | "version"> & { expected_version: number };
type ProviderAssurancePlan = { digest: string; expiry: string; affected_families: number; version: number };
export const sessionPolicyHttp = {
  list: async (signal: AbortSignal) =>
    (await api.get<{ revision: number; items: SessionPolicyEntry[] }>("/access/session-policies", { signal })).data,
  preview: async (revision: number, command: SessionPolicyCommand, signal: AbortSignal) =>
    (await api.post<SessionPolicyPlan>("/access/session-policies/preview", { revision, command }, { signal })).data,
  apply: async (revision: number, command: SessionPolicyCommand, plan: SessionPolicyPlan, signal: AbortSignal) =>
    (await api.post<{id: string; revision: number; phase: "draft"}>("/access/session-policies/apply", { revision, command, digest: plan.digest, expiry: plan.expiry }, { signal })).data,
  provider: async (signal: AbortSignal) =>
    (await api.get<ProviderAssurance>("/access/session-policies/provider", { signal })).data,
  confirmProvider: async (revision: number, command: ProviderAssuranceCommand, password: string, code: string, signal: AbortSignal) =>
    (await api.post<{receipt: string; expires_at: string}>("/access/reauth/provider-assurance", {
      preview: { revision, command }, password, totp_code: code,
    }, { signal })).data,
  providerPreview: async (revision: number, command: ProviderAssuranceCommand, signal: AbortSignal) =>
    (await api.post<ProviderAssurancePlan>("/access/session-policies/provider/preview", { revision, command }, { signal })).data,
  providerApply: async (revision: number, command: ProviderAssuranceCommand, plan: ProviderAssurancePlan, receipt: string, signal: AbortSignal) =>
    (await api.post<{version: number; revision: number; enabled: boolean}>("/access/session-policies/provider/apply", {
      revision, command, digest: plan.digest, expiry: plan.expiry,
    }, { signal, headers: { "X-Reauthentication-Receipt": receipt } })).data,
};


export type SessionPolicyTransitionCommand = {
  id: string; expected_version: number; operation: "schedule" | "retire";
  effective_at?: string; transition_end?: string;
};
export type SessionPolicyTransitionPlan = {
  digest: string; expiry: string; phase: string; version: number;
  impact: { affected_users: number; active_families: number; local_recovery_candidate_exists: boolean };
};
export const sessionPolicyTransitionHttp = {
  confirm: async (revision:number, command:SessionPolicyTransitionCommand, password:string, code:string, signal:AbortSignal) =>
    (await api.post<{receipt:string;expires_at:string}>("/access/reauth/policy-transition", {
      preview:{revision,command},password,totp_code:code,
    },{signal})).data,
  preview: async (revision:number, command:SessionPolicyTransitionCommand, signal:AbortSignal) =>
    (await api.post<SessionPolicyTransitionPlan>("/access/session-policies/transition/preview",{revision,command},{signal})).data,
  apply: async (revision:number, command:SessionPolicyTransitionCommand, plan:SessionPolicyTransitionPlan, receipt:string, signal:AbortSignal) =>
    (await api.post<{id:string;version:number;phase:string;revision:number}>("/access/session-policies/transition/apply",{
      revision,command,digest:plan.digest,expiry:plan.expiry,
    },{signal,headers:proofHeaders(receipt)})).data,
};

export type OidcProofOperation = AdministrativeOperation | "global" | "enroll" | "export" | "report-submit" | "report-download" |
  "sensitive-page" | "sensitive-detail" | "sensitive-facets";
type OidcReauthStart = {authorization_url:string;state:string};
type OidcEnrollmentTicket = {enrollment:string;secret:string;otpauth_uri:string;expires_at:string};
export const oidcReauthHttp = {
  start: async (operation:OidcProofOperation,command:unknown,signal:AbortSignal) =>
    (await api.post<OidcReauthStart>("/access/reauth/oidc/start",{operation,command},{signal})).data,
  complete: async (state:string,code:string,totp_code:string|undefined,signal:AbortSignal) =>
    (await api.post<LocalReceipt|OidcEnrollmentTicket>("/access/reauth/oidc/complete",{state,code,totp_code},{signal})).data,
  enroll: async (enrollment:string,totp_code:string,signal:AbortSignal) =>
    (await api.post<{recovery_codes:string[];sign_in_required:true}>("/access/reauth/oidc/enroll",{enrollment,totp_code},{signal})).data,
};

export type DirectoryRow = Record<string,string|number|boolean|null>;
export type ProvisioningView = {
  revision:number; available:boolean; sources:(DirectoryRow & {id:string;name:string;state:string})[];
  credentials?:DirectoryRow[]; people?:DirectoryRow[]; groups?:DirectoryRow[]; mappings?:DirectoryRow[];
  edges?:DirectoryRow[]; history?:DirectoryRow[]; incidents?:DirectoryRow[]; snapshot?:[number,string];
};
export type ProvisioningCommand = {
  action:string; source?:string; targets:string[]; linked?:string; revision:number;
  owner:boolean; automatic:boolean; profile:string; organization:string; name:string;
  scopes:string; days:number; reference:string; expected?:string;
  fragment?:{generation:string;sequence:number;count:number;ordinal:number;rows:DirectoryRow[]};
};
export type DirectoryImpact = {
  preview_digest:string; deadline:number; action:string; affected:number; scope:string; will_revoke:boolean;
};
export type ProvisioningApply = Pick<DirectoryImpact,"preview_digest"|"deadline"> & {
  command:ProvisioningCommand; request_id:string;
};
export const provisioningHttp = {
  list: async (source:string|undefined,offset:number,signal:AbortSignal) =>
    (await api.get<ProvisioningView>("/access/scim",{params:{source,offset},signal})).data,
  preview: async (command:ProvisioningCommand,signal:AbortSignal) =>
    (await api.post<DirectoryImpact>("/access/scim/preview",command,{signal})).data,
  apply: async (body:ProvisioningApply,signal:AbortSignal,receipt:string) =>
    (await api.post<{source:string;revision:number;secret?:string;replay?:boolean}>("/access/scim/apply",body,
      {signal,headers:proofHeaders(receipt)})).data,
};

export type EvidenceStatus = {
  actions: string[]; revision: number; frozen: boolean; archiving: boolean; number: number;
  holds: { id: string; start: string; end: string; category?: string; version: number }[];
  bundles: { id: string; state: string; number?: number; expires?: string }[];
  periods: Record<string, number>; checkpoint?: string; more_holds: boolean;
  destinations: string[]; destination?: string; generation: number; paused: boolean; gap?: string;
  usage: { bytes: number; count: number; warning: boolean; restricted: boolean };
  queue: {state: string; count: number; since: string}[];
  failures: {state: string; reason: string; id: string; tries: number}[];
};
export type EvidencePreview = {
  preview_ref: string; count: number; prior_purges?: number; revision: number; digest: string;
  expires_at: string; kind: string; scope: string;
};
export type EvidencePage = { next?: string; rows: {event: string; occurred_at: string; action: string; outcome: string;
  actor_kind: string; stage: string; coverage: string; operation?: string}[] };

export const evidenceStatus = (signal:AbortSignal) =>
  api.get<EvidenceStatus>("/audit/evidence/status",{signal});
export const evidenceQuery = (request:{ref:string;cursor?:string},signal:AbortSignal) =>
  api.post<EvidencePage>("/audit/evidence/queries",request,{signal});
export function evidencePreview(kind:string,values:object,signal:AbortSignal) {
  const payload={kind,...values};
  const options={signal};
  switch(kind) {
    case "case": return api.post<Omit<EvidencePreview,"scope" | "kind">>("/audit/evidence/cases/preview",payload,options);
    case "query": return api.post<Omit<EvidencePreview,"scope" | "kind">>("/audit/evidence/queries/preview",payload,options);
    case "download": return api.post<Omit<EvidencePreview,"scope" | "kind">>("/audit/evidence/downloads/preview",payload,options);
    case "segment": return api.post<Omit<EvidencePreview,"scope" | "kind">>("/audit/evidence/segments/preview",payload,options);
    case "revoke": return api.post<Omit<EvidencePreview,"scope" | "kind">>("/audit/evidence/revocations/preview",payload,options);
    case "reconcile": return api.post<Omit<EvidencePreview,"scope" | "kind">>("/audit/evidence/reconciliation/preview",payload,options);
    default: return api.post<Omit<EvidencePreview,"scope" | "kind">>("/audit/evidence/controls/preview",payload,options);
  }
}
type EvidenceResult = {state:string;id:string};
export function evidenceApply(kind:string,payload:{digest:string;preview_ref:string},receipt:string,signal:AbortSignal) {
  const options={signal,headers:proofHeaders(receipt)};
  switch(kind) {
    case "case": return api.post<EvidenceResult>("/audit/evidence/cases/apply",payload,options);
    case "query": return api.post<EvidenceResult>("/audit/evidence/queries/apply",payload,options);
    case "download": return api.post<Blob>("/audit/evidence/downloads/apply",payload,{...options,responseType:"blob"});
    case "segment": return api.post<Blob>("/audit/evidence/segments/apply",payload,{...options,responseType:"blob"});
    case "revoke": return api.post<EvidenceResult>("/audit/evidence/revocations/apply",payload,options);
    case "reconcile": return api.post<EvidenceResult>("/audit/evidence/reconciliation/apply",payload,options);
    default: return api.post<EvidenceResult>("/audit/evidence/controls/apply",payload,options);
  }
}
