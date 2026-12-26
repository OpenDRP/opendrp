import { AddonPanel, PackageCatalog } from "@/pages/settings/AddonPanel";
import LicenseSection from "@/pages/settings/LicenseSection";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { z } from "zod";
import { RefreshCw, Save, Key, Clock, Boxes } from "lucide-react";
import { type Resolver } from "react-hook-form";
import { describeApiError, endpoints } from "@/lib/api";
import { issueConnectorToken, revokeConnectorToken } from "@/lib/connectors";
import { fetchModules, updateModule } from "@/lib/modules";
import type { RegistryModule } from "@/types/api";
import { TIME_ZONE_HINT } from "@/lib/datetime";
import { AlertBudgetPanel } from "@/components/AlertBudgetPanel";
import { SuppressionRulesPanel } from "@/components/SuppressionRulesPanel";
import type { SystemSettings, AlertPolicy, Connector, RuntimeConfiguration, TelegramChatValidationResponse } from "@/types/api";
import { ErrorState } from "@/components/ui/error-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { ConfirmDialog } from "@/components/ui/confirm-dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { toast } from "@/components/ui/use-toast";
import { AlertChannelsCard, SmtpOutboundCard } from "@/pages/settings/AlertChannelsSection";
import { AlertDeliveryQueueCard, RuntimeConfigCard } from "@/pages/settings/AlertQueueSection";
import {
  ConnectorRow,
  IntelligenceSetupWizard,
  SourceAccountsPanel,
} from "@/pages/settings/ConnectorManagement";
import { DynamicScheduleRows, ScheduleRow } from "@/pages/settings/ScheduleControls";

/** A budget number that may be left blank.
 *
 * Blank is not zero: it means "this installation has not decided this one", and the
 * deployment's `ALERT_*` environment answers it. The empty string is turned into
 * `undefined` *before* the coercion — `z.coerce.number()` would turn `""` into `0`,
 * which is a value (and, for the digest threshold, a legal one), so the blank would
 * silently become a decision nobody made. */
const optionalBudgetNumber = (min: number, max: number) =>
  z.preprocess(
    (v) => (v === "" || v === null ? undefined : v),
    z.coerce.number().int().min(min).max(max).optional(),
  );

const settingsSchema = z.object({
  telegram_bot_token: z.string().optional(),
  urlscan_api_key: z.string().optional(),
  smtp_host: z.string().optional(),
  smtp_port: z.coerce.number().int().positive().optional().or(z.literal("").transform(() => undefined)),
  smtp_security_mode: z.enum(["starttls", "ssl", "plain"]),
  smtp_user: z.string().optional(),
  smtp_password: z.string().optional(),
  // Empty string is intentionally kept and submitted: the backend turns it
  // into null and clears the stored value. (Sending undefined would drop the
  // key from the JSON body and silently keep the old email.)
  smtp_from_email: z
    .string()
    .refine((v) => v === "" || v.includes("*") || v.includes("•") || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v), "Invalid email address")
    .optional(),
  alert_recipient_email: z
    .string()
    .refine((v) => v === "" || v.includes("*") || v.includes("•") || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v), "Invalid email address")
    .optional(),
  email_alerts_enabled: z.boolean(),
  telegram_alerts_enabled: z.boolean(),
  webhook_alerts_enabled: z.boolean(),
  webhook_url: z.string().optional(),
  webhook_secret: z.string().optional(),
  webhook_format: z.enum(["generic_json", "slack", "teams", "discord"]),
  alert_email_user_ids: z.array(z.string()),
  telegram_chat_ids: z.string(), // newline/comma-separated in the UI, parsed server-side
  // The alert budget (WI-13). Bounds mirror the API schema and the environment;
  // blank means the deployment answers that one value.
  alert_confidence_direct: optionalBudgetNumber(1, 100),
  alert_confidence_digest: optionalBudgetNumber(0, 99),
  alert_phishing_digest_hour_utc: optionalBudgetNumber(0, 23),
  alert_no_channel_retry_hours: optionalBudgetNumber(0, 8760),
  alert_phishing_digest_enabled: z.enum(["default", "on", "off"]),
  alert_candidate_change_notifications: z.enum(["default", "on", "off"]),
  // The breach module's two values. The noise policy is an enum rather than a
  // switch: four states, and "deployment default" is deliberately one of them.
  alert_breach_noise_policy: z.enum(["default", "store_only_spam", "verified_only", "all"]),
  alert_breach_digest_threshold: optionalBudgetNumber(0, 500),
  schedule_phishing_enabled: z.boolean(),
  schedule_breaches_enabled: z.boolean(),
  schedule_dns_security_enabled: z.boolean(),
  schedule_phishing_days: z.array(z.number().min(0).max(6)),
  schedule_phishing_hour: z.coerce.number().int().min(0).max(23),
  schedule_phishing_minute: z.coerce.number().int().min(0).max(59),
  schedule_breaches_days: z.array(z.number().min(0).max(6)),
  schedule_breaches_hour: z.coerce.number().int().min(0).max(23),
  schedule_breaches_minute: z.coerce.number().int().min(0).max(59),
  schedule_dns_security_days: z.array(z.number().min(0).max(6)),
  schedule_dns_security_hour: z.coerce.number().int().min(0).max(23),
  schedule_dns_security_minute: z.coerce.number().int().min(0).max(59),
  schedule_exposure_enabled: z.boolean(),
  schedule_exposure_days: z.array(z.number().min(0).max(6)),
  schedule_exposure_hour: z.coerce.number().int().min(0).max(23),
  schedule_exposure_minute: z.coerce.number().int().min(0).max(59),
  // zod 4 requires the key schema: `z.record(value)` used to assume string keys.
  schedules: z.record(z.string(), z.object({ days: z.array(z.number().min(0).max(6)), hour: z.number().int().min(0).max(23), minute: z.number().int().min(0).max(59) }).nullable()).default({}),
});

type SettingsForm = z.infer<typeof settingsSchema>;

/** The form is typed by what a submit produces, not by what it holds.
 *
 * Every numeric field here is `z.coerce.number()`, whose *input* type is
 * `unknown` — a resolver that reports its own input would make each of those
 * fields `unknown` in the JSX below. The narrowing is only on the declared type:
 * the resolver still receives the raw strings the inputs hand it, coerces them, and
 * the values `handleSubmit` passes to `onSubmit` are the schema's output. */
const settingsResolver = zodResolver(settingsSchema) as unknown as Resolver<SettingsForm>;

/** The stored tri-state of a budget switch, as the form holds it. `null` is the
 * row's own state for "not decided" — it is not `false`. */
function budgetChoice(value: boolean | null | undefined): "default" | "on" | "off" {
  if (value === null || value === undefined) return "default";
  return value ? "on" : "off";
}

/** The wire value of a budget switch: `null` clears the override so the
 * deployment's environment answers that switch again. */
function budgetValue(choice: "default" | "on" | "off"): boolean | null {
  return choice === "default" ? null : choice === "on";
}

function formValues(data: SystemSettings): SettingsForm {
  return {
    telegram_bot_token: data.telegram_bot_token || "",
    urlscan_api_key: data.urlscan_api_key || "",
    smtp_host: data.smtp_host || "",
    smtp_port: data.smtp_port,
    smtp_security_mode: data.smtp_security_mode || "starttls",
    smtp_user: data.smtp_user || "",
    smtp_password: data.smtp_password || "",
    smtp_from_email: data.smtp_from_email || "",
    alert_recipient_email: data.alert_recipient_email || "",
    email_alerts_enabled: !!data.email_alerts_enabled,
    telegram_alerts_enabled: !!data.telegram_alerts_enabled,
    webhook_alerts_enabled: !!data.webhook_alerts_enabled,
    webhook_url: data.webhook_url || "",
    webhook_secret: data.webhook_secret || "",
    webhook_format: data.webhook_format || "generic_json",
    alert_email_user_ids: data.alert_email_user_ids || [],
    telegram_chat_ids: (data.telegram_chat_ids || []).join("\n"),
    alert_confidence_direct: data.alert_confidence_direct ?? undefined,
    alert_confidence_digest: data.alert_confidence_digest ?? undefined,
    alert_phishing_digest_hour_utc: data.alert_phishing_digest_hour_utc ?? undefined,
    alert_no_channel_retry_hours: data.alert_no_channel_retry_hours ?? undefined,
    alert_phishing_digest_enabled: budgetChoice(data.alert_phishing_digest_enabled),
    alert_candidate_change_notifications: budgetChoice(data.alert_candidate_change_notifications),
    alert_breach_noise_policy: data.alert_breach_noise_policy ?? "default",
    alert_breach_digest_threshold: data.alert_breach_digest_threshold ?? undefined,
    schedule_phishing_enabled: Boolean(data.schedule_phishing),
    schedule_breaches_enabled: Boolean(data.schedule_breaches),
    schedule_dns_security_enabled: Boolean(data.schedule_dns_security),
    schedule_phishing_days: data.schedule_phishing?.days ?? [1, 2, 3, 4, 5],
    schedule_phishing_hour: data.schedule_phishing?.hour ?? 2,
    schedule_phishing_minute: data.schedule_phishing?.minute ?? 30,
    schedule_breaches_days: data.schedule_breaches?.days ?? [1, 2, 3, 4, 5],
    schedule_breaches_hour: data.schedule_breaches?.hour ?? 3,
    schedule_breaches_minute: data.schedule_breaches?.minute ?? 30,
    schedule_dns_security_days: data.schedule_dns_security?.days ?? [1, 2, 3, 4, 5],
    schedule_dns_security_hour: data.schedule_dns_security?.hour ?? 4,
    schedule_dns_security_minute: data.schedule_dns_security?.minute ?? 0,
    schedule_exposure_enabled: Boolean(data.schedule_exposure),
    schedule_exposure_days: data.schedule_exposure?.days ?? [1, 2, 3, 4, 5],
    schedule_exposure_hour: data.schedule_exposure?.hour ?? 5,
    schedule_exposure_minute: data.schedule_exposure?.minute ?? 0,
    schedules: data.schedules ?? {},
  };
}

const sections = [
  ["all", "All sections"],
  ["config", "Connectors, Channels & SMTP"],
  ["queue", "Alert Queue & Holds"],
  ["suppression", "Suppression Rules"],
  ["license", "License"],
] as const;

export default function SettingsPage() {
  const qc = useQueryClient();
  const [testTo, setTestTo] = useState("");
  const [telegramValidation, setTelegramValidation] = useState<TelegramChatValidationResponse | null>(null);
  const [accountSource, setAccountSource] = useState("");
  const [accountName, setAccountName] = useState("");
  const [accountCredentialRef, setAccountCredentialRef] = useState("");

  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ["settings"],
    queryFn: endpoints.getSettings,
    staleTime: 60_000,
  });
  const queue = useQuery({ queryKey: ["alert-queue"], queryFn: endpoints.alertQueue, staleTime: 15_000 });
  const { data: runtimeConfig } = useQuery<RuntimeConfiguration | null>({
    queryKey: ["settings-runtime"],
    queryFn: endpoints.getRuntimeConfiguration || (() => Promise.resolve(null)),
    staleTime: 60_000,
  });
  // What is routing findings right now, which is not what is stored: a value the
  // operator never stated is the deployment's. Failure is tolerated — the fields
  // still save — so the section says so instead of not rendering.
  const { data: alertPolicy } = useQuery<AlertPolicy | null>({
    queryKey: ["alert-policy"],
    queryFn: endpoints.getAlertPolicy || (() => Promise.resolve(null)),
    staleTime: 60_000,
  });

  const form = useForm<SettingsForm>({
    resolver: settingsResolver,
    defaultValues: {
      telegram_bot_token: "",
      urlscan_api_key: "",
      smtp_host: "",
      smtp_port: undefined,
      smtp_security_mode: "starttls",
      smtp_user: "",
      smtp_password: "",
      smtp_from_email: "",
      alert_recipient_email: "",
      email_alerts_enabled: false,
      telegram_alerts_enabled: false,
      webhook_alerts_enabled: false,
      webhook_url: "",
      webhook_secret: "",
      webhook_format: "generic_json",
      alert_email_user_ids: [],
      telegram_chat_ids: "",
      alert_confidence_direct: undefined,
      alert_confidence_digest: undefined,
      alert_phishing_digest_hour_utc: undefined,
      alert_no_channel_retry_hours: undefined,
      alert_phishing_digest_enabled: "default",
      alert_candidate_change_notifications: "default",
      alert_breach_noise_policy: "default",
      alert_breach_digest_threshold: undefined,
      schedule_phishing_enabled: false,
      schedule_breaches_enabled: false,
      schedule_dns_security_enabled: false,
      schedule_phishing_days: [1, 2, 3, 4, 5],
      schedule_phishing_hour: 2,
      schedule_phishing_minute: 30,
      schedule_breaches_days: [1, 2, 3, 4, 5],
      schedule_breaches_hour: 3,
      schedule_breaches_minute: 30,
      schedule_dns_security_days: [1, 2, 3, 4, 5],
      schedule_dns_security_hour: 4,
      schedule_dns_security_minute: 0,
      schedule_exposure_enabled: false,
      schedule_exposure_days: [1, 2, 3, 4, 5],
      schedule_exposure_hour: 5,
      schedule_exposure_minute: 0,
      schedules: {},
    },
    values: data ? formValues(data) : undefined,
    resetOptions: { keepDirtyValues: true },
  });

  const saveMut = useMutation({
    mutationFn: (v: Record<string, unknown>) => endpoints.updateSettings(v),
    onSuccess: (r) => {
      form.reset(formValues(r));
      qc.setQueryData(["settings"], r);
      qc.invalidateQueries({ queryKey: ["settings"] });
      toast({ title: "Settings saved" });
    },
    onError: (e: any) => {
      toast({ variant: "destructive", title: "Failed to save settings", description: describeApiError(e) });
    },
  });

  const testMailMut = useMutation({
    mutationFn: (to?: string) => endpoints.sendTestEmail(to || undefined),
    onSuccess: (r) => toast({ title: "Test email sent", description: `To: ${r.to}` }),
    onError: (e: any) => {
      toast({ variant: "destructive", title: "Test email failed", description: describeApiError(e) });
    },
  });

  const validateTgMut = useMutation({
    mutationFn: () => endpoints.validateTelegramChats(),
    onSuccess: (r: TelegramChatValidationResponse) => setTelegramValidation(r),
    onError: (e: any) => toast({ variant: "destructive", title: "Telegram validation failed", description: describeApiError(e) }),
  });

  const testTgMut = useMutation({
    mutationFn: (chatId?: string) => endpoints.sendTestTelegram(chatId || undefined),
    onSuccess: (r) => {
      setTelegramValidation({ valid: r.validated ?? r.sent ?? 0, total: r.total ?? 0, results: r.results || [] });
      const failed = (r.results || []).filter((x: any) => !x.ok);
      if (failed.length) {
        toast({ variant: "destructive", title: `Sent to ${r.sent}/${r.total} chats`, description: failed.map((f: any) => `${f.chat_id}: ${f.error}`).join("; ").slice(0, 300) });
      } else {
        toast({ title: `Test message sent to ${r.sent} chat(s)` });
      }
    },
    onError: (e: any) => {
      toast({ variant: "destructive", title: "Telegram test failed", description: describeApiError(e) });
    },
  });

  // Active platform users (any role) for the email-alerts checklist.
  const { data: usersBrief } = useQuery({
    queryKey: ["users-brief"],
    queryFn: endpoints.listUsersBrief,
    staleTime: 60_000,
  });

  // Connector registry (core + connector architecture).
  const catalog = useQuery({
    queryKey: ["connectors", "addons", "catalog"],
    queryFn: () => endpoints.optionalPackages(),
    refetchInterval: 30000,
    retry: false,
  });
  const managed = new Set(catalog.data?.flatMap(row => row.functions));
  const { data: registered } = useQuery({
    queryKey: ["connectors"],
    queryFn: endpoints.listConnectors,
    refetchInterval: 15_000,
  });
  const connectors = registered?.filter(c => !managed.has(c.name));
  const { data: sourceAccounts = [] } = useQuery({
    queryKey: ["source-accounts"],
    queryFn: () => endpoints.listSourceAccounts ? endpoints.listSourceAccounts() : Promise.resolve([]),
    staleTime: 15_000,
  });

  const createAccountMut = useMutation({
    mutationFn: (data: { source_id: string; name: string; credential_ref?: string }) => endpoints.createSourceAccount(data),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["source-accounts"] }); toast({ title: "Provider account created", description: "Quota approval is a separate explicit step." }); },
    onError: (error: any) => toast({ variant: "destructive", title: "Could not create provider account", description: describeApiError(error) }),
  });
  const approveAccountMut = useMutation({
    mutationFn: ({ id, policy }: { id: string; policy: { approved: boolean; requests_per_minute: number; daily_budget: number } }) => endpoints.approveSourceAccount(id, policy),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["source-accounts"] }); toast({ title: "Account quota policy saved" }); },
    onError: (error: any) => toast({ variant: "destructive", title: "Could not save account policy", description: describeApiError(error) }),
  });
  const setAccountKeyMut = useMutation({
    mutationFn: ({ id, apiKey }: { id: string; apiKey: string }) => endpoints.setSourceAccountApiKey(id, apiKey),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["source-accounts"] }); toast({ title: "Provider API key saved", description: "Stored encrypted; only the last four characters are shown again." }); },
    onError: (error: any) => toast({ variant: "destructive", title: "Could not save provider API key", description: describeApiError(error) }),
  });
  const clearAccountKeyMut = useMutation({
    mutationFn: (id: string) => endpoints.clearSourceAccountApiKey(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["source-accounts"] }); toast({ title: "Provider API key removed" }); },
    onError: (error: any) => toast({ variant: "destructive", title: "Could not remove provider API key", description: describeApiError(error) }),
  });
  const bindAccountMut = useMutation({
    mutationFn: ({ connectorId, accountId }: { connectorId: string; accountId: string }) => endpoints.bindConnectorAccount(connectorId, accountId),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["connectors"] }); toast({ title: "Connector assigned to provider account" }); },
    onError: (error: any) => toast({ variant: "destructive", title: "Could not assign provider account", description: describeApiError(error) }),
  });

  const connectorStatusMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: "enabled" | "disabled" }) =>
      endpoints.setConnectorStatus(id, status),
    onSuccess: (c: any) => {
      qc.invalidateQueries({ queryKey: ["connectors"] });
      toast({ title: `Connector ${c.name} ${c.status}` });
    },
    onError: (e: any) => toast({ variant: "destructive", title: "Failed to update connector", description: describeApiError(e) }),
  });

  const connectorConfigMut = useMutation({
    mutationFn: ({ id, config }: { id: string; config: Record<string, unknown> }) =>
      endpoints.setConnectorConfig(id, config),
    onSuccess: (c: any) => {
      qc.invalidateQueries({ queryKey: ["connectors"] });
      toast({ title: `Connector ${c.name} configuration saved` });
    },
    onError: (e: any) => toast({ variant: "destructive", title: "Failed to save connector config", description: describeApiError(e) }),
  });

  // The plaintext credential is returned exactly once, so it is held in memory
  // only long enough for the operator to copy it into the worker's environment.
  const [issuedToken, setIssuedToken] = useState<
    { name: string; token: string; rotated: boolean } | null
  >(null);
  const [setupConnectorId, setSetupConnectorId] = useState("");
  // Revoking is one click away from rotating, and its cost is a connector that
  // can no longer claim work until a new token is issued *and* its container is
  // recreated. It is asked for, never assumed.
  const [revokingConnector, setRevokingConnector] = useState<Connector | null>(null);

  const connectorTokenMut = useMutation({
    mutationFn: ({ id }: { id: string }) => issueConnectorToken(id),
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: ["connectors"] });
      setIssuedToken({
        name: data.connector.name,
        token: data.token,
        rotated: data.rotated,
      });
    },
    onError: (e: any) => toast({ variant: "destructive", title: "Failed to issue connector credential", description: describeApiError(e) }),
  });

  const connectorTokenRevokeMut = useMutation({
    mutationFn: ({ id }: { id: string }) => revokeConnectorToken(id),
    onSuccess: (conn) => {
      qc.invalidateQueries({ queryKey: ["connectors"] });
      setIssuedToken(null);
      setRevokingConnector(null);
      toast({
        title: `Credential revoked for ${conn.name}`,
        description: "The connector entry and its job history were kept.",
      });
    },
    onError: (e: any) => toast({ variant: "destructive", title: "Failed to revoke connector credential", description: describeApiError(e) }),
  });

  // The module registry: which kinds of findings this platform can collect and
  // store. Modules are data, so this list — not the code — decides what the
  // platform supports, and a disabled module stops accepting new connectors.
  const { data: moduleRegistry } = useQuery({
    queryKey: ["modules"],
    queryFn: fetchModules,
    staleTime: 60_000,
  });

  const moduleToggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      updateModule(id, { enabled }),
    onSuccess: (module) => {
      qc.invalidateQueries({ queryKey: ["modules"] });
      qc.invalidateQueries({ queryKey: ["connector-modules"] });
      toast({ title: `${module.label} ${module.enabled ? "enabled" : "disabled"}` });
    },
    onError: (e: any) => toast({ variant: "destructive", title: "Failed to update module", description: describeApiError(e) }),
  });

  const settingsPayload = (v: SettingsForm) => {
    const {
      alert_confidence_direct,
      alert_confidence_digest,
      alert_phishing_digest_hour_utc,
      alert_no_channel_retry_hours,
      alert_phishing_digest_enabled,
      alert_candidate_change_notifications,
      alert_breach_noise_policy,
      alert_breach_digest_threshold,
      schedule_phishing_enabled,
      schedule_breaches_enabled,
      schedule_dns_security_enabled,
      schedule_phishing_days,
      schedule_phishing_hour,
      schedule_phishing_minute,
      schedule_breaches_days,
      schedule_breaches_hour,
      schedule_breaches_minute,
      schedule_dns_security_days,
      schedule_dns_security_hour,
      schedule_dns_security_minute,
      schedule_exposure_enabled,
      schedule_exposure_days,
      schedule_exposure_hour,
      schedule_exposure_minute,
      schedules,
      ...fields
    } = v;
    const payload: Record<string, unknown> = {
      ...fields,
      expected_version: data?.version,
      telegram_chat_ids: v.telegram_chat_ids || "",
      // Rebuild nested JSON payloads from flat form fields. Do not send the
      // presentation-only flat fields: the API deliberately rejects unknown
      // settings keys.
      schedule_phishing: schedule_phishing_enabled ? { days: schedule_phishing_days, hour: schedule_phishing_hour, minute: schedule_phishing_minute } : null,
      schedule_breaches: schedule_breaches_enabled ? { days: schedule_breaches_days, hour: schedule_breaches_hour, minute: schedule_breaches_minute } : null,
      schedule_dns_security: schedule_dns_security_enabled ? { days: schedule_dns_security_days, hour: schedule_dns_security_hour, minute: schedule_dns_security_minute } : null,
      schedule_exposure: schedule_exposure_enabled ? { days: schedule_exposure_days, hour: schedule_exposure_hour, minute: schedule_exposure_minute } : null,
      schedules: schedules ?? {},
      // A blank budget number is sent as `null`, which is how the platform clears
      // an override back to the deployment's value. Omitting the key instead would
      // keep the old value while the operator is looking at an empty input.
      alert_confidence_direct: alert_confidence_direct ?? null,
      alert_confidence_digest: alert_confidence_digest ?? null,
      alert_phishing_digest_hour_utc: alert_phishing_digest_hour_utc ?? null,
      alert_no_channel_retry_hours: alert_no_channel_retry_hours ?? null,
      alert_phishing_digest_enabled: budgetValue(alert_phishing_digest_enabled),
      alert_candidate_change_notifications: budgetValue(alert_candidate_change_notifications),
      alert_breach_noise_policy: alert_breach_noise_policy === "default" ? null : alert_breach_noise_policy,
      alert_breach_digest_threshold: alert_breach_digest_threshold ?? null,
    };
    const dirty = form.formState.dirtyFields as Record<string, unknown>;
    return Object.fromEntries(Object.entries(payload).filter(([key]) =>
      key === "expected_version" || (key.startsWith("schedule_")
        ? Object.keys(dirty).some((name) => name.startsWith(`${key}_`))
        : Boolean(dirty[key])),
    ));
  };

  const onSubmit = (v: SettingsForm) => {
    saveMut.mutate(settingsPayload(v));
  };

  const onFormInvalid = () => {
    toast({
      variant: "destructive",
      title: "Fix form validation errors first",
      description: "One or more settings fields have invalid values. Review highlighted fields before continuing.",
    });
  };

  const validateTelegramFromForm = form.handleSubmit(async (v) => {
    try {
      await saveMut.mutateAsync(settingsPayload(v));
      await validateTgMut.mutateAsync();
    } catch {
      // Mutation handlers present the error; retain the form for correction.
    }
  }, onFormInvalid);

  const testTelegramFromForm = form.handleSubmit(async (v) => {
    // The test endpoint reads encrypted settings from the database. Persist the
    // current form first so "Send test message" is safe to use immediately after
    // entering a token/chat ID; previously it tested only the last saved values,
    // which made a newly configured channel report "not configured".
    try {
      await saveMut.mutateAsync(settingsPayload(v));
      await testTgMut.mutateAsync();
    } catch {
      // The mutation already presents the actionable error through its onError
      // handler. Do not leak a rejected promise from the form submit event.
    }
  }, onFormInvalid);

  const testWebhookMut = useMutation({
    mutationFn: () => endpoints.sendTestWebhook(),
    onSuccess: (res) => {
      toast({
        title: "Test webhook sent",
        description: `Delivered ${res.format} payload${res.signed ? " (HMAC-SHA256 signed)" : ""}.`,
      });
    },
    onError: (e: unknown) =>
      toast({
        variant: "destructive",
        title: "Test webhook failed",
        description: describeApiError(e),
      }),
  });

  const testWebhookFromForm = form.handleSubmit(async (v) => {
    try {
      await saveMut.mutateAsync(settingsPayload(v));
      await testWebhookMut.mutateAsync();
    } catch {
      // Errors surfaced by mutation handlers.
    }
  }, onFormInvalid);

  const testEmailFromForm = form.handleSubmit(async (v) => {
    // The test endpoint reads the encrypted SMTP settings from the database.
    // Save the current form first so a newly entered Mailtrap or SMTP
    // configuration is tested instead of the previous persisted values.
    try {
      await saveMut.mutateAsync(settingsPayload(v));
      await testMailMut.mutateAsync(testTo || undefined);
    } catch {
      // The mutation already presents the actionable error through its onError
      // handler. Do not leak a rejected promise from the form submit event.
    }
  }, onFormInvalid);

  const heldRecipients = useQuery({
    queryKey: ["alert-recipients"],
    queryFn: () =>
      typeof endpoints.alertRecipients === "function"
        ? endpoints.alertRecipients()
        : Promise.resolve({ items: [] }),
    retry: false,
  });

  const releaseRecipientMut = useMutation({
    mutationFn: (key: string) => endpoints.releaseAlertRecipient(key),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["alert-recipients"] });
      qc.invalidateQueries({ queryKey: ["alert-queue"] });
      toast({ title: "Recipient hold released", description: "Pending alert deliveries can now resume." });
    },
    onError: (e: unknown) =>
      toast({ variant: "destructive", title: "Release failed", description: describeApiError(e) }),
  });

  const [isRefreshing, setRefreshing] = useState(false);
  const [sectionFilter, setSectionFilter] = useState<(typeof sections)[number][0]>("all");

  async function refreshSection() {
    if (isRefreshing) return;
    const keys = [
      ...(sectionFilter === "all" || sectionFilter === "queue" ? ["alert-queue", "alert-recipients"] : []),
      ...(sectionFilter === "all" || sectionFilter === "suppression" ? ["suppressions"] : []),
      ...(sectionFilter === "all" || sectionFilter === "config" ? [
        "settings", "settings-runtime", "alert-policy", "users-brief", "source-accounts", "modules",
        "connectors", // Includes the add-on status and package catalog queries.
      ] : []),
    ];
    setRefreshing(true);
    try {
      const results = await Promise.allSettled(keys.map(key =>
        qc.refetchQueries({ queryKey: [key], type: "active" }, { throwOnError: true })
      ));
      if (results.some(result => result.status === "rejected")) {
        toast({ variant: "destructive", title: "Refresh incomplete", description: "Some data may be out of date. Try again." });
      }
    } finally {
      setRefreshing(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Settings</h1>
          <p className="text-muted-foreground text-sm mt-1">
            Configure integrations, notifications and SMTP delivery. Admin-only.
          </p>
        </div>
        <div className="flex gap-2">
          {sectionFilter !== "license" && <Button variant="outline" onClick={refreshSection} aria-disabled={isRefreshing} aria-busy={isRefreshing}>
            <RefreshCw className={`w-4 h-4 mr-2 ${isRefreshing ? "animate-spin" : ""}`} />
            Refresh
          </Button>}
        </div>
      </div>

      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Settings sections">
        {sections.map(([id, label], index) => (
          <Button
            key={id}
            id={`settings-tab-${id}`}
            role="tab"
            aria-selected={sectionFilter === id}
            aria-controls={`settings-panel-${id}`}
            tabIndex={sectionFilter === id ? 0 : -1}
            onKeyDown={(event) => {
              const last = sections.length - 1;
              const next = ({
                ArrowRight: index === last ? 0 : index + 1,
                ArrowLeft: index === 0 ? last : index - 1,
                Home: 0,
                End: last,
              } as Record<string, number>)[event.key];
              if (next === undefined) return;
              event.preventDefault();
              const target = sections[next][0];
              setSectionFilter(target);
              document.getElementById(`settings-tab-${target}`)?.focus();
            }}
            type="button"
            size="sm"
            variant={sectionFilter === id ? "default" : "outline"}
            onClick={() => setSectionFilter(id)}
          >
            {label}
          </Button>
        ))}
      </div>

      {sections.filter(([id]) => id !== sectionFilter).map(([id]) => (
        <div key={id} hidden role="tabpanel" id={`settings-panel-${id}`} aria-labelledby={`settings-tab-${id}`} />
      ))}
      {/* Keep the configuration form mounted so navigation preserves unsaved edits. */}
      <div role="tabpanel" id={`settings-panel-${sectionFilter}`} aria-labelledby={`settings-tab-${sectionFilter}`}
        tabIndex={0} className="space-y-6 focus-visible:outline focus-visible:outline-ring">
      {sectionFilter === "license" && <LicenseSection />}
      {runtimeConfig && (sectionFilter === "all" || sectionFilter === "config") && (
        <RuntimeConfigCard runtimeConfig={runtimeConfig} />
      )}

      {(sectionFilter === "all" || sectionFilter === "queue") && (
        <AlertDeliveryQueueCard
          queueData={queue.data}
          queueError={queue.isError}
          heldItems={heldRecipients.data?.items ?? []}
          releasing={releaseRecipientMut.isPending}
          onRelease={(key) => releaseRecipientMut.mutate(key)}
        />
      )}

      {(sectionFilter === "all" || sectionFilter === "suppression") && (
        <SuppressionRulesPanel canEdit={true} />
      )}

      <div className={sectionFilter === "all" || sectionFilter === "config" ? "" : "hidden"}>

      {isLoading ? (
        <div className="grid gap-4">
          <Skeleton className="h-14 w-full rounded-lg" />
          <Skeleton className="h-[420px] w-full rounded-xl" />
        </div>
      ) : isError && !data ? (
        /* Never render the form on a failed load: every field would start
           empty and saving would wipe the stored configuration. */
        <ErrorState
          title="Settings could not be loaded"
          description="Editing is disabled while the stored configuration is unknown, to avoid overwriting it with empty values."
          onRetry={() => refetch()}
        />
      ) : (
        <Form {...form}>
          <form onSubmit={form.handleSubmit(onSubmit, onFormInvalid)} className="space-y-6">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Key className="w-4 h-4 text-primary" />
                  Connectors
                </CardTitle>
                <CardDescription>
                  Data-source workers registered with the platform, each authenticated with its own
                  credential. Disabled connectors receive no scan work. {TIME_ZONE_HINT}.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <AddonPanel manage />
                <PackageCatalog rows={catalog.data} failed={catalog.isError} />
                {(connectors || []).some((connector: Connector) => connector.provider && connector.name !== "breaches-hibp") && <IntelligenceSetupWizard
                  connectors={(connectors || []).filter((connector: Connector) => !!connector.provider && connector.name !== "breaches-hibp")}
                  accounts={sourceAccounts || []}
                  selectedId={setupConnectorId}
                  onSelect={setSetupConnectorId}
                  onIssue={id => connectorTokenMut.mutate({ id })}
                  onEnable={id => connectorStatusMut.mutate({ id, status: "enabled" })}
                  busy={connectorTokenMut.isPending || connectorStatusMut.isPending}
                />}
                {(connectors || []).some((connector: Connector) => connector.provider) && <SourceAccountsPanel
                  accounts={sourceAccounts || []}
                  connectors={(connectors || []).filter((connector: Connector) => !!connector.provider)}
                  source={accountSource} setSource={setAccountSource}
                  name={accountName} setName={setAccountName}
                  credentialRef={accountCredentialRef} setCredentialRef={setAccountCredentialRef}
                  onCreate={() => createAccountMut.mutate({ source_id: accountSource, name: accountName, ...(accountCredentialRef ? { credential_ref: accountCredentialRef } : {}) })}
                  onApprove={(id, policy) => approveAccountMut.mutate({ id, policy })}
                  onSaveKey={(id, apiKey) => setAccountKeyMut.mutate({ id, apiKey })}
                  onClearKey={id => clearAccountKeyMut.mutate(id)}
                  onBind={(connectorId, accountId) => bindAccountMut.mutate({ connectorId, accountId })}
                  busy={createAccountMut.isPending || approveAccountMut.isPending || bindAccountMut.isPending || setAccountKeyMut.isPending || clearAccountKeyMut.isPending}
                />}
                {issuedToken && (
                  <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-1">
                    <p className="text-sm font-medium">
                      {issuedToken.rotated ? "New credential for" : "Credential for"}
                      {" "}
                      <span className="font-mono">{issuedToken.name}</span>
                    </p>
                    <p className="text-xs text-muted-foreground">
                      Shown once and stored only as a digest by the platform. Put it in that worker's
                      environment as <span className="font-mono">CONNECTOR_TOKEN</span> and recreate
                      the container — <span className="font-mono">restart</span> will not pick it up,
                      because its environment is fixed at creation. It cannot be retrieved again.
                    </p>
                    <code className="block break-all text-xs font-mono pt-1">{issuedToken.token}</code>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => setIssuedToken(null)}
                    >
                      Done
                    </Button>
                  </div>
                )}
                {(connectors || []).length === 0 && (
                  <p className="text-sm text-muted-foreground">
                    No connectors are registered yet. Provision one on the core together with its
                    credential (see “Connector credentials” in the README), then start that worker
                    container: without a credential a worker cannot register or claim work.
                  </p>
                )}
                {(connectors || []).filter(c => c.name !== "breaches-hibp").map((c: Connector) => (
                  <ConnectorRow
                    key={c.id}
                    conn={c}
                    onStatus={(status) => connectorStatusMut.mutate({ id: c.id, status })}
                    onConfig={(config) => connectorConfigMut.mutate({ id: c.id, config })}
                    onIssueToken={() => connectorTokenMut.mutate({ id: c.id })}
                    onRevokeToken={() => setRevokingConnector(c)}
                    busy={
                      connectorStatusMut.isPending ||
                      connectorConfigMut.isPending ||
                      connectorTokenMut.isPending ||
                      connectorTokenRevokeMut.isPending
                    }
                  />
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Boxes className="w-4 h-4 text-primary" />
                  Modules
                </CardTitle>
                <CardDescription>
                  What kinds of findings this platform can collect. A module declares the
                  fields its connectors submit and how findings are deduplicated, so a new
                  data source is a declaration — not a code change. Disabling one stops new
                  connectors from registering for it.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {(moduleRegistry?.modules || []).length === 0 && (
                  <p className="text-sm text-muted-foreground">
                    No modules are registered. This platform cannot store any findings until
                    at least one module exists.
                  </p>
                )}
                {(moduleRegistry?.modules || []).map((module: RegistryModule) => (
                  <div
                    key={module.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-sm">{module.label}</span>
                        <span className="text-xs font-mono text-muted-foreground">{module.id}</span>
                        {module.builtin && (
                          <Badge variant="outline" className="text-[10px]">built-in</Badge>
                        )}
                      </div>
                      <div className="text-xs text-muted-foreground mt-0.5">
                        Contributes <span className="font-mono">{module.finding_kind}</span> findings
                        {module.storage === "generic"
                          ? ` · ${Object.keys(module.fields).length} declared fields`
                          : " · dedicated storage"}
                        {module.dedup_fields.length > 0
                          ? ` · deduplicated on ${module.dedup_fields.join(", ")}`
                          : ""}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-xs text-muted-foreground">
                        {module.enabled ? "Enabled" : "Disabled"}
                      </span>
                      <Switch
                        checked={module.enabled}
                        onCheckedChange={(value) =>
                          moduleToggleMut.mutate({ id: module.id, enabled: value })
                        }
                        disabled={moduleToggleMut.isPending}
                        aria-label={`Toggle module ${module.label}`}
                      />
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>

            <AlertChannelsCard
              form={form}
              usersBrief={(usersBrief || []) as Array<{ id: string; email: string; role: string }>}
              telegramValidation={telegramValidation}
              setTelegramValidation={setTelegramValidation}
              validateTgPending={validateTgMut.isPending}
              testTgPending={testTgMut.isPending}
              testWebhookPending={testWebhookMut.isPending}
              savePending={saveMut.isPending}
              onValidateTelegram={validateTelegramFromForm}
              onTestTelegram={testTelegramFromForm}
              onTestWebhook={testWebhookFromForm}
            />

            {/* What the channel is allowed to say, and how loudly (WI-13). It sits
                with the channels because it is the same decision seen from the other
                side: who receives a message, and which finding is worth one. */}
            <AlertBudgetPanel policy={alertPolicy} />

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Visual Enrichment (urlscan.io)</CardTitle>
                <CardDescription>
                  Optional API key for submitting unlisted scans of suspected phishing domains from the Phishing page (searching existing public scans works without a key).
                </CardDescription>
              </CardHeader>
              <CardContent>
                <FormField control={form.control} name="urlscan_api_key" render={({ field }) => (
                  <FormItem>
                    <FormLabel>urlscan.io API key</FormLabel>
                    <FormControl>
                      <Input {...field} type="password" autoComplete="off" placeholder="Optional — paste urlscan.io API key" />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )} />
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Clock className="w-4 h-4 text-primary" />
                  Scan schedules
                </CardTitle>
                <CardDescription>
                  Automatic rescan times (UTC). Defaults run on weekdays at night.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-5">
                {(["phishing", "breaches", "dns_security"] as const).map((module) => (
                  <FormField key={module} control={form.control} name={`schedule_${module}_enabled`} render={({ field }) => <FormItem className="flex items-center justify-between"><FormLabel>Enable {module.replace("_", " ")} schedule</FormLabel><FormControl><Switch checked={field.value} onCheckedChange={field.onChange} /></FormControl></FormItem>} />
                ))}
                <ScheduleRow
                  title="Phishing rescan"
                  description="Runs every enabled phishing connector against your monitored assets"
                  control={form.control}
                  daysName="schedule_phishing_days"
                  hourName="schedule_phishing_hour"
                  minuteName="schedule_phishing_minute"
                />
                <ScheduleRow
                  title="Breaches rescan"
                  description="Runs every enabled breach connector against your monitored mailboxes and domains"
                  control={form.control}
                  daysName="schedule_breaches_days"
                  hourName="schedule_breaches_hour"
                  minuteName="schedule_breaches_minute"
                />
                <ScheduleRow
                  title="DNS Security rescan"
                  description="Runs every enabled DNS Security source against your monitored domains"
                  control={form.control}
                  daysName="schedule_dns_security_days"
                  hourName="schedule_dns_security_hour"
                  minuteName="schedule_dns_security_minute"
                />
                <FormField control={form.control} name="schedule_exposure_enabled" render={({ field }) => <FormItem className="flex items-center justify-between"><FormLabel>Enable Exposure schedule</FormLabel><FormControl><Switch checked={field.value} onCheckedChange={field.onChange} /></FormControl></FormItem>} />
                <ScheduleRow title="Exposure rescan" description="Passive inventory; only ready, enabled sources run" control={form.control} daysName="schedule_exposure_days" hourName="schedule_exposure_hour" minuteName="schedule_exposure_minute" />
                <DynamicScheduleRows
                  modules={moduleRegistry?.modules || []}
                  control={form.control}
                  watch={(name: string) => form.watch(name as any)}
                  setValue={(name: string, value: unknown, options: object) => form.setValue(name as any, value as any, options as any)}
                />
              </CardContent>
            </Card>

            <SmtpOutboundCard
              form={form}
              testTo={testTo}
              setTestTo={setTestTo}
              testMailPending={testMailMut.isPending}
              savePending={saveMut.isPending}
              onTestEmail={testEmailFromForm}
            />

            <div className="sticky bottom-6 z-20 pt-6">
              <div className="flex justify-end gap-3 p-3 rounded-xl border border-border bg-card/90 backdrop-blur shadow-lg">
                <Button type="submit" disabled={saveMut.isPending}>
                  <Save className="w-4 h-4 mr-2" />
                  {saveMut.isPending ? "Saving..." : "Save settings"}
                </Button>
              </div>
            </div>
          </form>
        </Form>
      )}
      </div>

      </div>

      <ConfirmDialog
        open={revokingConnector !== null}
        onOpenChange={(open) => {
          if (!open && connectorTokenRevokeMut.isPending) return;
          if (!open) setRevokingConnector(null);
        }}
        variant="destructive"
        title="Revoke this connector's credential?"
        description={
          revokingConnector ? (
            <>
              The credential stops authenticating at once, so{" "}
              <span className="font-semibold">{revokingConnector.name}</span> can no longer claim work.
              The connector and its job history are kept; a new token has to be issued and the worker
              recreated with it before scanning resumes.
            </>
          ) : (
            "The connector loses access until a new token is issued."
          )
        }
        confirmLabel="Revoke credential"
        confirmLoading={connectorTokenRevokeMut.isPending}
        onConfirm={() => {
          if (revokingConnector) connectorTokenRevokeMut.mutate({ id: revokingConnector.id });
        }}
        onCancel={() => setRevokingConnector(null)}
      >
        {connectorTokenRevokeMut.isError && (
          <p role="alert" className="text-sm text-destructive">
            {describeApiError(connectorTokenRevokeMut.error, "The credential could not be revoked.")}
          </p>
        )}
      </ConfirmDialog>
    </div>
  );
}
