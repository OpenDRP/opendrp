import { useState } from "react";
import type { Connector, ConnectorConfigField, SourceAccount } from "@/types/api";
import { TIME_ZONE_HINT, formatDateTimeOrNever } from "@/lib/datetime";
import { humanizeKey } from "@/lib/labels";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";

export function IntelligenceSetupWizard({
  connectors,
  accounts = [],
  selectedId,
  onSelect,
  onIssue,
  onEnable,
  busy,
}: {
  connectors: Connector[];
  accounts?: SourceAccount[];
  selectedId: string;
  onSelect: (id: string) => void;
  onIssue: (id: string) => void;
  onEnable: (id: string) => void;
  busy: boolean;
}) {
  const selected =
    connectors.find((connector) => connector.id === selectedId) || connectors[0];
  const account = accounts.find((item) =>
    item.source_id === selected?.provider &&
    (selected.source_account_id ? item.id === selected.source_account_id : item.name === (selected.quota_group || "default")),
  );
  const inputs = selected?.manifest?.asset_types?.length
    ? selected.manifest.asset_types
    : selected?.readiness?.capabilities;
  const configured = Boolean(selected?.readiness?.credentials_configured);
  const credentialState = selected?.readiness?.credential_state || "unknown";
  const credentialValid = credentialState === "valid";
  const providerError = selected?.readiness?.provider_error;
  const capabilities = selected?.readiness?.capabilities || [];
  const canEnable =
    (credentialValid || credentialState === "unknown") &&
    !providerError &&
    capabilities.length > 0;
  const online = Boolean(
    selected?.last_seen_at &&
      Date.now() - new Date(selected.last_seen_at).getTime() < 120_000,
  );
  return (
    <div className="rounded-lg border border-primary/30 bg-primary/5 p-4 space-y-3">
      <div>
        <h3 className="font-medium text-sm">Opt-in intelligence setup</h3>
        <p className="text-xs text-muted-foreground">
          Sources start disabled. Choose a worker, issue its core token, add it and the
          provider key to your secret store/container environment, then start the optional
          Compose profile. No provider request is sent by setup.
        </p>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <label className="grid gap-1 text-xs">
          Provider worker
          <select
            className="h-9 min-w-64 rounded border bg-background px-2"
            aria-label="Setup provider worker"
            value={selected?.id || ""}
            onChange={(event) => onSelect(event.target.value)}
          >
            {connectors.map((connector) => (
              <option key={connector.id} value={connector.id}>
                {connector.name} · {connector.provider} · {connector.connector_type}
              </option>
            ))}
          </select>
        </label>
        {selected && (
          <>
            {!selected.has_token && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => onIssue(selected.id)}
              >
                Issue worker token
              </Button>
            )}
            <Badge variant="outline">{selected.status}</Badge>
            <Badge variant="outline">
              Provider key:{" "}
              {configured
                ? credentialValid
                  ? "validated"
                  : selected.readiness?.credential_state || "unknown"
                : "not configured"}
            </Badge>
            <Badge variant="outline">Worker: {online ? "online" : "offline"}</Badge>
            {providerError && (
              <Badge variant="destructive">
                Provider API: {providerError.replaceAll("_", " ")}
              </Badge>
            )}
            {selected.status !== "enabled" && configured && canEnable && online && (
              <Button
                type="button"
                size="sm"
                disabled={busy}
                onClick={() => onEnable(selected.id)}
              >
                {credentialValid ? "Enable this source" : "Enable for first validation"}
              </Button>
            )}
          </>
        )}
      </div>
      {selected && (
        <p className="text-xs text-muted-foreground">
          <span className="block mb-1">
            {selected.provider} may receive queries for {inputs?.join(", ").replaceAll("_", " ") || "asset identifiers"}.
            {" "}{account?.policy.approved
              ? `Account limits are ${account.policy.requests_per_minute ?? 10} requests per minute and ${account.policy.daily_budget ?? 100} per day.`
              : "Scans require an approved account budget."}
            {" "}Turn off this worker in the connector list to stop scans.
          </span>
          {providerError
            ? "The provider request failed; correct the provider account, credits, network access, or API key before enabling. The error is a normalized code and contains no provider response text or secret."
            : capabilities.length === 0
              ? "This worker advertises no supported capabilities for its current provider configuration, so it cannot be enabled from this setup."
              : configured && !credentialValid && credentialState === "unknown"
                ? "The provider key is configured but not yet validated. Enable this source to allow its first scan to validate the key; setup itself sends no provider request."
                : "After setting secrets and starting the worker, wait for readiness to report an active heartbeat. You must explicitly enable each source; disabled siblings are unaffected."}{" "}
          The environment values are never entered or stored in this page.
        </p>
      )}
    </div>
  );
}

export function SourceAccountsPanel({
  accounts,
  connectors,
  source,
  setSource,
  name,
  setName,
  credentialRef,
  setCredentialRef,
  onCreate,
  onApprove,
  onSaveKey,
  onClearKey,
  onBind,
  busy,
}: {
  accounts: SourceAccount[];
  connectors: Connector[];
  source: string;
  setSource: (value: string) => void;
  name: string;
  setName: (value: string) => void;
  credentialRef: string;
  setCredentialRef: (value: string) => void;
  onCreate: () => void;
  onApprove: (
    id: string,
    policy: { approved: boolean; requests_per_minute: number; daily_budget: number },
  ) => void;
  onBind: (connectorId: string, accountId: string) => void;
  onSaveKey: (id: string, apiKey: string) => void;
  onClearKey: (id: string) => void;
  busy: boolean;
}) {
  const providers = [
    ...new Set(
      connectors
        .map((connector) => connector.provider)
        .filter((value): value is string => Boolean(value)),
    ),
  ];
  const [budgets, setBudgets] = useState<
    Record<string, { rpm: number; daily: number }>
  >({});
  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  return (
    <div className="rounded-lg border p-4 space-y-3">
      <div>
        <h3 className="text-sm font-medium">Provider accounts and quotas</h3>
        <p className="text-xs text-muted-foreground">
          Workers for one provider account share its approved budgets across modules.
          Creating or assigning an account does not validate credentials or call the
          provider. Approval permits queries about monitored assets. HIBP can receive
          email addresses and domains. Infrastructure providers can receive host,
          IP, certificate and brand queries. Revoke approval to block future requests.
        </p>
      </div>
      <div className="grid gap-2 md:grid-cols-[1fr_1fr_1fr_auto]">
        <label className="grid gap-1 text-xs">
          Provider
          <select
            aria-label="New account provider"
            className="h-9 rounded border bg-background px-2"
            value={source}
            onChange={(event) => setSource(event.target.value)}
          >
            <option value="">Choose provider</option>
            {providers.map((provider) => (
              <option key={provider} value={provider}>
                {provider}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-xs">
          Account label
          <Input
            aria-label="New account name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="default or account-2"
          />
        </label>
        <label className="grid gap-1 text-xs">
          Credential environment-variable name
          <Input
            aria-label="Credential reference"
            value={credentialRef}
            onChange={(event) => setCredentialRef(event.target.value)}
            placeholder="NETLAS_API_KEY_ACCOUNT2"
          />
        </label>
        <Button
          type="button"
          className="self-end"
          size="sm"
          disabled={busy || !source || !name}
          onClick={onCreate}
        >
          Create account
        </Button>
      </div>
      <div className="space-y-2">
        {accounts.map((account) => {
          const limits = budgets[account.id] || {
            rpm: account.policy.requests_per_minute || 10,
            daily: account.policy.daily_budget || 100,
          };
          const peers = connectors.filter(
            (connector) => connector.provider === account.source_id,
          );
          const keyDraft = keyDrafts[account.id] || "";
          return (
            <div key={account.id} className="rounded border p-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-sm">
                    {account.source_id}/{account.name}
                  </span>
                  <span className="ml-2 text-xs text-muted-foreground">
                    {account.credential_ref
                      ? `secret ref: ${account.credential_ref}`
                      : "secret ref not set"}{" "}
                    · {account.policy.approved ? "approved" : "approval required"}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {peers.map((connector) => (
                    <label
                      key={connector.id}
                      className="flex items-center gap-1 text-xs"
                    >
                      <span className="font-mono">{connector.name}</span>
                      <select
                        aria-label={`Account for ${connector.name}`}
                        className="h-8 rounded border bg-background px-1"
                        value={connector.source_account_id || ""}
                        onChange={(event) =>
                          event.target.value &&
                          onBind(connector.id, event.target.value)
                        }
                        disabled={busy}
                      >
                        <option value="">Unassigned</option>
                        {accounts
                          .filter((item) => item.source_id === connector.provider)
                          .map((item) => (
                            <option key={item.id} value={item.id}>
                              {item.name}
                            </option>
                          ))}
                      </select>
                    </label>
                  ))}
                </div>
              </div>
              {account.source_id === "hibp" ? (
                <p className="text-xs text-muted-foreground">Configure the HIBP key on the Docker host.</p>
              ) : (
              <div className="flex flex-wrap items-end gap-2 text-xs">
                <span className="text-muted-foreground">
                  {account.has_api_key
                    ? `API key stored (${account.api_key_hint ?? ""})`
                    : "No API key stored; the environment variable is used"}
                </span>
                <Input
                  type="password"
                  autoComplete="off"
                  aria-label={`${account.name} API key`}
                  value={keyDraft}
                  onChange={(event) =>
                    setKeyDrafts((current) => ({
                      ...current,
                      [account.id]: event.target.value,
                    }))
                  }
                  placeholder="Paste a new key"
                  className="h-8 w-56"
                />
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={busy || !keyDraft.trim()}
                  onClick={() => {
                    onSaveKey(account.id, keyDraft.trim());
                    setKeyDrafts((current) => ({ ...current, [account.id]: "" }));
                  }}
                >
                  Save key
                </Button>
                {account.has_api_key && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() => onClearKey(account.id)}
                  >
                    Remove key
                  </Button>
                )}
              </div>
              )}
              <div className="flex flex-wrap items-end gap-2 text-xs">
                <label className="grid gap-1">
                  Requests/minute
                  <Input
                    type="number"
                    min={1}
                    max={600}
                    aria-label={`${account.name} requests per minute`}
                    value={limits.rpm}
                    onChange={(event) =>
                      setBudgets((current) => ({
                        ...current,
                        [account.id]: { ...limits, rpm: Number(event.target.value) },
                      }))
                    }
                    className="h-8 w-28"
                  />
                </label>
                <label className="grid gap-1">
                  Daily requests
                  <Input
                    type="number"
                    min={1}
                    max={100000}
                    aria-label={`${account.name} daily requests`}
                    value={limits.daily}
                    onChange={(event) =>
                      setBudgets((current) => ({
                        ...current,
                        [account.id]: { ...limits, daily: Number(event.target.value) },
                      }))
                    }
                    className="h-8 w-28"
                  />
                </label>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() =>
                    onApprove(account.id, {
                      approved: true,
                      requests_per_minute: limits.rpm,
                      daily_budget: limits.daily,
                    })
                  }
                >
                  {account.policy.approved ? "Update approved quota" : "Approve quota"}
                </Button>
                {account.policy.approved && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() => onApprove(account.id, {
                      approved: false,
                      requests_per_minute: account.policy.requests_per_minute || limits.rpm,
                      daily_budget: account.policy.daily_budget || limits.daily,
                    })}
                  >
                    Revoke approval
                  </Button>
                )}
              </div>
            </div>
          );
        })}
      </div>
      {accounts.length === 0 && (
        <p className="text-xs text-muted-foreground">
          No provider accounts configured yet. New accounts remain unapproved until an
          administrator sets conservative quotas.
        </p>
      )}
    </div>
  );
}

function connectorFieldLabel(key: string, field: ConnectorConfigField): string {
  return field.label || humanizeKey(key);
}

export function ConnectorRow({
  conn,
  onStatus,
  onConfig,
  onIssueToken,
  onRevokeToken,
  busy,
}: {
  conn: Connector;
  onStatus: (status: "enabled" | "disabled") => void;
  onConfig: (config: Record<string, unknown>) => void;
  onIssueToken: () => void;
  onRevokeToken: () => void;
  busy: boolean;
}) {
  const storedConfig: Record<string, unknown> = conn.config || {};
  const schema = conn.manifest?.config_schema || {};
  const declaredFields = Object.entries(schema);
  const seen = conn.last_seen_at ? formatDateTimeOrNever(conn.last_seen_at) : "never";
  const online =
    conn.last_seen_at &&
    Date.now() - new Date(conn.last_seen_at).getTime() < 120_000;

  const toggleCap = (key: string, value: boolean) => {
    onConfig({ ...storedConfig, [key]: value });
  };

  return (
    <div className="rounded-lg border p-4 space-y-3">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-medium text-sm font-mono">{conn.name}</span>
            <Badge variant="outline" className="text-[10px]">
              {conn.connector_type}
            </Badge>
            <span
              className={`inline-block w-2 h-2 rounded-full ${
                online ? "bg-emerald-500" : "bg-zinc-400"
              }`}
              title={online ? "Online" : "Offline"}
            />
          </div>
          <div
            className="text-xs text-muted-foreground mt-0.5"
            title={`Version reported by the OpenDRP connector SDK during registration; this is not the provider API version. ${TIME_ZONE_HINT}.`}
          >
            SDK {conn.api_version ? `v${conn.api_version}` : "version not reported"} ·
            last seen: {seen}
            {conn.last_error
              ? ` · last error: ${String(conn.last_error).slice(0, 160)}`
              : ""}
          </div>
          {conn.provider && (
            <div className="text-xs text-muted-foreground mt-1">
              Provider credentials:{" "}
              {conn.readiness?.credentials_configured
                ? conn.readiness.credential_state
                : "unconfigured"}{" "}
              · capabilities: {conn.readiness?.capabilities.join(", ") || "unknown"} ·
              quota account: {conn.quota_group || "unprovisioned"} · billing credits:
              unknown · last success:{" "}
              {conn.last_success_at
                ? formatDateTimeOrNever(conn.last_success_at)
                : "never"}
            </div>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <span className="text-xs text-muted-foreground">
            {conn.status === "enabled" ? "Enabled" : "Disabled"}
          </span>
          <Switch
            checked={conn.status === "enabled"}
            onCheckedChange={(v) => onStatus(v ? "enabled" : "disabled")}
            disabled={busy}
            aria-label={`Toggle ${conn.name}`}
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t text-xs">
        <span className="text-muted-foreground">
          {conn.has_token ? (
            <>
              Credential <span className="font-mono">{conn.token_prefix}…</span> ·{" "}
              {conn.token_last_used_at
                ? `last used ${formatDateTimeOrNever(conn.token_last_used_at)}`
                : "not used yet"}
            </>
          ) : (
            "No credential: this connector cannot authenticate or claim work yet."
          )}
        </span>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={onIssueToken}
            disabled={busy}
          >
            {conn.has_token ? "Rotate credential" : "Issue credential"}
          </Button>
          {conn.has_token && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={onRevokeToken}
              disabled={busy}
            >
              Revoke
            </Button>
          )}
        </div>
      </div>

      {declaredFields.length > 0 && conn.status === "enabled" && (
        <div className="flex flex-wrap gap-4 pt-1 border-t">
          {declaredFields.map(([key, field]) => {
            const stored = storedConfig[key];
            if (field.type === "bool") {
              const checked =
                typeof stored === "boolean" ? stored : field.default !== false;
              return (
                <label
                  key={key}
                  className="flex items-center gap-2 text-xs cursor-pointer mt-2"
                >
                  <input
                    type="checkbox"
                    className="accent-[hsl(var(--primary))]"
                    checked={checked}
                    disabled={busy}
                    onChange={(e) => toggleCap(key, e.target.checked)}
                  />
                  {connectorFieldLabel(key, field)}
                </label>
              );
            }
            return (
              <label key={key} className="flex flex-col gap-1 text-xs mt-2">
                {connectorFieldLabel(key, field)}
                <Input
                  type={field.type === "str" ? "text" : "number"}
                  className="h-8 w-40"
                  defaultValue={
                    stored === undefined || stored === null
                      ? String(field.default ?? "")
                      : String(stored)
                  }
                  disabled={busy}
                  aria-label={connectorFieldLabel(key, field)}
                  onBlur={(e) => {
                    const next = e.target.value;
                    if (String(stored ?? "") === next) return;
                    onConfig({ ...storedConfig, [key]: next });
                  }}
                />
              </label>
            );
          })}
        </div>
      )}
    </div>
  );
}
