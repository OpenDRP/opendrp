import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "@/lib/api";
import type { AddonStatus, OptionalPackage } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

const labels: Record<AddonStatus["state"], string> = {
  not_installed: "Not installed", unconfigured: "Setup required", disabled: "Disabled",
  running: "Running", offline: "Connection lost", degraded: "Degraded", blocked: "Access blocked",
};

export function AddonPanel({ manage = false }: { manage?: boolean }) {
  const client = useQueryClient();
  const queryKey = ["connectors", "addons"];
  const { data, isError } = useQuery({
    queryKey, queryFn: () => endpoints.addonStatus(), refetchInterval: 30000, retry: false,
  });
  const consent = useMutation({
    mutationFn: ({ id, allow }: { id: string; allow: boolean }) => endpoints.addonConsent(id, allow),
    onSettled: () => client.invalidateQueries({ queryKey }),
  });
  if (isError) return <p role="status">Package status unavailable. Current coverage is unknown.</p>;
  if (!data) return <p role="status">Checking package status…</p>;
  const r = data.record;
  const attention = ["offline", "blocked", "degraded"].includes(data.state);
  const results: Record<string, string> = {
    no_data: "No scan data", zero_matches: "No matches", matches: "Matches found",
    completed: "Completed without a match count", partial: "Partial results", error: "Scan failed",
  };
  return (
    <section aria-label="Have I Been Pwned" className="space-y-3 rounded-lg border bg-card p-4 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <a className="font-semibold hover:underline" href="https://haveibeenpwned.com/" target="_blank" rel="noreferrer">Have I Been Pwned</a>
        <Badge variant={attention ? "destructive" : "secondary"}>{labels[data.state]}</Badge>
        <span className="text-xs text-muted-foreground">
          {r.access} · {r.commercial}
          {data.state !== "not_installed" && data.fingerprint && ` · Installed v${r.version}`}
        </span>
      </div>
      <div className="grid gap-1 sm:grid-cols-2">
        <p>{data.coverage.length ? "Active coverage · " + data.coverage.join(", ") : "No active HIBP coverage"}</p>
        <p>Last scan · {results[data.last_result] ?? data.last_result}</p>
      </div>
      {data.reason && <p className="text-muted-foreground">{data.reason}</p>}
      {data.retained && <p>History and local settings were retained. The host may still hold a provider key.</p>}
      {manage && (
        <>
          <p>{r.plan}</p>
          <p className="text-muted-foreground">{r.data.join(", ")} → {r.recipients.join(", ")}</p>
          <details>
            <summary className="cursor-pointer font-medium">Terms and data handling</summary>
            <dl className="mt-3 grid gap-2 text-xs sm:grid-cols-[9rem_1fr]">
              {Object.entries({
                Function: r.function, API: r.api, Review: r.reviewed + " – " + r.expires,
                Scope: r.basis, Limits: r.rate, Retention: r.storage, Display: r.display,
                Attribution: r.attribution, Image: r.image_digest ?? "Awaiting verified release",
              }).map(([k, v]) => <div key={k} className="contents"><dt className="font-medium">{k}</dt><dd className="break-words [overflow-wrap:anywhere]">{v}</dd></div>)}
            </dl>
            <a href={r.terms} target="_blank" rel="noreferrer" className="mt-2 inline-block underline">Provider terms</a>
          </details>
          {data.can_consent && data.fingerprint && (
            <div className="space-y-2">
              <p>Consent covers the listed data and this release only. The provider subscription and key require separate verification.</p>
              <Button type="button" size="sm" variant="outline" disabled={consent.isPending}
                onClick={() => consent.mutate({id: data.fingerprint!, allow: !data.approved})}>
                {data.approved ? "Withdraw transfer consent" : "Allow listed data transfer"}
              </Button>
            </div>
          )}
          {consent.isError && <p role="alert">Consent was not changed. Review the current package and retry.</p>}
          {data.can_activate && <code className="block break-all">python setup.py connectors activate hibp</code>}
          {data.state === "not_installed" && <p>On the Docker host, run <code>python setup.py connectors list</code> to review the package before installation.</p>}
          {["running", "blocked", "degraded", "offline"].includes(data.state) &&
            <p>Stop processing before changing approvals. <code>python setup.py connectors disable hibp</code></p>}
        </>
      )}
    </section>
  );
}

export function PackageCatalog({ rows, failed }: { rows?: OptionalPackage[]; failed: boolean }) {
  if (failed) return <p role="status">Optional package catalog unavailable. Coverage is unknown.</p>;
  if (!rows) return <p role="status">Loading optional packages…</p>;
  return (
    <section aria-label="Optional packages" className="divide-y rounded-lg border px-4 text-sm">
      <h3 className="py-3 font-semibold">Optional packages</h3>
      {rows.map(({ package: slug, record, state, functions, plans, coverage, reason, last_result }) => (
        <details key={slug} className="py-2">
          <summary className="cursor-pointer">
            <span className="mr-2 font-medium">{record.api}</span>
            <Badge variant="secondary">{labels[state as AddonStatus["state"]] ?? state}</Badge>
            <span className="ml-2 text-xs text-muted-foreground">{functions.join(", ")}</span>
          </summary>
          <div className="mt-2 space-y-1 break-words">
            <p>{reason || record.basis}</p>
            <p>{coverage.length ? "Active coverage · " + coverage.join(", ") : "No active coverage"}</p>
            <p>Last scan · {last_result === "no_data" ? "No scan data" : last_result.replaceAll("_", " ")}</p>
            <p>{record.plan} · {record.commercial} · {record.rate}</p>
            {plans.map(plan => <p key={plan.plan}>{plan.plan} · {plan.commercial}</p>)}
            <p>{record.storage} · {record.display}</p>
            <a className="underline" href={record.terms} target="_blank" rel="noreferrer">Provider terms</a>
          </div>
        </details>
      ))}
    </section>
  );
}
