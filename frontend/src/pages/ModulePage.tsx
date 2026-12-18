import { useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Boxes, ExternalLink, RefreshCw, ShieldCheck } from "lucide-react";

import { PaginatedDataTable, type DataTableColumn } from "@/components/DataTable";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorState } from "@/components/ui/error-state";
import { Skeleton } from "@/components/ui/skeleton";
import { useToast } from "@/components/ui/use-toast";
import { useModules } from "@/hooks/useModules";
import { api, describeApiError } from "@/lib/api";
import { TIME_ZONE_HINT, formatDateTime } from "@/lib/datetime";
import { updateFindingStatus } from "@/lib/findings";
import { fetchModuleFindings } from "@/lib/modules";
import { useIsAnalystPlus, useShowcase } from "@/store/auth";
import type { FindingStatus, ModuleFinding, RegistryModule } from "@/types/api";

/** Triage states, in the order an analyst works through them. */
const STATUSES: FindingStatus[] = ["active", "investigating", "resolved"];

const STATUS_LABELS: Record<FindingStatus, string> = {
  active: "Active",
  investigating: "Investigating",
  resolved: "Resolved",
};

const STATUS_VARIANTS: Record<FindingStatus, "default" | "secondary" | "outline"> = {
  active: "default",
  investigating: "secondary",
  resolved: "outline",
};

const BRAND_PLATFORMS: ReadonlyArray<{ id: string; label: string }> = [
  { id: "all", label: "All platforms" },
  { id: "apple_appstore", label: "Apple App Store" },
  { id: "google_play", label: "Google Play" },
  { id: "samsung_store", label: "Samsung Store" },
  { id: "youtube", label: "YouTube" },
  { id: "instagram", label: "Instagram" },
  { id: "facebook", label: "Facebook" },
  { id: "meta_ads", label: "Meta Ads" },
  { id: "tiktok", label: "TikTok" },
];

const APP_STORE_PLATFORMS = new Set(["apple_appstore", "google_play", "samsung_store"]);

function isSafeHttpUrl(value: unknown): value is string {
  return typeof value === "string" && /^https?:\/\//i.test(value.trim());
}

/** How a declared field's value is shown in the table. */
function renderValue(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (Array.isArray(value)) return value.join(", ") || "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  return String(value);
}

function fieldLabel(module: RegistryModule, name: string): string {
  return module.fields[name]?.label || name.replace(/_/g, " ");
}

/**
 * Columns come from the module's own declaration.
 *
 * Nothing here names a module or a field: the title column is the module's
 * ``title_field``, then its declared fields in declaration order, then the
 * platform-provided context. A module declared five minutes ago renders
 * correctly, which is what the registry exists for.
 */
function columnsFor(
  module: RegistryModule,
  rows: ModuleFinding[],
  onStatusChange?: (row: ModuleFinding, status: FindingStatus) => void,
  onAllowlistBrand?: (row: ModuleFinding) => void
): DataTableColumn<ModuleFinding>[] {
  const declared = Object.keys(module.fields);
  const titleField = module.title_field || module.dedup_fields[0] || "";
  const extra = declared.filter((name) => name !== titleField);
  // ``attributes`` is the source's own payload: show it collapsed as one column
  // rather than inventing a column per unknown key.
  const columns: DataTableColumn<ModuleFinding>[] = [
    {
      key: "title",
      title: titleField ? fieldLabel(module, titleField) : "Finding",
      minWidth: 220,
      render: (row) => (
        <span className="font-medium break-all">
          {row.payload[titleField] !== undefined
            ? renderValue(row.payload[titleField])
            : row.title}
        </span>
      ),
    },
    ...extra.map<DataTableColumn<ModuleFinding>>((name) => ({
      key: name,
      title: fieldLabel(module, name),
      minWidth: 140,
      render: (row) => {
        const val = row.payload[name];
        if (row.connector_name === "demo" && (name === "url" || name.endsWith("_url"))) {
          return <span className="break-all">{String(val || "—")}</span>;
        }
        if ((name === "url" || name === "report_url" || name === "html_url" || name === "reference_url") && isSafeHttpUrl(val)) {
          return (
            <a
              href={val.trim()}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-primary underline break-all"
            >
              {name === "report_url" ? "Report abuse" : val.trim()}
              <ExternalLink className="w-3 h-3 shrink-0" />
            </a>
          );
        }
        return <span className="break-all">{renderValue(val)}</span>;
      },
    })),
  ];
  if (rows.some((row) => row.payload.attributes && Object.keys(row.payload.attributes).length)) {
    columns.push({
      key: "attributes",
      title: "Source attributes",
      minWidth: 180,
      render: (row) => {
        const attributes = (row.payload.attributes || {}) as Record<string, unknown>;
        const entries = Object.entries(attributes);
        if (entries.length === 0) return <span className="text-muted-foreground">—</span>;
        return (
          <span className="text-xs text-muted-foreground break-all">
            {entries.map(([key, value]) => `${key}: ${renderValue(value)}`).join(" · ")}
          </span>
        );
      },
    });
  }
  columns.push(
    {
      key: "status",
      title: "Status",
      width: 150,
      render: (row) => {
        if (!onStatusChange) {
          return (
            <Badge variant={STATUS_VARIANTS[row.status] ?? "outline"}>
              {STATUS_LABELS[row.status] ?? row.status}
            </Badge>
          );
        }
        return (
          <select
            aria-label={`Triage status for ${row.title}`}
            className="h-8 w-full rounded-md border border-input bg-background px-2 text-sm"
            value={row.status}
            onChange={(event) => onStatusChange(row, event.target.value as FindingStatus)}
          >
            {STATUSES.map((status) => (
              <option key={status} value={status}>
                {STATUS_LABELS[status]}
              </option>
            ))}
          </select>
        );
      },
    },
    {
      key: "matched_asset",
      title: "Matched asset",
      minWidth: 140,
      render: (row) => <span className="break-all">{row.matched_asset || "—"}</span>,
    },
    {
      key: "connector_name",
      title: "Source",
      minWidth: 120,
      render: (row) => <span className="font-mono text-xs">{row.connector_name === "demo" ? "Demo" : row.connector_name}</span>,
    },
    {
      key: "created_at",
      title: "Detected (UTC)",
      width: 180,
      render: (row) => <span className="text-xs">{formatDateTime(row.created_at)}</span>,
    },
  );
  if (module.id === "brand_abuse" && onAllowlistBrand) {
    columns.push({
      key: "brand_actions",
      title: "Allowlist",
      width: 130,
      render: (row) => (
        <Button
          size="sm"
          variant="outline"
          onClick={() => onAllowlistBrand(row)}
          title="Add this official app ID or handle to brand_abuse suppression rules"
        >
          <ShieldCheck className="w-3.5 h-3.5 mr-1" />
          Allowlist
        </Button>
      ),
    });
  }
  return columns;
}

export default function ModulePage() {
  const { moduleId = "" } = useParams();
  return <ModuleView key={moduleId} moduleId={moduleId} />;
}

function ModuleView({ moduleId }: { moduleId: string }) {
  const showcase = useShowcase();
  const [sampleFilter, setSampleFilter] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  // The entire synthetic collection fits in a single API response.
  const requestPage = showcase ? 1 : page;
  const requestSize = showcase ? 50 : pageSize;
  const [platformFilter, setPlatformFilter] = useState<string>("all");

  const {
    data: registry,
    isLoading: registryLoading,
    isError: registryError,
    refetch: refetchRegistry,
  } = useModules();

  const module = registry?.modules.find((item) => item.id === moduleId);

  const {
    data: findings,
    isLoading: findingsLoading,
    isFetching,
    isError: findingsError,
    refetch: refetchFindings,
  } = useQuery({
    queryKey: ["module-findings", moduleId, requestPage, requestSize],
    queryFn: () => fetchModuleFindings(moduleId, requestPage, requestSize),
    enabled: Boolean(module) && module?.storage === "generic",
    refetchInterval: 30_000,
  });

  const canTriage = useIsAnalystPlus();
  const qc = useQueryClient();
  const { toast } = useToast();

  const triageMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: FindingStatus }) =>
      updateFindingStatus(id, status),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["module-findings", moduleId] });
    },
    onError: (e: any) =>
      toast({
        variant: "destructive",
        title: "Could not change the status",
        description: describeApiError(e),
      }),
  });

  const allowlistBrandMut = useMutation({
    mutationFn: async (row: ModuleFinding) => {
      const platform = String(row.payload.platform || "").toLowerCase();
      const pattern = String(row.payload.handle_or_app_id || row.payload.external_id || "").trim();
      const matchType = APP_STORE_PLATFORMS.has(platform) ? "official_app_id" : "official_handle";
      await api.post("/suppressions", {
        scope: "brand_abuse",
        match_type: matchType,
        pattern,
        reason: `Official ${platform || "brand"} asset allowlisted from Brand Protection`,
        is_active: true,
        apply_retroactive: false,
      });
      await updateFindingStatus(row.id, "resolved");
    },
    onSuccess: () => {
      toast({
        title: "Added to Brand Protection allowlist",
        description: "Future scans will suppress this official app or account.",
      });
      qc.invalidateQueries({ queryKey: ["module-findings", moduleId] });
    },
    onError: (e: any) =>
      toast({
        variant: "destructive",
        title: "Could not add allowlist rule",
        description: describeApiError(e),
      }),
  });

  const allRows = findings?.items || [];
  const rows = useMemo(() => {
    const filtered = showcase && sampleFilter
      ? allRows.filter(row => row.title.toLowerCase().includes(sampleFilter.toLowerCase()))
      : allRows;
    if (module?.id !== "brand_abuse" || platformFilter === "all") return filtered;
    return filtered.filter(
      (row) => String(row.payload.platform || "").toLowerCase() === platformFilter
    );
  }, [allRows, module?.id, platformFilter, showcase, sampleFilter]);

  const columns = useMemo(
    () =>
      module
        ? columnsFor(
            module,
            rows,
            // Triage is a write an analyst owns; a viewer sees the state as a badge.
            canTriage
              ? (row, status) => triageMut.mutate({ id: row.id, status })
              : undefined,
            canTriage && module.id === "brand_abuse"
              ? (row) => allowlistBrandMut.mutate(row)
              : undefined
          )
        : [],
    // Recomputing when the page changes keeps the conditional "source
    // attributes" column in step with the rows actually on screen.
    [module, rows, canTriage, triageMut, allowlistBrandMut],
  );

  if (registryLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-64 rounded-lg" />
        <Skeleton className="h-[420px] w-full rounded-xl" />
      </div>
    );
  }

  if (registryError) {
    return (
      <ErrorState
        title="Module registry could not be loaded"
        description="The platform could not list its registered modules, so this page cannot know which columns to show."
        onRetry={() => refetchRegistry()}
      />
    );
  }

  if (!module) {
    return (
      <ErrorState
        title={`No module called “${moduleId}”`}
        description="This page renders whatever the platform declares, so it only exists for a registered module. Declare it under Settings → Modules, then reload."
        onRetry={() => refetchRegistry()}
      />
    );
  }

  if (module.storage === "table") {
    // Built-in modules own a page with their own enrichment and actions.
    return (
      <Card>
        <CardHeader>
          <CardTitle className="text-base flex items-center gap-2">
            <Boxes className="w-4 h-4 text-primary" />
            {module.label}
          </CardTitle>
          <CardDescription>
            This module stores its findings in a dedicated table and has its own page.
          </CardDescription>
        </CardHeader>
        <CardContent className="text-sm text-muted-foreground">
          Open the{" "}
          <Link className="underline" to={`/${module.id}`}>
            {module.label}
          </Link>{" "}
          page instead.
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            {module.label}
            {!module.enabled && (
              <Badge variant="outline" className="text-[10px]">
                disabled
              </Badge>
            )}
          </h1>
          <p className="text-muted-foreground text-sm mt-1">
            {module.description ||
              `Findings collected by the platform's ${module.label} connectors.`}
          </p>
          <p className="text-xs text-muted-foreground mt-1">
            Module <span className="font-mono">{module.id}</span> · deduplicated on{" "}
            {module.dedup_fields.map((name) => fieldLabel(module, name)).join(", ")} · {TIME_ZONE_HINT}
          </p>
        </div>
        <Button variant="outline" onClick={() => refetchFindings()} disabled={isFetching}>
          <RefreshCw className={`w-4 h-4 mr-2 ${isFetching ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>

      {module.id === "brand_abuse" && (
        <div className="flex flex-wrap gap-2" role="group" aria-label="Filter by platform">
          {BRAND_PLATFORMS.map((plat) => (
            <Button
              key={plat.id}
              type="button"
              size="sm"
              variant={platformFilter === plat.id ? "default" : "outline"}
              onClick={() => { setPlatformFilter(plat.id); setPage(1); }}
            >
              {plat.label}
            </Button>
          ))}
        </div>
      )}

      {showcase && (
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <p>Synthetic examples only. No external source is connected.</p>
          <input aria-label="Filter examples by title" placeholder="Filter examples by title"
            className="rounded-md border bg-background px-3 py-2" value={sampleFilter}
            onChange={e => { setSampleFilter(e.target.value); setPage(1); }} />
          <Button variant="outline" onClick={() => { setSampleFilter(""); setPlatformFilter("all"); setPage(1); }}>Reset filters</Button>
        </div>
      )}

      <PaginatedDataTable<ModuleFinding>
        compactKeys={["title", "status", "brand_actions"]}
        ariaLabel={`${module.label} findings`}
        storageKey={`module-${module.id}-columns`}
        columns={columns}
        rows={showcase ? rows.slice((page - 1) * pageSize, page * pageSize) : rows}
        total={showcase ? rows.length : findings?.total || 0}
        page={page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={(size: number) => {
          setPageSize(size);
          setPage(1);
        }}
        loading={findingsLoading}
        isRefreshing={isFetching && !findingsLoading}
        isError={findingsError}
        errorDescription="These findings could not be loaded, which is not the same as there being none."
        onRetry={() => refetchFindings()}
        emptyText={showcase ? "No examples match. Reset filters to see all examples." : `No ${module.label.toLowerCase()} findings yet. Findings appear here as soon as a connector for this module reports them.`}
      />
    </div>
  );
}
