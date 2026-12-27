import { useAccess } from "@/components/Access/AccessContext";
import { RestrictedReports } from "@/components/Access/RestrictedReports";
import { useEffect, useRef, useState } from "react";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, FileBarChart, Play, Download, Trash2, Clock, CheckCircle, XCircle, Loader2, Info } from "lucide-react";
import { describeApiError, endpoints } from "@/lib/api";
import { useAuthStore, useIsAdmin, useIsAuthenticated } from "@/store/auth";
import { formatNumber } from "@/lib/utils";
import { useModuleJobTypes } from "@/hooks/useModuleJobTypes";
import { JobsTable } from "@/components/JobsTable";
import { TIME_ZONE_HINT, formatDateTime } from "@/lib/datetime";
import type { Job, Paginated, Report, ReportSection, ReportStatus } from "@/types/api";
import { ExecutiveReportForm } from "./reports/ExecutiveReportForm";
import { ReportBrandingCard } from "./reports/ReportBrandingCard";
import { reportActionError, reportErrorMessage } from "./reports/reportErrors";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ConfirmDialog } from "@/components/ui/confirm-dialog";
import { PaginatedDataTable, type DataTableColumn } from "@/components/DataTable";
import { toast } from "@/components/ui/use-toast";

const statusIcon: Record<ReportStatus, any> = {
  pending: Clock,
  generating: Loader2,
  completed: CheckCircle,
  failed: XCircle,
};

const statusTone: Record<ReportStatus, string> = {
  pending: "bg-yellow-500/15 text-yellow-500 border-yellow-500/30",
  generating: "bg-blue-500/15 text-blue-500 border-blue-500/30",
  completed: "bg-green-500/15 text-green-500 border-green-500/30",
  failed: "bg-red-500/15 text-red-500 border-red-500/30",
};

export default function ReportsPage() {
  const access = useAccess();
  const [archive, setArchive] = useState<"shared" | "restricted">("shared");
  const canSeeRestricted = access.kind === "ready" && access.profile.administrator && access.profile.mode === "legacy";
  if (canSeeRestricted) return <div className="space-y-4"><div className="flex gap-2 flex-wrap"><Button aria-pressed={archive === "shared"} variant={archive === "shared" ? "default" : "outline"} onClick={() => setArchive("shared")}>Shared archive</Button><Button aria-pressed={archive === "restricted"} variant={archive === "restricted" ? "default" : "outline"} onClick={() => setArchive("restricted")}>Restricted archive</Button></div>{archive === "restricted" ? <RestrictedReports client={access.client} profile={access.profile} /> : <SharedReports />}</div>;
  return <SharedReports />;
}

function SharedReports() {
  const user = useAuthStore((state) => state.user);
  const authenticated = useIsAuthenticated();
  const scope = authenticated && user ? `${user.id}:${user.role}:${!!user.is_demo_guest}:${!!user.is_showcase}` : "signed-out";
  return <ReportsPanel key={scope} scope={scope} />;
}

function ReportsPanel({ scope }: { scope: string }) {
  const user = useAuthStore((state) => state.user);
  const authenticated = useIsAuthenticated();
  const isAdmin = useIsAdmin();
  const qc = useQueryClient();
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);
  const capabilities = useQuery({
    queryKey: ["report-capabilities", scope], queryFn: endpoints.getReportCapabilities,
    enabled: authenticated, gcTime: 0, staleTime: 0, retry: false,
    refetchOnMount: "always", refetchOnWindowFocus: true, refetchInterval: 30_000,
  });
  const known = capabilities.isFetchedAfterMount && !capabilities.isError;
  // Keep the standard report action usable during a capability lookup failure.
  // The API still enforces every standard admission and account restriction.
  const canGenerate = authenticated && user?.is_active === true && !user.is_demo_guest &&
    (capabilities.isError || (known && capabilities.data?.can_generate_standard === true));
  const canExecutive = canGenerate && known && capabilities.data?.can_generate_executive === true;
  const canBrand = canExecutive && isAdmin && capabilities.data?.can_manage_branding === true;
  const [executiveOpen, setExecutiveOpen] = useState(false);
  const [brandingOpen, setBrandingOpen] = useState(false);
  const [executiveError, setExecutiveError] = useState("");
  const refreshCapabilities = () => { void capabilities.refetch(); };
  useEffect(() => { if (!canExecutive) setExecutiveOpen(false); }, [canExecutive]);
  useEffect(() => { if (!canBrand) setBrandingOpen(false); }, [canBrand]);
  // Core-owned job type; the registry contributes nothing for this module, so
  // the built-in default is what the history shows.
  const moduleJobTypes = useModuleJobTypes("reports");

  const [page, setPage] = useState(1);
  const [size, setSize] = useState(50);

  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deletingReport, setDeletingReport] = useState<Report | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [generationJobIds, setGenerationJobIds] = useState<string[]>([]);

  const generationJobs = useQueries({
    queries: generationJobIds.map((jobId) => ({
      queryKey: ["report-generation-job", jobId, scope],
      queryFn: () => endpoints.getJob(jobId),
      refetchInterval: 3000,
    })),
  });

  useEffect(() => {
    const completed = generationJobs
      .map((query, index) => ({ jobId: generationJobIds[index], job: query.data }))
      .filter((item): item is { jobId: string; job: Job } => Boolean(item.job && ["success", "partial", "error", "cancelled", "skipped"].includes(item.job.status)));
    if (!completed.length) return;

    const completedIds = new Set(completed.map(({ jobId }) => jobId));
    setGenerationJobIds((current) => current.filter((jobId) => !completedIds.has(jobId)));
    for (const { job } of completed) {
      void qc.refetchQueries({ queryKey: ["reports"] });
      void qc.invalidateQueries({ queryKey: ["jobs"] });
      if (job.status === "success" || job.status === "partial") {
        toast({ title: "Report is ready" });
      } else {
        toast({ variant: "destructive", title: "Report generation failed", description: reportErrorMessage(job.error_message) || job.error_message || "The report job ended without a PDF." });
      }
    }
  }, [generationJobs, generationJobIds, qc]);

  const { data, isLoading, isPlaceholderData, isError, refetch, isFetching } = useQuery<Paginated<Report>>({
    queryKey: ["reports", page, size, scope],
    queryFn: () => endpoints.listReports({ page, size }),
    staleTime: 2_000,
    placeholderData: { items: [], total: 0, page: 1, size: 50, pages: 0 },
    refetchInterval: (q) => {
      const state = q.state.data;
      return generationJobIds.length > 0 || (state && state.items.some((r) => r.status === "generating" || r.status === "pending")) ? 3000 : false;
    },
  });

  const genMut = useMutation({
    mutationFn: (sections: ReportSection[] | undefined) => sections === undefined
      ? endpoints.generateReport() : endpoints.generateExecutiveReport(sections),
    onSuccess: (r) => {
      if (!active.current) return;
      setExecutiveOpen(false);
      setExecutiveError("");
      qc.invalidateQueries({ queryKey: ["reports"] });
      if (r.job_id) setGenerationJobIds((current) => current.includes(r.job_id) ? current : [...current, r.job_id]);
      toast({ title: "Report queued", description: `ID ${r.report_id.slice(0, 8)} · status will update automatically` });
    },
    onError: (e: any, sections) => {
      if (!active.current) return;
      const description = sections === undefined ? describeApiError(e) : reportActionError(e);
      if (sections !== undefined) {
        setExecutiveError(description);
        refreshCapabilities();
      }
      toast({
        variant: "destructive",
        title: e?.response?.status === 429 ? "Rate limit reached" : "Failed to start report",
        description,
      });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => endpoints.deleteReport(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["reports"] });
      setDeleteOpen(false);
      setDeletingReport(null);
      toast({ title: "Report deleted" });
    },
    onError: (e: any) => toast({ variant: "destructive", title: "Delete failed", description: describeApiError(e) }),
  });

  async function downloadReport(id: string, reportName?: string) {
    setDownloadingId(id);
    try {
      const blob = await endpoints.downloadReportBlob(id);
      if (!active.current) return;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      // Prefer the operator-facing report name; fall back to the id suffix.
      const safeName = (reportName || `opendrp-report-${id.slice(0, 8)}`)
        .replace(/[^\w.-]+/g, "_")
        .replace(/_+/g, "_");
      a.download = safeName.toLowerCase().endsWith(".pdf") ? safeName : `${safeName}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      // Give the browser time to consume the object URL after the synthetic
      // anchor click; revoking synchronously can cancel downloads in some engines.
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast({ title: "Download started" });
    } catch (e: any) {
      toast({
        variant: "destructive",
        title: "Download failed",
        description: describeApiError(e),
      });
    } finally {
      setDownloadingId(null);
    }
  }

  const columns: DataTableColumn<Report>[] = [
    {
      key: "report_name",
      title: "Name",
      width: 320,
      minWidth: 220,
      render: (r) => (
        <div className="flex items-center gap-2.5">
          <div className="w-9 h-9 rounded-lg bg-primary/10 flex items-center justify-center shrink-0">
            <FileBarChart className="w-4 h-4 text-primary" />
          </div>
          <div>
            <div className="font-medium text-sm">{r.report_name}</div>
            <div className="text-xs text-muted-foreground">{r.template === "executive_v1" ? "Executive Risk Brief" : "Standard PDF"}</div>
            <div className="text-[11px] text-muted-foreground font-mono">{r.id.slice(0, 12)}…</div>
            {r.is_truncated && (
              <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-amber-600 dark:text-amber-400" title={`Report sections are limited to ${r.truncation_metadata?.limit ?? "the configured row limit"} rows`}>
                <Info className="h-3 w-3" aria-hidden="true" />
                <span>Truncated</span>
              </div>
            )}
          </div>
        </div>
      ),
    },
    {
      key: "created_by",
      title: "Created by",
      width: 200,
      minWidth: 160,
      render: (r) => r.created_by_email ? (
        <span className="text-sm text-muted-foreground">{r.created_by_email}</span>
      ) : (
        <span className="text-xs font-semibold tracking-wide text-muted-foreground">SYSTEM</span>
      ),
    },
    {
      key: "created_at",
      title: "Created",
      width: 180,
      minWidth: 160,
      render: (r) => <span className="text-sm text-muted-foreground">{formatDateTime(r.created_at)}</span>,
    },
    {
      key: "status",
      title: "Status",
      width: 160,
      minWidth: 130,
      render: (r) => {
        const Icon = statusIcon[r.status];
        return (
          <div className="flex flex-col items-start gap-1">
          <Badge variant="outline" className={statusTone[r.status]}>
            <Icon className={`w-3 h-3 mr-1 ${r.status === "generating" ? "animate-spin" : ""}`} />
            <span className="capitalize">{r.status}</span>
          </Badge>
          {r.is_truncated && <span className="text-[11px] text-amber-600 dark:text-amber-400">Limited rows</span>}
          </div>
        );
      },
    },
    {
      key: "actions",
      title: "Actions",
      width: 200,
      minWidth: 170,
      align: "right",
      render: (r) => {
        // A completed row whose artifact vanished from the store cannot be
        // downloaded; offer the reason instead of a guaranteed 404.
        const fileMissing = r.status === "completed" && r.file_available === false;
        return (
        <div className="inline-flex gap-1 justify-end">
          <Button
            size="sm"
            variant="outline"
            disabled={r.status !== "completed" || fileMissing || downloadingId === r.id}
            onClick={() => downloadReport(r.id, r.report_name)}
            aria-label={`Download report ${r.report_name}`}
            title={fileMissing ? "Report file is no longer available on the server" : undefined}
          >
            {downloadingId === r.id ? (
              <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin" />
            ) : (
              <Download className="w-3.5 h-3.5 mr-1.5" />
            )}
            {downloadingId === r.id ? "Downloading..." : fileMissing ? "File missing" : "Download"}
          </Button>
          {isAdmin && (
            <Button
              size="icon"
              variant="ghost"
              className="text-destructive hover:text-destructive"
              onClick={() => { setDeletingReport(r); setDeleteOpen(true); }}
              title="Delete report"
              aria-label="Delete report"
            >
              <Trash2 className="w-4 h-4" />
            </Button>
          )}
        </div>
        );
      },
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Reports</h1>
          <p className="text-muted-foreground text-sm mt-1">PDF reports summarising assets, threats and exposure over time.</p>
          <p className="text-xs text-muted-foreground mt-1">{TIME_ZONE_HINT}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" onClick={() => { void refetch(); refreshCapabilities(); }} disabled={isFetching}>
            <RefreshCw className={`w-4 h-4 mr-2 ${isFetching ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          {canGenerate && (
            <Button onClick={() => genMut.mutate(undefined)} disabled={genMut.isPending}>
              <Play className="w-4 h-4 mr-2" />
              {genMut.isPending ? "Starting..." : "Generate report"}
            </Button>
          )}
          {canExecutive && (
            <Button variant="outline" aria-expanded={executiveOpen} aria-controls="executive-report-options"
              disabled={genMut.isPending} onClick={() => { setExecutiveOpen(!executiveOpen); setExecutiveError(""); }}>
              Executive Risk Brief
            </Button>
          )}
          {canBrand && (
            <Button variant="outline" aria-expanded={brandingOpen} aria-controls="report-branding"
              onClick={() => setBrandingOpen(!brandingOpen)}>Report branding</Button>
          )}
        </div>
      </div>
      {authenticated && capabilities.isPending && <p className="text-sm text-muted-foreground" role="status">Checking report options...</p>}
      {authenticated && capabilities.isError && (
        <p className="text-sm text-muted-foreground" role="alert">Report options could not be checked. <button className="underline" onClick={refreshCapabilities}>Retry options</button></p>
      )}
      {canGenerate && known && !canExecutive && capabilities.data?.executive_denial && (
        <p className="text-xs text-muted-foreground">{reportErrorMessage(capabilities.data.executive_denial) || "Executive reporting is unavailable."}</p>
      )}
      {executiveError && <p role="alert" className="text-sm text-destructive">{executiveError}</p>}
      {canExecutive && executiveOpen && <ExecutiveReportForm busy={genMut.isPending}
        onGenerate={(sections) => genMut.mutate(sections)} onCancel={() => setExecutiveOpen(false)} />}
      {canBrand && brandingOpen && <ReportBrandingCard scope={scope} onPermissionCheck={refreshCapabilities} />}

      <div className="space-y-2">
        <p className="text-xs text-muted-foreground">
          Counts cover the reports listed on this page only. Total reports:{" "}
          <span className="font-medium text-foreground">{formatNumber(data?.total ?? 0)}</span>.
        </p>
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {(["completed", "generating", "pending", "failed"] as ReportStatus[]).map((st) => {
          const count = (data?.items ?? []).filter(r => r.status === st).length;
          const Icon = statusIcon[st];
          // Only spin the "generating" icon while reports are actually generating.
          const spinning = st === "generating" && count > 0;
          return (
            <Card key={st}>
              <CardContent className="p-5">
                <div className="flex items-center gap-3">
                  <div className={`w-10 h-10 rounded-xl flex items-center justify-center ${statusTone[st]}`}>
                    <Icon className={`w-5 h-5 ${spinning ? "animate-spin" : ""}`} />
                  </div>
                  <div>
                    <div className="text-xs text-muted-foreground capitalize">{st} on this page</div>
                    <div className="text-2xl font-bold tracking-tight">{count}</div>
                  </div>
                </div>
              </CardContent>
            </Card>
          );
        })}
        </div>
      </div>

      <Card>
        <CardHeader className="pb-4">
          <CardTitle className="text-base">Report history</CardTitle>
          <CardDescription className="flex items-center gap-1 text-amber-600 dark:text-amber-400">
            <Info className="h-3 w-3" aria-hidden="true" />
            A “Truncated” report contains at most the configured row limit per section; totals remain complete.
          </CardDescription>
          <CardDescription>
            Total: <span className="font-semibold text-foreground">{formatNumber(data?.total ?? 0)}</span>
          </CardDescription>
        </CardHeader>
        <CardContent className="p-4">
          <PaginatedDataTable
            compactKeys={["report_name", "status", "actions"]}
            columns={columns}
            rows={data?.items ?? []}
            total={data?.total ?? 0}
            page={page}
            pageSize={size}
            onPageChange={setPage}
            onPageSizeChange={(s) => { setSize(s); setPage(1); }}
            storageKey="reports-table-widths-v1"
            loading={isLoading || isPlaceholderData}
            isError={isError}
            errorDescription="The report list could not be loaded, so previously generated reports may exist without being shown here."
            onRetry={() => refetch()}
            emptyText={
              canGenerate
                ? "No reports yet. Generate your first PDF report to get a consolidated view."
                : "No reports yet."
            }
          />
        </CardContent>
      </Card>

      <JobsTable jobTypes={moduleJobTypes} />

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={(open) => {
          if (!open && deleteMut.isPending) return;
          setDeleteOpen(open);
          if (!open) setDeletingReport(null);
        }}
        variant="destructive"
        title="Delete report?"
        description={deletingReport ? (
          <>
            You are about to permanently delete report <span className="font-semibold">{deletingReport.report_name}</span>. This action cannot be undone.
            {(deletingReport.status === "pending" || deletingReport.status === "generating") && " The queued/running generation will be marked deleted; a worker may take time to stop and clean up its output."}
          </>
        ) : "This action cannot be undone."}
        confirmLabel={deleteMut.isPending ? "Deleting..." : "Delete report"}
        confirmLoading={deleteMut.isPending}
        onConfirm={() => {
          if (deletingReport) deleteMut.mutate(deletingReport.id);
        }}
        onCancel={() => setDeletingReport(null)}
      >
        {deleteMut.isError && (
          <p role="alert" className="text-sm text-destructive">{describeApiError(deleteMut.error)}</p>
        )}
      </ConfirmDialog>
    </div>
  );
}
