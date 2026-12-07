import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Download, ExternalLink, Mail, RefreshCw, ShieldAlert } from "lucide-react";
import { describeApiError, endpoints } from "@/lib/api";
import { TIME_ZONE_HINT, formatDateTime } from "@/lib/datetime";
import { threatStatusLabel } from "@/lib/labels";
import { copyToClipboard } from "@/lib/utils";
import type { PhishingThreat, PhishingThreatStatus } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { toast } from "@/components/ui/use-toast";

interface TakedownKitModalProps {
  threat: PhishingThreat | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  canWrite: boolean;
}

export function TakedownKitModal({
  threat,
  open,
  onOpenChange,
  canWrite,
}: TakedownKitModalProps) {
  const qc = useQueryClient();
  const [downloading, setDownloading] = useState(false);

  const kitQuery = useQuery({
    queryKey: ["phishing-takedown-kit", threat?.id],
    queryFn: () => endpoints.getPhishingTakedownKit(threat!.id),
    enabled: open && Boolean(threat?.id),
  });

  const refreshRdapMut = useMutation({
    mutationFn: () => endpoints.getPhishingTakedownKit(threat!.id, { refresh_rdap: true }),
    onSuccess: (data) => {
      qc.setQueryData(["phishing-takedown-kit", threat?.id], data);
      qc.invalidateQueries({ queryKey: ["phishing"] });
      toast({ title: "Hosting RDAP refreshed" });
    },
    onError: (err) => {
      toast({
        title: "RDAP refresh failed",
        description: describeApiError(err),
        variant: "destructive",
      });
    },
  });

  const statusMut = useMutation({
    mutationFn: (status: PhishingThreatStatus) =>
      endpoints.updatePhishingThreat(threat!.id, { status }),
    onSuccess: (_updated, status) => {
      qc.invalidateQueries({ queryKey: ["phishing"] });
      qc.invalidateQueries({ queryKey: ["phishing-takedown-kit", threat?.id] });
      toast({ title: `Status updated to ${threatStatusLabel(status)}` });
    },
    onError: (err) => {
      toast({
        title: "Status update failed",
        description: describeApiError(err),
        variant: "destructive",
      });
    },
  });

  const kit = kitQuery.data;

  async function handleDownloadZip() {
    if (!threat) return;
    setDownloading(true);
    try {
      const blob = await endpoints.downloadPhishingEvidencePack(threat.id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `evidence-${threat.phishing_domain.replace(/[^a-zA-Z0-9._-]+/g, "_")}.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast({ title: "Evidence pack downloaded" });
    } catch (err) {
      toast({
        title: "Download failed",
        description: describeApiError(err),
        variant: "destructive",
      });
    } finally {
      setDownloading(false);
    }
  }

  function buildMailto(email: string): string {
    if (!kit) return `mailto:${email}`;
    const subject = encodeURIComponent(kit.abuse_notice_subject);
    const body = encodeURIComponent(kit.abuse_notice_body);
    return `mailto:${encodeURIComponent(email)}?subject=${subject}&body=${body}`;
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[88vh] overflow-y-auto text-sm">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 font-mono text-base break-all">
            <ShieldAlert className="w-4 h-4 text-destructive shrink-0" />
            <span>Takedown Kit — {threat?.phishing_domain}</span>
          </DialogTitle>
          <DialogDescription>
            Registrar &amp; hosting abuse contacts, RFC-2142 notice template, blocklist report links, and SHA-256 signed evidence bundle. {TIME_ZONE_HINT}
          </DialogDescription>
        </DialogHeader>

        {kitQuery.isLoading && (
          <div className="py-8 text-center text-muted-foreground text-xs">
            Assembling takedown kit and hosting RDAP metadata…
          </div>
        )}

        {kitQuery.isError && (
          <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive">
            {describeApiError(kitQuery.error)}
          </div>
        )}

        {kit && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/30 p-3 text-xs">
              <div className="space-y-1">
                <div>
                  <span className="text-muted-foreground">Status:</span>{" "}
                  <Badge variant="outline">{threatStatusLabel(kit.status)}</Badge>
                  <span className="ml-2 text-muted-foreground">Confidence:</span>{" "}
                  <span className="font-semibold">{kit.confidence}/100</span>
                </div>
                {kit.takedown_requested_at && (
                  <div className="text-muted-foreground">
                    Requested: {formatDateTime(kit.takedown_requested_at)}
                  </div>
                )}
                {kit.takedown_resolved_at && (
                  <div className="text-muted-foreground">
                    Resolved: {formatDateTime(kit.takedown_resolved_at)}
                  </div>
                )}
              </div>
              {canWrite && (
                <div className="flex flex-wrap gap-2">
                  {kit.status !== "takedown_requested" && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={statusMut.isPending}
                      onClick={() => statusMut.mutate("takedown_requested")}
                    >
                      Mark Takedown Requested
                    </Button>
                  )}
                  {kit.status !== "taken_down" && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={statusMut.isPending}
                      onClick={() => statusMut.mutate("taken_down")}
                    >
                      Mark Taken Down
                    </Button>
                  )}
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className="rounded-md border p-3 space-y-1.5">
                <div className="font-semibold text-foreground">Registrar Abuse Contact</div>
                <div className="text-muted-foreground">
                  Registrar: <span className="text-foreground">{kit.registrar_name || "Unknown"}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono break-all">
                    {kit.registrar_abuse_email || "Not resolved"}
                  </span>
                  {kit.registrar_abuse_email && (
                    <a
                      href={buildMailto(kit.registrar_abuse_email)}
                      className="inline-flex items-center gap-1 text-primary hover:underline shrink-0"
                    >
                      <Mail className="w-3.5 h-3.5" />
                      Draft
                    </a>
                  )}
                </div>
              </div>

              <div className="rounded-md border p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-foreground">Hosting Abuse Contact (IP RDAP)</span>
                  {kit.ip_address && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 px-2 text-xs"
                      disabled={refreshRdapMut.isPending}
                      onClick={() => refreshRdapMut.mutate()}
                    >
                      <RefreshCw className={`w-3 h-3 mr-1 ${refreshRdapMut.isPending ? "animate-spin" : ""}`} />
                      RDAP
                    </Button>
                  )}
                </div>
                <div className="text-muted-foreground">
                  Host:{" "}
                  <span className="text-foreground">
                    {kit.hosting_org || "Unknown"}
                    {kit.hosting_asn ? ` (${kit.hosting_asn})` : ""}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono break-all">
                    {kit.hosting_abuse_email || "Not resolved"}
                  </span>
                  {kit.hosting_abuse_email && (
                    <a
                      href={buildMailto(kit.hosting_abuse_email)}
                      className="inline-flex items-center gap-1 text-primary hover:underline shrink-0"
                    >
                      <Mail className="w-3.5 h-3.5" />
                      Draft
                    </a>
                  )}
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">Abuse Notice Template</span>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs"
                  onClick={async () => {
                    await copyToClipboard(`${kit.abuse_notice_subject}\n\n${kit.abuse_notice_body}`);
                    toast({ title: "Abuse notice copied to clipboard" });
                  }}
                >
                  <Copy className="w-3.5 h-3.5 mr-1.5" />
                  Copy notice
                </Button>
              </div>
              <pre className="rounded-md border bg-muted/40 p-3 text-xs font-mono whitespace-pre-wrap max-h-56 overflow-y-auto">
                {`Subject: ${kit.abuse_notice_subject}\n\n${kit.abuse_notice_body}`}
              </pre>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold">Direct Blocklist &amp; Abuse Portals</div>
              <div className="flex flex-wrap gap-2">
                {kit.report_urls.map((item) => (
                  <a
                    key={item.provider}
                    href={item.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs hover:bg-muted transition-colors"
                  >
                    <span>{item.label}</span>
                    <ExternalLink className="w-3 h-3 text-muted-foreground" />
                  </a>
                ))}
              </div>
            </div>
          </div>
        )}

        <DialogFooter className="gap-2">
          <Button
            variant="outline"
            onClick={handleDownloadZip}
            disabled={!kit || downloading}
          >
            <Download className="w-4 h-4 mr-2" />
            {downloading ? "Packaging…" : "Download Evidence Pack (.zip)"}
          </Button>
          <Button variant="secondary" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
