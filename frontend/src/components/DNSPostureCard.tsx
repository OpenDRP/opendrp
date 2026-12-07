import { useQuery } from "@tanstack/react-query";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { endpoints } from "@/lib/api";
import type { PostureGrade, PostureSeverity } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const GRADE_TONE: Record<PostureGrade, string> = {
  A: "bg-emerald-500/15 text-emerald-500 border-emerald-500/30",
  B: "bg-green-500/15 text-green-500 border-green-500/30",
  C: "bg-yellow-500/15 text-yellow-500 border-yellow-500/30",
  D: "bg-orange-500/15 text-orange-500 border-orange-500/30",
  F: "bg-red-500/15 text-red-500 border-red-500/30",
  unknown: "bg-muted text-muted-foreground border-border",
};

const SEVERITY_TONE: Record<PostureSeverity, string> = {
  critical: "bg-red-500/20 text-red-500 border-red-500/40",
  high: "bg-red-500/15 text-red-500 border-red-500/30",
  medium: "bg-yellow-500/15 text-yellow-500 border-yellow-500/30",
  low: "bg-muted text-muted-foreground border-border",
};

export function DNSPostureCard({ domain }: { domain?: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["dns-posture", domain ?? "all"],
    queryFn: () => endpoints.dnsPosture(domain),
  });

  if (isLoading) {
    return (
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Email Spoofing Posture &amp; Subdomain Takeover</CardTitle>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground">Evaluating DNS posture…</p>
        </CardContent>
      </Card>
    );
  }

  if (isError || !data) {
    return null;
  }

  const { domains, summary } = data;

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base flex items-center gap-2">
              {summary.high_or_critical_findings > 0 || summary.takeover_risks > 0 ? (
                <ShieldAlert className="w-4 h-4 text-red-500" />
              ) : (
                <ShieldCheck className="w-4 h-4 text-emerald-500" />
              )}
              Email Spoofing Posture &amp; Subdomain Takeover
            </CardTitle>
            <CardDescription>
              Deterministic SPF, DMARC, CAA, and dangling-CNAME evaluation computed from stored DNS
              resolver observations.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <Badge variant="outline">
              {summary.evaluated_domains}/{summary.total_domains} evaluated
            </Badge>
            {summary.high_or_critical_findings > 0 && (
              <Badge variant="outline" className={SEVERITY_TONE.high}>
                {summary.high_or_critical_findings} high/critical
              </Badge>
            )}
            {summary.takeover_risks > 0 && (
              <Badge variant="outline" className={SEVERITY_TONE.critical}>
                {summary.takeover_risks} takeover risk(s)
              </Badge>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {domains.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            Add an active domain asset and run a DNS scan to evaluate SPF, DMARC, CAA, and dangling
            CNAME posture.
          </p>
        ) : (
          <div className="divide-y rounded-md border">
            {domains.map((item) => (
              <div key={item.domain} className="p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="outline" className={GRADE_TONE[item.grade]}>
                      {item.grade === "unknown"
                        ? "Pending scan"
                        : `Grade ${item.grade}${item.score !== null && item.score !== undefined ? ` (${item.score})` : ""}`}
                    </Badge>
                    <span className="font-mono text-sm font-medium">{item.domain}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    <Badge variant="secondary">
                      DMARC: {item.dmarc_policy ?? (item.has_dns_data ? "missing" : "—")}
                    </Badge>
                    <Badge variant="secondary">
                      SPF: {item.spf_record ? "present" : item.has_dns_data ? "missing" : "—"}
                    </Badge>
                    <Badge variant="secondary">
                      CAA: {item.caa_present ? "present" : item.has_dns_data ? "missing" : "—"}
                    </Badge>
                    {item.takeover_candidates > 0 && (
                      <Badge variant="outline" className={SEVERITY_TONE.high}>
                        {item.takeover_candidates} dangling CNAME
                      </Badge>
                    )}
                  </div>
                </div>
                {item.findings.length > 0 && (
                  <details className="text-xs">
                    <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
                      {item.findings.length} finding(s) &amp; remediation hints
                    </summary>
                    <ul className="mt-2 space-y-1.5 pl-1">
                      {item.findings.map((f, idx) => (
                        <li key={`${f.code}-${idx}`} className="rounded border p-2 space-y-0.5">
                          <div className="flex items-center gap-2">
                            <Badge variant="outline" className={SEVERITY_TONE[f.severity]}>
                              {f.severity}
                            </Badge>
                            <span className="font-medium text-foreground">{f.title}</span>
                          </div>
                          <p className="text-muted-foreground">{f.detail}</p>
                          <p className="text-foreground/90">
                            <strong>Fix:</strong> {f.remediation}
                          </p>
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
