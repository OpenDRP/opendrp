import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck, Trash2 } from "lucide-react";
import { describeApiError, endpoints } from "@/lib/api";
import type { SuppressionMatchType, SuppressionScope } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { toast } from "@/components/ui/use-toast";

const MATCH_TYPE_LABELS: Record<SuppressionMatchType, string> = {
  domain_suffix: "Domain suffix (*.example.com)",
  exact_domain: "Exact domain",
  ip_cidr: "IP / CIDR",
  official_handle: "Official handle",
  official_app_id: "Official app ID",
};

export function SuppressionRulesPanel({ canEdit }: { canEdit: boolean }) {
  const qc = useQueryClient();
  const [scope, setScope] = useState<SuppressionScope>("phishing");
  const [matchType, setMatchType] = useState<SuppressionMatchType>("domain_suffix");
  const [pattern, setPattern] = useState("");
  const [reason, setReason] = useState("");
  const [applyToExisting, setApplyToExisting] = useState(true);

  const { data, isLoading } = useQuery({
    queryKey: ["suppressions"],
    queryFn: () => endpoints.listSuppressions({ page: 1, size: 100 }),
  });

  const createMut = useMutation({
    mutationFn: () =>
      endpoints.createSuppression({
        scope,
        match_type: matchType,
        pattern: pattern.trim(),
        reason: reason.trim() || null,
        apply_to_existing: applyToExisting,
      }),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ["suppressions"] });
      qc.invalidateQueries({ queryKey: ["phishing"] });
      setPattern("");
      setReason("");
      toast({
        title: "Allowlist rule added",
        description:
          res.suppressed_existing > 0
            ? `${res.rule.pattern} added; ${res.suppressed_existing} unreviewed finding(s) suppressed.`
            : `${res.rule.pattern} will be suppressed on future scans.`,
      });
    },
    onError: (e: unknown) =>
      toast({
        variant: "destructive",
        title: "Could not add allowlist rule",
        description: describeApiError(e),
      }),
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, is_active }: { id: string; is_active: boolean }) =>
      endpoints.updateSuppression(id, { is_active }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["suppressions"] }),
    onError: (e: unknown) =>
      toast({
        variant: "destructive",
        title: "Could not update rule",
        description: describeApiError(e),
      }),
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => endpoints.deleteSuppression(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["suppressions"] });
      toast({ title: "Allowlist rule deleted" });
    },
    onError: (e: unknown) =>
      toast({
        variant: "destructive",
        title: "Could not delete rule",
        description: describeApiError(e),
      }),
  });

  const items = data?.items ?? [];

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-primary" />
          Allowlist &amp; Suppression Rules
        </CardTitle>
        <CardDescription>
          Exclude known CDN domains (such as <code>amazonaws.com</code>), partner infrastructure, IP
          ranges, or official accounts from generating recurring phishing or brand-abuse noise.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {canEdit && (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end">
            <div className="md:col-span-2">
              <Select value={scope} onValueChange={(v) => setScope(v as SuppressionScope)}>
                <SelectTrigger aria-label="Suppression scope">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="phishing">Phishing</SelectItem>
                  <SelectItem value="brand_abuse">Brand abuse</SelectItem>
                  <SelectItem value="all">All</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="md:col-span-3">
              <Select
                value={matchType}
                onValueChange={(v) => setMatchType(v as SuppressionMatchType)}
              >
                <SelectTrigger aria-label="Suppression match type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(Object.keys(MATCH_TYPE_LABELS) as SuppressionMatchType[]).map((key) => (
                    <SelectItem key={key} value={key}>
                      {MATCH_TYPE_LABELS[key]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="md:col-span-3">
              <Input
                aria-label="Suppression pattern"
                placeholder="e.g. amazonaws.com or 198.51.100.0/24"
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
              />
            </div>
            <div className="md:col-span-2">
              <Input
                aria-label="Suppression reason"
                placeholder="Reason (optional)"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
            <div className="md:col-span-2">
              <Button
                type="button"
                className="w-full"
                disabled={!pattern.trim() || createMut.isPending}
                onClick={() => createMut.mutate()}
              >
                Add rule
              </Button>
            </div>
            <label className="md:col-span-12 flex items-center gap-2 text-xs text-muted-foreground cursor-pointer">
              <input
                type="checkbox"
                checked={applyToExisting}
                onChange={(e) => setApplyToExisting(e.target.checked)}
              />
              Apply retroactively to existing unreviewed phishing findings
            </label>
          </div>
        )}

        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading allowlist rules…</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No suppression rules configured yet.
          </p>
        ) : (
          <div className="divide-y rounded-md border">
            {items.map((rule) => (
              <div
                key={rule.id}
                className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm"
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <Badge variant="outline">{rule.scope}</Badge>
                  <Badge variant="secondary">{rule.match_type}</Badge>
                  <span className="font-mono text-xs break-all">{rule.pattern}</span>
                  {rule.reason && (
                    <span className="text-xs text-muted-foreground">— {rule.reason}</span>
                  )}
                </div>
                {canEdit && (
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() =>
                        toggleMut.mutate({ id: rule.id, is_active: !rule.is_active })
                      }
                      disabled={toggleMut.isPending}
                    >
                      {rule.is_active ? "Active" : "Paused"}
                    </Button>
                    <Button
                      type="button"
                      size="icon"
                      variant="ghost"
                      className="text-destructive hover:text-destructive"
                      aria-label={`Delete rule ${rule.pattern}`}
                      onClick={() => deleteMut.mutate(rule.id)}
                      disabled={deleteMut.isPending}
                    >
                      <Trash2 className="w-4 h-4" />
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
