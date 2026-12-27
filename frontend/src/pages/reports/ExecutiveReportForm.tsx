import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { ReportSection } from "@/types/api";

const sections: { id: ReportSection; label: string }[] = [
  { id: "assets", label: "Assets" },
  { id: "phishing", label: "Phishing" },
  { id: "breaches", label: "Breaches" },
  { id: "exposure", label: "Exposure" },
];

export function ExecutiveReportForm({ busy, onGenerate, onCancel }: {
  busy: boolean;
  onGenerate: (sections: ReportSection[]) => void;
  onCancel: () => void;
}) {
  const [selected, setSelected] = useState<ReportSection[]>(sections.map(({ id }) => id));
  const ordered = sections.filter(({ id }) => selected.includes(id));
  return (
    <Card id="executive-report-options">
      <CardHeader>
        <CardTitle className="text-base">Executive Risk Brief</CardTitle>
        <CardDescription>Generate a management PDF with a cover, risk summary, priority actions and optional detail sections.</CardDescription>
      </CardHeader>
      <CardContent>
        <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); if (!busy) onGenerate(ordered.map(({ id }) => id)); }}>
          <fieldset disabled={busy} className="grid gap-3 sm:grid-cols-2">
            <legend className="mb-3 text-sm font-medium">Detail sections</legend>
            {sections.map(({ id, label }) => (
              <label key={id} className="flex min-h-10 items-center gap-3 rounded-md border p-3 text-sm">
                <input type="checkbox" checked={selected.includes(id)} className="h-4 w-4 accent-primary focus-visible:ring-2 focus-visible:ring-ring"
                  onChange={(event) => setSelected((current) => event.target.checked ? [...current, id] : current.filter((value) => value !== id))} />
                {label}
              </label>
            ))}
          </fieldset>
          <div className="rounded-md bg-muted/50 p-3 text-sm" aria-live="polite">
            <p className="font-medium">Report summary</p>
            <p className="mt-1 text-muted-foreground">Cover and risk summary · {ordered.length ? ordered.map(({ label }) => label).join(", ") : "No detail sections"}</p>
            <p className="mt-1 text-xs text-muted-foreground">Uses the installation branding saved when the request is accepted. Source credits and row limits still apply.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy}>{busy ? "Starting..." : "Generate executive report"}</Button>
            <Button type="button" variant="outline" disabled={busy} onClick={onCancel}>Cancel</Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
