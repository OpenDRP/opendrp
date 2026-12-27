import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { endpoints } from "@/lib/api";
import type { ReportBranding, ReportBrandingInput } from "@/types/api";
import { reportActionError } from "./reportErrors";

const neutralName = "OpenDRP";
const neutralColor = "#16A34A";
const maxLogoBytes = 512 * 1024;
const validColor = (value: string) => /^#[0-9a-f]{6}$/i.test(value);

function readPng(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    if (!file.size || file.size > maxLogoBytes || (file.type && file.type !== "image/png")) {
      reject(new Error("Choose a PNG file of at most 512 KiB."));
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("The selected file could not be read."));
    reader.onload = () => {
      const bytes = new Uint8Array(reader.result as ArrayBuffer);
      const signature = [137, 80, 78, 71, 13, 10, 26, 10];
      if (!signature.every((byte, index) => bytes[index] === byte)) {
        reject(new Error("The selected file is not a PNG."));
        return;
      }
      let binary = "";
      for (let offset = 0; offset < bytes.length; offset += 8192) {
        binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
      }
      resolve(btoa(binary));
    };
    reader.readAsArrayBuffer(file);
  });
}

export function ReportBrandingCard({ scope, onPermissionCheck }: {
  scope: string;
  onPermissionCheck: () => void;
}) {
  const qc = useQueryClient();
  const key = ["report-branding", scope];
  const [savedVersion, setSavedVersion] = useState<number>();
  const profile = useQuery({ queryKey: key, queryFn: endpoints.getReportBranding, gcTime: 0, retry: false, refetchOnWindowFocus: false, refetchOnMount: "always" });
  return (
    <Card id="report-branding">
      <CardHeader>
        <CardTitle className="text-base">Report branding</CardTitle>
        <CardDescription>One installation-wide cover for new Executive Risk Brief reports. Previously generated PDFs retain their saved appearance.</CardDescription>
      </CardHeader>
      <CardContent>
        {savedVersion === profile.data?.version && savedVersion !== undefined && <p role="status" className="mb-3 text-sm">Branding saved.</p>}
        {profile.isPending || (!profile.isFetchedAfterMount && profile.isFetching) ? <p role="status">Loading saved branding...</p>
          : profile.isError || !profile.data ? (
            <div className="space-y-3" role="alert">
              <p className="text-sm text-destructive">{reportActionError(profile.error)}</p>
              <Button variant="outline" onClick={() => { void profile.refetch(); onPermissionCheck(); }}>Retry branding</Button>
            </div>
          ) : <BrandingEditor key={profile.data.version} profile={profile.data}
            onSaved={(value) => { qc.setQueryData(key, value); setSavedVersion(value.version); }}
            onReload={async () => { const result = await profile.refetch(); if (result.isError || !result.data) throw result.error; return result.data; }}
            onPermissionCheck={onPermissionCheck} />}
      </CardContent>
    </Card>
  );
}

function BrandingEditor({ profile, onSaved, onReload, onPermissionCheck }: {
  profile: ReportBranding;
  onSaved: (profile: ReportBranding) => void;
  onReload: () => Promise<ReportBranding>;
  onPermissionCheck: () => void;
}) {
  const [name, setName] = useState(profile.display_name);
  const [color, setColor] = useState(profile.accent_color);
  // undefined retains the saved image, null removes it, a string replaces it.
  const [logo, setLogo] = useState<string | null>();
  const [reading, setReading] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [error, setError] = useState("");
  const [conflict, setConflict] = useState(false);
  const readVersion = useRef(0);
  const active = useRef(true);
  const fileInput = useRef<HTMLInputElement>(null);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; readVersion.current += 1; };
  }, []);

  function clearLogo(value: null | undefined) {
    readVersion.current += 1;
    setReading(false);
    setLogo(value);
    if (fileInput.current) fileInput.current.value = "";
  }

  async function chooseLogo(file: File) {
    const version = ++readVersion.current;
    setReading(true);
    setError("");
    try {
      const encoded = await readPng(file);
      if (readVersion.current === version) setLogo(encoded);
    } catch (failure) {
      if (readVersion.current === version) {
        setError(failure instanceof Error ? failure.message : "The selected file could not be read.");
        if (fileInput.current) fileInput.current.value = "";
      }
    } finally {
      if (readVersion.current === version) setReading(false);
    }
  }

  const save = useMutation({
    mutationFn: (input: ReportBrandingInput) => endpoints.updateReportBranding(input),
    onSuccess: (value) => {
      if (!active.current) return;
      setError("");
      onSaved(value);
    },
    onError: (failure) => {
      if (!active.current) return;
      const status = (failure as { response?: { status?: number } }).response?.status;
      const detail = (failure as { response?: { data?: { detail?: string } } }).response?.data?.detail;
      setConflict(status === 409 && detail === "branding_version_conflict");
      setError(reportActionError(failure));
      if (status === 401 || status === 403 || status === 503) onPermissionCheck();
    },
  });
  const hasLogo = logo === undefined ? profile.has_logo : logo !== null;
  const busy = reading || reloading || save.isPending;
  const valid = name.trim().length > 0 && name.length <= 120 && !/[<>\p{C}]/u.test(name) && !name.includes("://") && validColor(color);
  const changed = name !== profile.display_name || color.toUpperCase() !== profile.accent_color.toUpperCase() || logo !== undefined;

  async function reload() {
    setReloading(true);
    try {
      const value = await onReload();
      if (!active.current) return;
      setName(value.display_name);
      setColor(value.accent_color);
      clearLogo(undefined);
      setConflict(false);
      setError("");
    } catch (failure) {
      if (active.current) setError(reportActionError(failure));
    } finally {
      if (active.current) setReloading(false);
    }
  }
  return (
    <form className="grid gap-5 lg:grid-cols-2" onSubmit={(event) => {
      event.preventDefault();
      if (busy || conflict || !valid || !changed) return;
      save.mutate({ expected_version: profile.version, display_name: name.trim(), accent_color: color,
        ...(logo === undefined ? {} : { logo_png_b64: logo }) });
    }}>
      <div className="min-w-0 space-y-4">
        <p className="text-xs text-muted-foreground">Saved profile version {profile.version}</p>
        <div className="space-y-1.5">
          <label className="text-sm font-medium" htmlFor="branding-name">Organization display name</label>
          <Input id="branding-name" maxLength={120} value={name} disabled={busy} onChange={(event) => { setName(event.target.value); }} />
        </div>
        <div className="space-y-1.5">
          <label className="text-sm font-medium" htmlFor="branding-color">Accent color (hex)</label>
          <div className="flex gap-2">
            <Input id="branding-color" maxLength={7} value={color} disabled={busy} onChange={(event) => { setColor(event.target.value); }} />
            <input aria-label="Choose accent color" type="color" value={validColor(color) ? color : neutralColor} disabled={busy}
              className="h-9 w-12 shrink-0 rounded border border-input" onChange={(event) => { setColor(event.target.value); }} />
          </div>
        </div>
        <div className="space-y-2">
          <label className="text-sm font-medium" htmlFor="branding-logo">Logo (PNG)</label>
          <Input id="branding-logo" type="file" accept="image/png,.png" ref={fileInput} disabled={busy}
            aria-describedby="branding-logo-help" onChange={(event) => { const file = event.target.files?.[0]; if (file) void chooseLogo(file); }} />
          <p className="text-xs text-muted-foreground" id="branding-logo-help">Single-frame PNG, up to 512 KiB and 1024 × 1024 pixels. The server verifies and normalizes the file.</p>
          <p className="text-sm" role="status">{reading ? "Reading logo..." : hasLogo ? (logo ? "Replacement logo selected" : "Saved logo present") : "No logo"}</p>
          <Button type="button" size="sm" variant="outline" disabled={busy || !hasLogo} onClick={() => { clearLogo(null); }}>Remove logo</Button>
        </div>
        {!valid && <p className="text-sm text-destructive" role="alert">Enter a display name without links or control characters and a six-digit hex color.</p>}
        {error && <p className="text-sm text-destructive" role="alert">{error}</p>}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={!changed || !valid || busy || conflict}>{save.isPending ? "Saving..." : "Save branding"}</Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => { setName(neutralName); setColor(neutralColor); clearLogo(null); }}>Use neutral cover</Button>
          <Button type="button" variant="ghost" disabled={busy} onClick={() => void reload()}>{reloading ? "Reloading..." : "Reload saved profile"}</Button>
        </div>
      </div>
      <div className="min-w-0 space-y-2">
        <p className="text-sm font-medium">Cover preview</p>
        <div className="overflow-hidden rounded-md border bg-white text-slate-900">
          <div className="h-2" style={{ backgroundColor: validColor(color) ? color : neutralColor }} />
          <div className="space-y-5 p-5 sm:p-7">
            {hasLogo && <div className="inline-block rounded border border-dashed border-slate-400 p-2 text-xs text-slate-600">Logo placement</div>}
            <div className="break-words text-sm font-semibold">{name.trim() || neutralName}</div>
            <div className="text-2xl font-bold leading-tight">Executive Risk Brief</div>
            <div className="text-sm text-slate-600">Risk summary · Priority actions · Selected sections</div>
            <div className="border-t border-slate-200 pt-3 text-xs text-slate-600">Source attribution and report scope</div>
          </div>
        </div>
        <p className="text-xs text-muted-foreground">Layout example. Uploaded bytes are never decoded in this preview; the PDF uses the server-normalized image.</p>
      </div>
    </form>
  );
}
