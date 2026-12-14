import { useController } from "react-hook-form";
import type { RegistryModule } from "@/types/api";
import { FormControl, FormItem, FormLabel } from "@/components/ui/form";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const WEEKDAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MINUTE_OPTIONS = Array.from({ length: 60 }, (_, minute) => minute);

export function DynamicScheduleRows({
  modules,
  control,
  watch,
  setValue,
}: {
  modules: RegistryModule[];
  control: any;
  watch: any;
  setValue: any;
}) {
  return (
    <>
      {modules
        .filter(
          (module) =>
            !["phishing", "breaches", "dns", "exposure"].includes(module.id) &&
            module.enabled,
        )
        .map((module) => {
          const current = watch(`schedules.${module.id}`);
          return (
            <div key={module.id} className="rounded-lg border p-4 space-y-3">
              <FormItem className="flex items-center justify-between">
                <div>
                  <FormLabel>{module.label} schedule</FormLabel>
                  <p className="text-xs text-muted-foreground">
                    Registry-defined module; ready sources only.
                  </p>
                </div>
                <FormControl>
                  <Switch
                    checked={Boolean(current)}
                    onCheckedChange={(enabled) =>
                      setValue(
                        `schedules.${module.id}`,
                        enabled
                          ? current || { days: [1, 2, 3, 4, 5], hour: 6, minute: 0 }
                          : null,
                        { shouldDirty: true },
                      )
                    }
                    aria-label={`Enable ${module.label} schedule`}
                  />
                </FormControl>
              </FormItem>
              {current && (
                <ScheduleRow
                  title={`${module.label} rescan`}
                  description="Runs the enabled sources declared for this module"
                  control={control}
                  daysName={`schedules.${module.id}.days`}
                  hourName={`schedules.${module.id}.hour`}
                  minuteName={`schedules.${module.id}.minute`}
                />
              )}
            </div>
          );
        })}
    </>
  );
}

export function ScheduleRow({
  title,
  description,
  control,
  daysName,
  hourName,
  minuteName,
}: {
  title: string;
  description: string;
  control: any;
  daysName: any;
  hourName: any;
  minuteName: any;
}) {
  const days = useController({ control, name: daysName }).field;
  return (
    <div className="rounded-lg border p-4 space-y-3">
      <div>
        <div className="font-medium text-sm">{title}</div>
        <div className="text-xs text-muted-foreground">{description}</div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {WEEKDAY_LABELS.map((label, idx) => {
          const cur: number[] = days.value || [];
          const checked = cur.includes(idx);
          return (
            <label
              key={idx}
              className={`px-2.5 py-1 rounded-md border text-xs cursor-pointer select-none transition-colors ${
                checked
                  ? "bg-primary/15 border-primary/40 text-primary font-medium"
                  : "text-muted-foreground hover:bg-accent/40"
              }`}
            >
              <input
                type="checkbox"
                className="sr-only"
                checked={checked}
                onChange={(e) =>
                  days.onChange(
                    e.target.checked
                      ? [...cur, idx].sort((a, b) => a - b)
                      : cur.filter((d) => d !== idx),
                  )
                }
              />
              {label}
            </label>
          );
        })}
      </div>
      <div className="flex items-center gap-2">
        <HourMinuteSelect control={control} hourName={hourName} minuteName={minuteName} />
        <span className="text-xs text-muted-foreground">UTC</span>
      </div>
    </div>
  );
}

export function HourMinuteSelect({
  control,
  hourName,
  minuteName,
}: {
  control: any;
  hourName: any;
  minuteName: any;
}) {
  const hour = useController({ control, name: hourName }).field;
  const minute = useController({ control, name: minuteName }).field;
  return (
    <>
      <Select value={String(hour.value)} onValueChange={(v) => hour.onChange(Number(v))}>
        <SelectTrigger className="w-24 !h-8 text-xs" aria-label="Hour (UTC)">
          <SelectValue />
        </SelectTrigger>
        <SelectContent className="max-h-56">
          {Array.from({ length: 24 }, (_, h) => (
            <SelectItem key={h} value={String(h)} className="text-xs font-mono">
              {String(h).padStart(2, "0")}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <span className="text-xs text-muted-foreground">:</span>
      <Select value={String(minute.value)} onValueChange={(v) => minute.onChange(Number(v))}>
        <SelectTrigger className="w-24 !h-8 text-xs" aria-label="Minute">
          <SelectValue />
        </SelectTrigger>
        <SelectContent className="max-h-56">
          {MINUTE_OPTIONS.map((m) => (
            <SelectItem key={m} value={String(m)} className="text-xs font-mono">
              {String(m).padStart(2, "0")}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </>
  );
}
