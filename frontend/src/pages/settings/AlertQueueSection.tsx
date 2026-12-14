import type { RuntimeConfiguration } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export function RuntimeConfigCard({
  runtimeConfig,
}: {
  runtimeConfig: RuntimeConfiguration;
}) {
  return (
    <Card className="border-dashed">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm">Applied runtime configuration</CardTitle>
        <CardDescription>
          Safe values read by this running backend container. If a changed{" "}
          <code>.env</code> value is absent here, recreate the service; a plain
          restart does not reload its environment.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap gap-2 text-xs">
        <Badge variant="outline">
          {runtimeConfig.app_env} · {runtimeConfig.version}
        </Badge>
        <Badge variant="outline">
          DB pool {runtimeConfig.database_pool.size}+
          {runtimeConfig.database_pool.max_overflow}
        </Badge>
        <Badge variant="outline">
          statement {runtimeConfig.timeouts.statement_ms} ms
        </Badge>
        <Badge variant="outline">
          command {runtimeConfig.timeouts.command_seconds} s
        </Badge>
        <Badge variant="outline">
          DNS {runtimeConfig.timeouts.outbound_dns_seconds} s
        </Badge>
      </CardContent>
    </Card>
  );
}

export function AlertDeliveryQueueCard({
  queueData,
  queueError,
  heldItems,
  releasing,
  onRelease,
}: {
  queueData:
    | {
        counts: Record<string, number>;
        items: Array<{
          id: string;
          channel: string;
          acknowledged_parts: number;
          parts: number;
          status: string;
          attempts: number;
          last_error?: string | null;
        }>;
      }
    | undefined;
  queueError: boolean;
  heldItems: Array<{
    key: string;
    channels?: string[];
    state: string;
    last_error?: string | null;
    releasable?: boolean;
  }>;
  releasing: boolean;
  onRelease: (key: string) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Alert delivery queue</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {queueData ? (
          <>
            <p className="text-sm font-medium">
              {Object.entries(queueData.counts)
                .map(([status, count]) => `${status}: ${count}`)
                .join(" · ") || "No queued deliveries"}
            </p>
            <p className="text-sm text-muted-foreground">
              Provider acceptance is not human receipt. Ambiguous deliveries
              require operator reconciliation and are not replayed automatically.
            </p>
            {heldItems.length > 0 && (
              <div className="space-y-2 rounded-md border p-3">
                <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Held recipients ({heldItems.length})
                </p>
                <div className="space-y-2">
                  {heldItems.map((r) => (
                    <div
                      key={r.key}
                      className="flex flex-wrap items-center justify-between gap-2 text-xs"
                    >
                      <span className="font-mono">
                        {(r.channels?.length ? r.channels.join(", ") : "channel")}{" "}
                        · {r.key.slice(0, 12)}… ({r.state})
                        {r.last_error ? ` — ${r.last_error}` : ""}
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={!r.releasable || releasing}
                        onClick={() => onRelease(r.key)}
                      >
                        Release hold
                      </Button>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {queueData.items.length > 0 && (
              <div className="overflow-x-auto rounded-md border">
                <table className="w-full text-xs">
                  <thead className="bg-muted/50 text-left text-muted-foreground">
                    <tr>
                      <th className="px-3 py-2 font-medium">Channel</th>
                      <th className="px-3 py-2 font-medium">Parts</th>
                      <th className="px-3 py-2 font-medium">Status</th>
                      <th className="px-3 py-2 font-medium">Attempts</th>
                      <th className="px-3 py-2 font-medium">Error</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y">
                    {queueData.items.slice(0, 20).map((it) => (
                      <tr key={it.id}>
                        <td className="px-3 py-1.5 font-medium">{it.channel}</td>
                        <td className="px-3 py-1.5">
                          {it.acknowledged_parts}/{it.parts}
                        </td>
                        <td className="px-3 py-1.5">
                          <Badge variant="outline">{it.status}</Badge>
                        </td>
                        <td className="px-3 py-1.5">{it.attempts}</td>
                        <td className="px-3 py-1.5 text-muted-foreground max-w-xs truncate">
                          {it.last_error || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : (
          <p>{queueError ? "Queue status unavailable" : "Loading queue…"}</p>
        )}
      </CardContent>
    </Card>
  );
}
