import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { api } from "../api/client";
import { Badge, EmptyState, ErrorState, Skeleton } from "../components/ui/StateViews";
import { formatTs } from "../lib/utils";

export function SourcesPage() {
  const qc = useQueryClient();
  const sources = useQuery({ queryKey: ["sources"], queryFn: api.listSources, refetchInterval: 60000 });
  const [selectedSource, setSelectedSource] = useState<string | null>(null);
  const history = useQuery({
    queryKey: ["source-health-history", selectedSource],
    queryFn: () => api.sourceHealthHistory(selectedSource as string),
    enabled: Boolean(selectedSource),
  });
  const refresh = useMutation({
    mutationFn: () => api.refreshSources(false),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["sources"] }),
  });
  return (
    <div className="space-y-5">
      <div className="flex items-end justify-between gap-3 flex-wrap">
        <div><h1 className="text-2xl font-semibold">Source registry</h1><p className="text-sm text-[var(--text-muted)]">Configured collectors and recorded health metadata</p></div>
        <button className="btn-ghost" type="button" disabled={refresh.isPending} onClick={() => refresh.mutate()}><RefreshCw className="w-4 h-4" /> Refresh registry</button>
      </div>
      <p className="text-xs text-[var(--text-muted)]">Refresh is metadata-only in this build. A configured endpoint is not marked available until a real health check succeeds.</p>
      {sources.data && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3">
          <div className="panel p-3"><p className="label">Registered sources</p><p className="text-xl font-semibold tabular-nums">{sources.data.length}</p></div>
          <div className="panel p-3"><p className="label">Complete contracts</p><p className="text-xl font-semibold tabular-nums">{sources.data.filter((item) => item.contract?.complete).length}</p></div>
          <div className="panel p-3"><p className="label">Health samples</p><p className="text-xl font-semibold tabular-nums">{sources.data.reduce((sum, item) => sum + (item.health_event_count || 0), 0)}</p></div>
        </div>
      )}
      {sources.isLoading && <Skeleton className="h-64" />}
      {sources.isError && <ErrorState message="Could not load source registry" onRetry={() => sources.refetch()} />}
      {sources.data?.length === 0 && <EmptyState title="No registered sources" />}
      {sources.data && sources.data.length > 0 && (
        <div className="panel divide-y divide-[var(--border)]">
          {sources.data.map((source) => (
            <article key={source.name} className="p-4 space-y-2">
              <div className="flex flex-wrap items-center gap-3">
                <div className="min-w-0 flex-1">
                  <p className="font-medium text-sm">{source.name}</p>
                  <p className="text-xs text-[var(--text-muted)]">{source.category || "Uncategorised"} · {source.mode || "unknown mode"}</p>
                  {source.last_error && <p className="text-xs text-red-400 mt-1">{source.last_error}</p>}
                </div>
                <Badge className={source.health_status === "healthy" ? "text-accent border-accent/40" : source.health_status === "degraded" ? "text-amber-300 border-amber-300/40" : "text-[var(--text-muted)]"}>
                  {source.health_status || "not checked"}
                </Badge>
                <Badge className={source.contract?.complete ? "text-accent border-accent/40" : "text-amber-300 border-amber-300/40"}>
                  {source.contract?.complete ? "Contract complete" : `Contract gaps: ${source.contract?.missing.length ?? "?"}`}
                </Badge>
              </div>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--text-muted)]">
                <span>Last check: {formatTs(source.last_check)}</span>
                <span>Last success: {formatTs(source.last_success)}</span>
                <span>Latency: {source.last_latency_ms == null ? "—" : `${source.last_latency_ms.toFixed(1)} ms`}</span>
                <span>Check: {source.last_check_mode || "—"}</span>
                <span>Samples: {source.health_event_count ?? 0}</span>
              </div>
              {source.contract?.missing?.length ? (
                <p className="text-xs text-amber-300">
                  Missing documentation: {source.contract.missing.join(", ")}
                </p>
              ) : null}
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  className="btn-ghost text-xs"
                  onClick={() => setSelectedSource(selectedSource === source.name ? null : source.name)}
                >
                  {selectedSource === source.name ? "Hide health history" : "Health history"}
                </button>
              </div>
            </article>
          ))}
        </div>
      )}
      {selectedSource && (
        <section className="panel p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="font-semibold text-sm">Health history</h2>
              <p className="text-xs text-[var(--text-muted)]">{selectedSource}</p>
            </div>
            <button type="button" className="btn-ghost text-xs" onClick={() => setSelectedSource(null)}>Close</button>
          </div>
          {history.isLoading && <Skeleton className="h-20" />}
          {history.isError && <ErrorState message="Could not load health history" onRetry={() => history.refetch()} />}
          {history.data?.items.length === 0 && <EmptyState title="No health checks recorded" />}
          {history.data?.items.map((event) => (
            <article key={event.id} className="border-t border-[var(--border)] pt-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <Badge className={event.status === "healthy" ? "text-accent" : event.status === "degraded" ? "text-amber-300" : "text-red-400"}>
                  {event.status}
                </Badge>
                <span>{formatTs(event.checked)}</span>
                <span>{event.latency_ms == null ? "—" : `${event.latency_ms.toFixed(1)} ms`}</span>
                <span>{event.check_mode}</span>
                {event.failure_class && <span className="text-red-400">{event.failure_class}</span>}
              </div>
              <p className="mt-1 text-[var(--text-muted)]">{event.note}</p>
            </article>
          ))}
        </section>
      )}
      {refresh.isError && <p className="text-sm text-red-400">Could not refresh registry metadata.</p>}
    </div>
  );
}
