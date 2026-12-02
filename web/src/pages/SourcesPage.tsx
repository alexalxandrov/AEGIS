import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { api } from "../api/client";
import { Badge, EmptyState, ErrorState, Skeleton } from "../components/ui/StateViews";
import { formatTs } from "../lib/utils";

export function SourcesPage() {
  const qc = useQueryClient();
  const sources = useQuery({ queryKey: ["sources"], queryFn: api.listSources, refetchInterval: 60000 });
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
      {sources.isLoading && <Skeleton className="h-64" />}
      {sources.isError && <ErrorState message="Could not load source registry" onRetry={() => sources.refetch()} />}
      {sources.data?.length === 0 && <EmptyState title="No registered sources" />}
      {sources.data && sources.data.length > 0 && (
        <div className="panel divide-y divide-[var(--border)]">
          {sources.data.map((source) => (
            <article key={source.name} className="p-4 flex flex-wrap items-center gap-3">
              <div className="min-w-0 flex-1"><p className="font-medium text-sm">{source.name}</p><p className="text-xs text-[var(--text-muted)]">{source.description || "No description"}</p>{source.last_error && <p className="text-xs text-red-400 mt-1">{source.last_error}</p>}</div>
              <Badge className={source.available ? "text-accent border-accent/40" : "text-amber-300 border-amber-300/40"}>{source.available ? "Available" : "Not verified"}</Badge>
              <span className="text-xs text-[var(--text-muted)]">{formatTs(source.last_check)}</span>
            </article>
          ))}
        </div>
      )}
      {refresh.isError && <p className="text-sm text-red-400">Could not refresh registry metadata.</p>}
    </div>
  );
}
