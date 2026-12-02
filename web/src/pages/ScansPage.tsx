import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Play, RefreshCw, XCircle } from "lucide-react";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { Badge, EmptyState, ErrorState, Skeleton } from "../components/ui/StateViews";
import { formatTs } from "../lib/utils";

export function ScansPage() {
  const { orgId } = useRequireOrg();
  const qc = useQueryClient();
  const scans = useQuery({
    queryKey: ["scans", orgId],
    queryFn: () => api.listScans(orgId, 100),
    refetchInterval: (query) => query.state.data?.some((run) => ["queued", "running"].includes(run.status)) ? 3000 : 15000,
  });
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["scans", orgId] });
    qc.invalidateQueries({ queryKey: ["overview", orgId] });
  };
  const create = useMutation({
    mutationFn: () => api.createScan({ org_id: orgId, mode: "passive", confirm_active: false }),
    onSuccess: refresh,
  });
  const cancel = useMutation({
    mutationFn: (id: number) => api.cancelScan(id),
    onSuccess: refresh,
  });
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap justify-between items-end gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Scan history</h1>
          <p className="text-sm text-[var(--text-muted)]">Passive collection runs. Active scans are disabled in this interface.</p>
        </div>
        <button type="button" className="btn-primary" disabled={create.isPending} onClick={() => create.mutate()}>
          <Play className="w-4 h-4" /> Start passive scan
        </button>
      </div>
      {create.isError && <p className="text-sm text-red-400">Could not start a passive run. Check source configuration.</p>}
      {scans.isLoading && <Skeleton className="h-64" />}
      {scans.isError && <ErrorState message="Could not load scan history" onRetry={() => scans.refetch()} />}
      {scans.data?.length === 0 && <EmptyState title="No scan runs" description="Start a passive scan to collect source data." />}
      {scans.data && scans.data.length > 0 && (
        <div className="panel divide-y divide-[var(--border)]">
          {scans.data.map((run) => {
            const running = ["queued", "running"].includes(run.status);
            const percent = run.progress_total ? Math.min(100, 100 * (run.progress_done || 0) / run.progress_total) : 0;
            return (
              <article key={run.id} className="p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm">Run #{run.id}</span>
                    <Badge>{run.mode}</Badge>
                    <Badge>{run.status}</Badge>
                  </div>
                  {running && <button type="button" className="btn-ghost" disabled={cancel.isPending} onClick={() => cancel.mutate(run.id)}><XCircle className="w-4 h-4" /> Cancel</button>}
                </div>
                <div className="grid sm:grid-cols-3 gap-3 text-xs">
                  <div><p className="label">Created</p><p>{formatTs(run.created)}</p></div>
                  <div><p className="label">Stage</p><p>{run.stage || "—"}</p></div>
                  <div><p className="label">Progress</p><p>{run.progress_done || 0} / {run.progress_total || 0}</p></div>
                </div>
                {run.progress_total ? <div className="h-1.5 rounded bg-[var(--bg-elevated)] overflow-hidden"><div className="h-full bg-accent" style={{ width: percent + "%" }} /></div> : null}
                {run.message && <p className="text-xs text-[var(--text-muted)]">{run.message}</p>}
                {run.error && <p className="text-xs text-red-400">{run.error}</p>}
                {run.tasks?.length ? <div className="flex flex-wrap gap-1.5">{run.tasks.map((task) => <Badge key={task.id}>{task.source}: {task.status}</Badge>)}</div> : null}
              </article>
            );
          })}
        </div>
      )}
      {cancel.isError && <p className="text-sm text-red-400">Cancellation request failed.</p>}
      <button type="button" className="btn-ghost" onClick={() => scans.refetch()}><RefreshCw className="w-4 h-4" /> Refresh</button>
    </div>
  );
}
