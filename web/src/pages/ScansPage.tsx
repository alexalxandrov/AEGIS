import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Play, RefreshCw, XCircle } from "lucide-react";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { Badge, EmptyState, ErrorState, Skeleton } from "../components/ui/StateViews";
import { formatTs } from "../lib/utils";

function SourceEvaluationDetails({ runId }: { runId: number }) {
  const detail = useQuery({
    queryKey: ["scan-detail", runId],
    queryFn: () => api.getScan(runId),
  });

  if (detail.isLoading) return <Skeleton className="h-20" />;
  if (detail.isError || !detail.data) {
    return <p className="text-xs text-red-400">Could not load source evaluation details.</p>;
  }
  const evaluations = detail.data.source_evaluations ?? [];
  if (!evaluations.length) {
    return (
      <p className="text-xs text-[var(--text-muted)]">
        No source evaluation records were produced for this run.
      </p>
    );
  }

  return (
    <div className="space-y-2 rounded border border-[var(--border)] p-3">
      <h4 className="text-xs font-semibold">Source coverage ledger</h4>
      {evaluations.map((evaluation) => (
        <div key={evaluation.id} className="space-y-1.5 border-t border-[var(--border)] pt-2 first:border-0 first:pt-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge>{evaluation.source}</Badge>
            <Badge>{evaluation.status}</Badge>
            <span className="font-mono text-xs text-[var(--text-muted)]">
              {evaluation.dataset_key}
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5 text-xs">
            <Badge>{evaluation.asset_ids.length} scoped assets</Badge>
            <Badge className={
              evaluation.coverage_complete
                ? "text-teal-300 border-teal-300/40 bg-teal-300/10"
                : "text-[var(--text-muted)] border-[var(--border)]"
            }>
              {evaluation.coverage_complete ? "coverage complete" : "coverage unverified"}
            </Badge>
            <Badge className={
              evaluation.absence_authoritative
                ? "text-amber-300 border-amber-300/40 bg-amber-300/10"
                : "text-[var(--text-muted)] border-[var(--border)]"
            }>
              {evaluation.absence_authoritative ? "absence authority" : "no absence authority"}
            </Badge>
          </div>
          {typeof evaluation.details?.reason === "string" && (
            <p className="text-xs text-[var(--text-muted)]">{evaluation.details.reason}</p>
          )}
          <p className="text-[11px] text-[var(--text-muted)]">
            Finished: {formatTs(evaluation.finished)}
          </p>
        </div>
      ))}
      <p className="text-xs text-[var(--text-muted)]">
        Execution records are not proof of absence. Findings are never closed by an incomplete or non-authoritative source result.
      </p>
    </div>
  );
}

export function ScansPage() {
  const { orgId } = useRequireOrg();
  const qc = useQueryClient();
  const [expandedRunId, setExpandedRunId] = useState<number | null>(null);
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
                <div>
                  <button
                    type="button"
                    className="btn-ghost text-xs"
                    onClick={() => setExpandedRunId(expandedRunId === run.id ? null : run.id)}
                    aria-expanded={expandedRunId === run.id}
                  >
                    {expandedRunId === run.id ? "Hide" : "Show"} source coverage ledger
                  </button>
                </div>
                {expandedRunId === run.id && <SourceEvaluationDetails runId={run.id} />}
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
