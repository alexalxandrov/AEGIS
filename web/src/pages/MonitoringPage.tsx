import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { Badge, EmptyState, ErrorState, Skeleton } from "../components/ui/StateViews";
import { formatTs, severityColor } from "../lib/utils";

export function MonitoringPage() {
  const { orgId } = useRequireOrg();
  const [hours, setHours] = useState(168);
  const qc = useQueryClient();
  const events = useQuery({
    queryKey: ["changes", orgId, hours],
    queryFn: () => api.changes(orgId, hours),
    refetchInterval: 30000,
  });
  const changes = useQuery({
    queryKey: ["diff", orgId, hours],
    queryFn: () => api.diff(orgId, hours),
  });
  const baseline = useMutation({
    mutationFn: () => api.baseline(orgId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["changes", orgId] });
      qc.invalidateQueries({ queryKey: ["diff", orgId] });
      qc.invalidateQueries({ queryKey: ["overview", orgId] });
    },
  });
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Monitoring</h1>
          <p className="text-sm text-[var(--text-muted)]">Observed changes and baseline review</p>
        </div>
        <div className="flex gap-2">
          <select className="input" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value={24}>24 hours</option>
            <option value={168}>7 days</option>
            <option value={720}>30 days</option>
          </select>
          <button className="btn-ghost" type="button" disabled={baseline.isPending} onClick={() => baseline.mutate()}>Set baseline</button>
        </div>
      </div>
      {baseline.isSuccess && <p className="text-xs text-accent">Baseline saved. Findings updated: {baseline.data.baselined}</p>}
      {baseline.isError && <p className="text-xs text-red-400">Could not save baseline.</p>}
      <div className="grid md:grid-cols-3 gap-3">
        <div className="panel p-4"><p className="label">Recorded changes</p><p className="text-2xl font-semibold tabular-nums">{events.data?.total ?? "—"}</p></div>
        <div className="panel p-4"><p className="label">Current differences</p><p className="text-2xl font-semibold tabular-nums">{changes.data?.count ?? "—"}</p></div>
        <div className="panel p-4"><p className="label">Window</p><p className="text-2xl font-semibold tabular-nums">{hours}h</p></div>
      </div>
      {events.isLoading && <Skeleton className="h-64" />}
      {events.isError && <ErrorState message="Could not load monitoring events" onRetry={() => events.refetch()} />}
      {events.data?.items.length === 0 && <EmptyState title="No recorded changes" description="Changes appear when a source reports a different value." />}
      {events.data && events.data.items.length > 0 && (
        <section className="panel divide-y divide-[var(--border)]">
          {events.data.items.map((event) => (
            <article key={event.id} className="p-4 flex flex-wrap items-start gap-3">
              <Badge>{event.kind}</Badge>
              <div className="min-w-0 flex-1">
                <p className="text-sm">{event.text || "Change recorded"}</p>
                <p className="mt-1 text-xs font-mono text-[var(--text-muted)]">{event.asset_value || ("asset:" + (event.asset_id ?? "unknown"))}</p>
              </div>
              <time className="text-xs text-[var(--text-muted)]">{formatTs(event.created)}</time>
            </article>
          ))}
        </section>
      )}
      {changes.data?.events?.length ? (
        <section className="space-y-2">
          <h2 className="text-base font-semibold">Diff details</h2>
          <div className="panel divide-y divide-[var(--border)]">
            {changes.data.events.map((event, index) => (
              <div key={event.id ?? index} className="p-3 flex items-center gap-3">
                <Badge className={severityColor(event.severity || "info")}>{event.severity || "info"}</Badge>
                <div><p className="text-sm">{event.text}</p><p className="text-xs text-[var(--text-muted)]">{event.kind}</p></div>
              </div>
            ))}
          </div>
        </section>
      ) : null}
    </div>
  );
}
