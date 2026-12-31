import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { Badge, EmptyState, ErrorState, Skeleton } from "../components/ui/StateViews";
import { formatTs, severityColor } from "../lib/utils";

export function MonitoringPage() {
  const { orgId } = useRequireOrg();
  const [hours, setHours] = useState(168);
  const [selectedAssetId, setSelectedAssetId] = useState("");
  const [cadenceTier, setCadenceTier] = useState("standard");
  const [scheduleMode, setScheduleMode] = useState("passive");
  const qc = useQueryClient();
  const assets = useQuery({
    queryKey: ["monitoring-assets", orgId],
    queryFn: () => api.listAssets(orgId, { page: 1, page_size: 250, sort: "kind", order: "asc" }),
  });
  const schedules = useQuery({
    queryKey: ["monitoring-schedules", orgId],
    queryFn: () => api.listMonitoringSchedules(orgId),
    refetchInterval: 30000,
  });
  const serviceAvailability = useQuery({
    queryKey: ["service-availability", orgId, hours],
    queryFn: () => api.serviceAvailability(orgId, hours, 500),
    refetchInterval: 30000,
  });
  const workerHealth = useQuery({
    queryKey: ["worker-health"],
    queryFn: () => api.workerHealth(),
    refetchInterval: 5000,
  });
  const selectedAsset = assets.data?.items.find((asset) => asset.id === Number(selectedAssetId));
  const endpointSchedule = selectedAsset?.kind === "service" || selectedAsset?.kind === "certificate";
  const createSchedule = useMutation({
    mutationFn: () => api.createMonitoringSchedule(Number(selectedAssetId), {
      cadence_tier: cadenceTier,
      mode: endpointSchedule ? "active" : scheduleMode,
    }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["monitoring-schedules", orgId] });
      qc.invalidateQueries({ queryKey: ["monitoring-assets", orgId] });
    },
  });
  const deleteSchedule = useMutation({
    mutationFn: (assetId: number) => api.deleteMonitoringSchedule(assetId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["monitoring-schedules", orgId] }),
  });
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
  const oldestQueuedAge = workerHealth.data?.queue.oldest_queued_age_seconds;
  const oldestQueuedLabel = oldestQueuedAge == null
    ? "—"
    : oldestQueuedAge < 60
      ? `${Math.round(oldestQueuedAge)}s`
      : oldestQueuedAge < 3600
        ? `${Math.floor(oldestQueuedAge / 60)}m`
        : `${Math.floor(oldestQueuedAge / 3600)}h ${Math.floor((oldestQueuedAge % 3600) / 60)}m`;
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
      <section className="panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">Scheduler and worker health</h2>
            <p className="text-xs text-[var(--text-muted)]">Local process · refreshes every 5 seconds</p>
          </div>
          {workerHealth.data && (
            <Badge className={workerHealth.data.scheduler.running ? "text-accent" : "text-red-400"}>
              {workerHealth.data.scheduler.running ? "Scheduler running" : "Scheduler stopped"}
            </Badge>
          )}
        </div>
        {workerHealth.isLoading && <Skeleton className="h-20" />}
        {workerHealth.isError && (
          <ErrorState message="Could not load worker health" onRetry={() => workerHealth.refetch()} />
        )}
        {workerHealth.data && (
          <>
            <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
              <div>
                <p className="label">Active workers</p>
                <p className="text-xl font-semibold tabular-nums">{workerHealth.data.workers.active_count}</p>
              </div>
              <div>
                <p className="label">Queued / due scans</p>
                <p className="text-xl font-semibold tabular-nums">
                  {workerHealth.data.queue.queued} / {workerHealth.data.queue.due}
                </p>
              </div>
              <div>
                <p className="label">Running scans</p>
                <p className="text-xl font-semibold tabular-nums">{workerHealth.data.queue.running}</p>
              </div>
              <div>
                <p className="label">Expired leases</p>
                <p className={`text-xl font-semibold tabular-nums ${workerHealth.data.queue.expired_leases ? "text-red-400" : ""}`}>
                  {workerHealth.data.queue.expired_leases}
                </p>
              </div>
              <div>
                <p className="label">Oldest queued</p>
                <p className="text-xl font-semibold tabular-nums">{oldestQueuedLabel}</p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[var(--border)] pt-3 text-xs text-[var(--text-muted)]">
              <span>
                Last scheduler tick: {workerHealth.data.scheduler.last_success_at
                  ? formatTs(workerHealth.data.scheduler.last_success_at)
                  : "not yet"}
              </span>
              <span>Poll: {workerHealth.data.scheduler.poll_seconds}s</span>
              {workerHealth.data.scheduler.last_error && (
                <span className="text-red-400">
                  Last scheduler error: {workerHealth.data.scheduler.last_error}
                </span>
              )}
            </div>
          </>
        )}
      </section>
      <section className="panel p-4 space-y-3">
        <div>
          <h2 className="text-base font-semibold">Service availability and latency</h2>
          <p className="text-xs text-[var(--text-muted)]">
            Measured TCP/TLS samples only. This is the share of observed probes, not synthetic uptime between scans.
          </p>
        </div>
        {serviceAvailability.isLoading && <Skeleton className="h-20" />}
        {serviceAvailability.isError && (
          <ErrorState message="Could not load service availability" onRetry={() => serviceAvailability.refetch()} />
        )}
        {serviceAvailability.data && (
          <>
            <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
              <div><p className="label">Samples</p><p className="text-xl font-semibold tabular-nums">{serviceAvailability.data.summary.sample_count}</p></div>
              <div><p className="label">Reachable samples</p><p className="text-xl font-semibold tabular-nums">{serviceAvailability.data.summary.availability_percent == null ? "—" : `${serviceAvailability.data.summary.availability_percent.toFixed(1)}%`}</p></div>
              <div><p className="label">p50 probe</p><p className="text-xl font-semibold tabular-nums">{serviceAvailability.data.summary.p50_ms == null ? "—" : `${serviceAvailability.data.summary.p50_ms.toFixed(1)} ms`}</p></div>
              <div><p className="label">p95 probe</p><p className="text-xl font-semibold tabular-nums">{serviceAvailability.data.summary.p95_ms == null ? "—" : `${serviceAvailability.data.summary.p95_ms.toFixed(1)} ms`}</p></div>
              <div><p className="label">TLS invalid / error</p><p className="text-xl font-semibold tabular-nums">{serviceAvailability.data.summary.tls_invalid_count} / {serviceAvailability.data.summary.tls_error_count}</p></div>
            </div>
            {serviceAvailability.data.truncated && (
              <p className="text-xs text-amber-300">Showing the latest 500 samples; summary is calculated over the returned sample window.</p>
            )}
            {serviceAvailability.data.services.length === 0 && (
              <EmptyState title="No service probes recorded" description="Samples appear after a scheduled or operator-started VERIFIED-only TCP/TLS check." />
            )}
            {serviceAvailability.data.services.map((item) => (
              <div key={item.service_asset_id} className="flex flex-wrap items-center gap-3 border-t border-[var(--border)] pt-3">
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-mono break-all">{item.service_value}</p>
                  <p className="text-xs text-[var(--text-muted)]">
                    {item.sample_count} sample(s) · {item.reachable_count} reachable · last {formatTs(item.last_checked)}
                  </p>
                </div>
                <Badge className={item.availability_percent == null ? "" : item.availability_percent >= 99 ? "text-accent" : "text-amber-300"}>
                  {item.availability_percent == null ? "—" : `${item.availability_percent.toFixed(1)}% observed reachable`}
                </Badge>
                <span className="text-xs text-[var(--text-muted)]">
                  p95 {item.p95_ms == null ? "—" : `${item.p95_ms.toFixed(1)} ms`}
                </span>
              </div>
            ))}
          </>
        )}
      </section>

      <section className="panel p-4 space-y-3">
        <div>
          <h2 className="text-base font-semibold">Scheduled monitoring</h2>
          <p className="text-sm text-[var(--text-muted)]">
            Schedules are durable. Active service and certificate checks require both the service and its parent IP to be VERIFIED.
          </p>
        </div>
        <div className="grid gap-2 md:grid-cols-[minmax(0,2fr)_1fr_1fr_auto]">
          <select
            className="input"
            value={selectedAssetId}
            onChange={(event) => {
              const value = event.target.value;
              setSelectedAssetId(value);
              const asset = assets.data?.items.find((item) => item.id === Number(value));
              if (asset?.kind === "service" || asset?.kind === "certificate") setScheduleMode("active");
            }}
          >
            <option value="">Choose an asset…</option>
            {assets.data?.items.map((asset) => (
              <option key={asset.id} value={asset.id}>
                {asset.kind} · {asset.value} · {asset.scope}
              </option>
            ))}
          </select>
          <select className="input" value={cadenceTier} onChange={(event) => setCadenceTier(event.target.value)}>
            <option value="critical">Critical · 1 hour</option>
            <option value="high">High · 6 hours</option>
            <option value="standard">Standard · 24 hours</option>
          </select>
          <select
            className="input"
            value={endpointSchedule ? "active" : scheduleMode}
            disabled={endpointSchedule}
            onChange={(event) => setScheduleMode(event.target.value)}
          >
            <option value="passive">Passive</option>
            <option value="active">Active</option>
          </select>
          <button
            className="btn-primary"
            type="button"
            disabled={!selectedAssetId || createSchedule.isPending}
            onClick={() => createSchedule.mutate()}
          >
            {createSchedule.isPending ? "Saving…" : "Create"}
          </button>
        </div>
        {assets.isError && <p className="text-sm text-red-400">Could not load assets for scheduling.</p>}
        {createSchedule.isError && <p className="text-sm text-red-400">{createSchedule.error.message}</p>}
        {createSchedule.isSuccess && <p className="text-sm text-accent">Schedule saved.</p>}
        {schedules.isLoading && <Skeleton className="h-20" />}
        {schedules.isError && <ErrorState message="Could not load schedules" onRetry={() => schedules.refetch()} />}
        {schedules.data?.length === 0 && <p className="text-sm text-[var(--text-muted)]">No schedules configured.</p>}
        {schedules.data?.map((schedule) => (
          <div key={schedule.id} className="flex flex-wrap items-center gap-3 border-t border-[var(--border)] pt-3">
            <Badge>{schedule.asset_kind}</Badge>
            <div className="min-w-0 flex-1">
              <p className="text-sm font-mono break-all">{schedule.asset_value}</p>
              <p className="text-xs text-[var(--text-muted)]">
                {schedule.cadence_tier} · {schedule.mode} · next {formatTs(schedule.next_run_at)}
                {schedule.last_run_status ? ` · last run: ${schedule.last_run_status}` : ""}
              </p>
            </div>
            <button
              className="btn-ghost"
              type="button"
              disabled={deleteSchedule.isPending}
              onClick={() => deleteSchedule.mutate(schedule.asset_id)}
            >
              Remove
            </button>
          </div>
        ))}
        {deleteSchedule.isError && <p className="text-sm text-red-400">{deleteSchedule.error.message}</p>}
      </section>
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
