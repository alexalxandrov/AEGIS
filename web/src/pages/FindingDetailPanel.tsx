import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { Badge, Skeleton } from "../components/ui/StateViews";
import {
  classificationColor,
  formatTs,
  freshnessColor,
  revalidationColor,
  severityColor,
} from "../lib/utils";

export function FindingDetailPanel({ findingId }: { findingId: number }) {
  const { orgId } = useRequireOrg();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { data, isLoading, isError } = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => api.getFinding(findingId),
  });
  const history = useQuery({
    queryKey: ["finding-history", findingId],
    queryFn: () => api.getFindingHistory(findingId),
  });

  const [remediationOwner, setRemediationOwner] = useState("");
  const [proposedAction, setProposedAction] = useState("");
  const remediations = useQuery({
    queryKey: ["remediations", findingId],
    queryFn: () => api.listRemediations(findingId),
  });
  const createRemediation = useMutation({
    mutationFn: () => api.createRemediation(findingId, {
      owner: remediationOwner.trim(),
      proposed_action: proposedAction.trim(),
    }),
    onSuccess: () => {
      setRemediationOwner("");
      setProposedAction("");
      queryClient.invalidateQueries({ queryKey: ["remediations", findingId] });
    },
  });
  const updateRemediation = useMutation({
    mutationFn: (input: { id: number; status: string; note?: string }) =>
      api.updateRemediation(input.id, { status: input.status, note: input.note }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["remediations", findingId] }),
  });
  const verifyRemediation = useMutation({
    mutationFn: (id: number) => api.verifyRemediation(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["remediations", findingId] });
      queryClient.invalidateQueries({ queryKey: ["finding", findingId] });
      queryClient.invalidateQueries({ queryKey: ["finding-history", findingId] });
      queryClient.invalidateQueries({ queryKey: ["scans", orgId] });
    },
  });
  const mutation = useMutation({
    mutationFn: (state: string) => api.setFindingState(findingId, state),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["finding", findingId] });
      queryClient.invalidateQueries({ queryKey: ["finding-history", findingId] });
      queryClient.invalidateQueries({ queryKey: ["findings", orgId] });
      queryClient.invalidateQueries({ queryKey: ["overview", orgId] });
    },
  });

  const revalidationMutation = useMutation({
    mutationFn: () => api.revalidateFinding(findingId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["finding", findingId] });
      queryClient.invalidateQueries({ queryKey: ["finding-history", findingId] });
      queryClient.invalidateQueries({ queryKey: ["findings", orgId] });
      queryClient.invalidateQueries({ queryKey: ["scans", orgId] });
    },
  });

  if (isLoading) return <Skeleton className="fixed inset-y-0 right-0 z-40 m-4 h-auto w-full max-w-xl" />;
  if (isError || !data) return null;

  const classification = data.classification ?? "unclassified";
  const proofClass = data.proof_class ?? "unclassified";
  const freshness = data.evidence_freshness ?? "unknown";
  const revalidation = data.revalidation_status ?? "unknown";
  const historyItems = history.data?.items ?? [];

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/40" role="dialog" aria-modal="true">
      <div className="panel m-0 h-full w-full max-w-xl space-y-5 overflow-auto rounded-none border-l p-6 shadow-xl">
        <header className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="label">Finding #{data.id}</p>
            <h2 className="mt-1 break-words text-xl font-semibold">{data.text}</h2>
            <div className="mt-2 flex flex-wrap gap-2">
              <Badge className={severityColor(data.severity)}>{data.severity}</Badge>
              <Badge>{data.state}</Badge>
              <Badge>{data.kind}</Badge>
              <Badge className={classificationColor(classification)}>{classification}</Badge>
              <Badge className={freshnessColor(freshness)}>evidence {freshness}</Badge>
              <Badge className={revalidationColor(revalidation)}>
                revalidation {revalidation}
              </Badge>
            </div>
          </div>
          <button
            type="button"
            className="btn-ghost p-2"
            aria-label="Close"
            onClick={() => navigate(`/orgs/${orgId}/findings`)}
          >
            <X className="h-5 w-5" />
          </button>
        </header>

        <section className="space-y-2">
          <h3 className="text-sm font-semibold">Affected asset</h3>
          {data.asset_value ? (
            <Link className="font-mono text-sm text-accent hover:underline" to={`/orgs/${orgId}/assets/${data.asset_id}`}>
              {data.asset_value}
            </Link>
          ) : <p className="text-sm text-[var(--text-muted)]">Asset reference unavailable</p>}
          {data.asset_scope && <p className="text-xs text-[var(--text-muted)]">Scope: {data.asset_scope}</p>}
        </section>

        <section className="space-y-3 rounded border border-[var(--border)] p-3">
          <h3 className="text-sm font-semibold">Classification and lifecycle</h3>
          <div className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div>
              <p className="text-[var(--text-muted)]">Proof class</p>
              <p className="mt-1 break-words">{proofClass}</p>
            </div>
            <div>
              <p className="text-[var(--text-muted)]">Rule version</p>
              <p className="mt-1 font-mono">{data.rule_version ?? "1"}</p>
            </div>
            <div>
              <p className="text-[var(--text-muted)]">Occurrences</p>
              <p className="mt-1">{data.occurrence_count ?? 1}</p>
            </div>
            <div>
              <p className="text-[var(--text-muted)]">Evidence</p>
              <p className="mt-1">{data.evidence_count ?? 0} verified / {data.evidence_ids_total ?? 0} referenced</p>
            </div>
            <div>
              <p className="text-[var(--text-muted)]">First seen</p>
              <p className="mt-1">{formatTs(data.first_seen)}</p>
            </div>
            <div>
              <p className="text-[var(--text-muted)]">Last seen</p>
              <p className="mt-1">{formatTs(data.last_seen)}</p>
            </div>
          </div>
          {data.evidence_sources?.length ? (
            <div className="flex flex-wrap gap-1.5">
              {data.evidence_sources.map((source) => <Badge key={source}>{source}</Badge>)}
            </div>
          ) : (
            <p className="text-xs text-[var(--text-muted)]">No verified evidence source is attached.</p>
          )}
          <p className="text-xs text-[var(--text-muted)]">
            Evidence freshness is metadata only. An expired or unavailable observation does not automatically resolve this finding.
            {revalidation === "required" && " All supporting evidence has expired; revalidate this condition before treating it as current."}
            {revalidation === "partial" && " Some supporting evidence has expired; refresh the expired sources before relying on the full assessment."}
            {revalidation === "unknown" && " Evidence coverage is incomplete or freshness is unknown; do not infer that the finding is current or cleared."}
          </p>
        </section>

        {data.evidence_refs_complete &&
          (data.evidence_count ?? 0) > 0 &&
          data.state !== "accepted" &&
          data.state !== "false_positive" &&
          data.state !== "resolved" &&
          revalidation !== "current" && (
            <section className="space-y-2 rounded border border-[var(--border)] p-3">
              <div>
                <h3 className="text-sm font-semibold">Revalidate evidence</h3>
                <p className="mt-1 text-xs text-[var(--text-muted)]">
                  Queue a passive scan for this asset and supported evidence sources only.
                  Active web/TLS probes, crawling and port scans are never started here.
                  TTL expiry requests a new check; it does not itself resolve a finding.
                </p>
              </div>
              <button
                type="button"
                className="btn-ghost"
                disabled={revalidationMutation.isPending}
                onClick={() => revalidationMutation.mutate()}
              >
                {revalidationMutation.isPending ? "Queueing…" : "Queue passive revalidation"}
              </button>
              {revalidationMutation.isSuccess && (
                <div className="space-y-1 text-xs">
                  <p className="text-accent">
                    {revalidationMutation.data.already_queued ? "A revalidation scan is already queued." : "Passive revalidation queued."}
                    {" "}Scan #{revalidationMutation.data.run_id}
                  </p>
                  <p className="text-[var(--text-muted)]">
                    Sources: {revalidationMutation.data.sources.join(", ")}
                  </p>
                  {revalidationMutation.data.unsupported_sources.length > 0 && (
                    <p className="text-amber-400">
                      Not included (unsupported or active-only): {revalidationMutation.data.unsupported_sources.join(", ")}
                    </p>
                  )}
                </div>
              )}
              {revalidationMutation.isError && (
                <p className="text-xs text-red-400">
                  Passive revalidation was not queued. Evidence must be complete and asset-scoped, and at least one supported passive source must be available. Active-only sources require the explicit scan workflow.
                </p>
              )}
            </section>
          )}

        <section className="space-y-3 rounded border border-[var(--border)] p-3">
          <div>
            <h3 className="text-sm font-semibold">Remediation workflow</h3>
            <p className="mt-1 text-xs text-[var(--text-muted)]">
              Record the proposed change, mark it as applied but unverified, then request a passive check.
              A remediation is verified only when a source-specific, complete proof from that exact run resolves the finding.
            </p>
          </div>
          {remediations.isLoading && <Skeleton className="h-16" />}
          {remediations.isError && (
            <p className="text-xs text-red-400">Remediation records are unavailable.</p>
          )}
          {(remediations.data?.items ?? []).map((item) => (
            <div key={item.id} className="space-y-2 rounded border border-[var(--border)] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs font-semibold">Remediation #{item.id}</p>
                <Badge>{item.status.replace(/_/g, " ")}</Badge>
              </div>
              {item.owner && <p className="text-xs text-[var(--text-muted)]">Owner: {item.owner}</p>}
              <p className="whitespace-pre-wrap text-sm">{item.proposed_action}</p>
              {item.verification_note && (
                <p className="text-xs text-[var(--text-muted)]">{item.verification_note}</p>
              )}
              {item.verification_run_id && (
                <p className="text-xs text-[var(--text-muted)]">
                  Verification scan #{item.verification_run_id}
                </p>
              )}
              {item.verified_source_evaluation_id && (
                <p className="text-xs text-accent">
                  Verified by source evaluation #{item.verified_source_evaluation_id}
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                {item.status === "planned" && (
                  <button
                    type="button"
                    className="btn-ghost"
                    disabled={updateRemediation.isPending}
                    onClick={() => updateRemediation.mutate({
                      id: item.id, status: "fixed_unverified",
                      note: "Operator marked the proposed change as applied; verification is still required.",
                    })}
                  >
                    Mark fixed (unverified)
                  </button>
                )}
                {["failed", "stale"].includes(item.status) && (
                  <button
                    type="button"
                    className="btn-ghost"
                    disabled={updateRemediation.isPending}
                    onClick={() => updateRemediation.mutate({
                      id: item.id, status: "fixed_unverified",
                      note: "Operator confirms the change remains applied; queue another verification.",
                    })}
                  >
                    Retry verification
                  </button>
                )}
                {item.status === "fixed_unverified" && (
                  <button
                    type="button"
                    className="btn-primary"
                    disabled={verifyRemediation.isPending}
                    onClick={() => verifyRemediation.mutate(item.id)}
                  >
                    {verifyRemediation.isPending ? "Queueing…" : "Verify with passive scan"}
                  </button>
                )}
                {["planned", "fixed_unverified", "failed", "stale"].includes(item.status) && (
                  <button
                    type="button"
                    className="btn-ghost"
                    disabled={updateRemediation.isPending}
                    onClick={() => updateRemediation.mutate({
                      id: item.id, status: "cancelled", note: "Cancelled by operator.",
                    })}
                  >
                    Cancel
                  </button>
                )}
              </div>
              <a
                className="text-xs text-accent hover:underline"
                href={"/api/remediations/" + item.id + "/history"}
                target="_blank"
                rel="noreferrer"
              >
                Open audit history
              </a>
            </div>
          ))}
          {(!remediations.data?.items?.length) &&
            !remediations.isLoading &&
            ["open", "baseline"].includes(data.state) && (
              <form
                className="space-y-2"
                onSubmit={(event) => {
                  event.preventDefault();
                  if (proposedAction.trim()) createRemediation.mutate();
                }}
              >
                <label className="block space-y-1 text-xs">
                  <span className="text-[var(--text-muted)]">Owner (optional)</span>
                  <input
                    className="input w-full"
                    value={remediationOwner}
                    onChange={(event) => setRemediationOwner(event.target.value)}
                    maxLength={120}
                    placeholder="Person or team"
                  />
                </label>
                <label className="block space-y-1 text-xs">
                  <span className="text-[var(--text-muted)]">Proposed remediation action</span>
                  <textarea
                    className="input min-h-20 w-full"
                    value={proposedAction}
                    onChange={(event) => setProposedAction(event.target.value)}
                    maxLength={4000}
                    required
                    placeholder="Describe the change to be made outside AEGIS."
                  />
                </label>
                <button
                  type="submit"
                  className="btn-ghost"
                  disabled={createRemediation.isPending || !proposedAction.trim()}
                >
                  {createRemediation.isPending ? "Saving…" : "Create remediation plan"}
                </button>
              </form>
            )}
          {createRemediation.isError && (
            <p className="text-xs text-red-400">Could not create a remediation plan.</p>
          )}
          {updateRemediation.isError && (
            <p className="text-xs text-red-400">The remediation status could not be changed.</p>
          )}
          {verifyRemediation.isError && (
            <p className="text-xs text-red-400">
              Verification was not queued. It requires an open finding with complete supported passive evidence.
            </p>
          )}
        </section>

        <section className="space-y-2">
          <h3 className="text-sm font-semibold">Evidence references</h3>
          {data.observations?.length ? (
            <ul className="space-y-2">
              {data.observations.map((observation) => {
                const reference = data.evidence_refs?.find((item) => item.id === observation.id);
                return (
                  <li key={observation.id} className="rounded border border-[var(--border)] p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="font-mono text-xs text-accent">
                        observation:{observation.id} · {observation.source}/{observation.key}
                      </p>
                      <Badge className={freshnessColor(reference?.freshness)}>
                        {reference?.freshness ?? "unknown"}
                      </Badge>
                    </div>
                    <p className="mt-1 text-xs text-[var(--text-muted)]">
                      Last confirmed: {formatTs(reference?.last_confirmed)}
                      {reference?.ttl != null ? ` · TTL: ${reference.ttl}s` : " · TTL unknown"}
                      {reference?.expires_at != null ? ` · Expires: ${formatTs(reference.expires_at)}` : ""}
                    </p>
                    <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-words text-xs text-[var(--text-muted)]">
                      {observation.payload_json ?? "No stored payload"}
                    </pre>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="text-sm text-amber-400">
              No observation references were returned. Review the finding before treating it as confirmed.
            </p>
          )}
          {data.evidence_refs_truncated && (
            <p className="text-xs text-[var(--text-muted)]">
              Evidence references are capped in this response; more IDs exist in the stored finding.
            </p>
          )}
        </section>

        <section className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">Finding history</h3>
            <span className="text-xs text-[var(--text-muted)]">
              {historyItems.length} recent events
            </span>
          </div>
          {history.isLoading && <Skeleton className="h-24" />}
          {history.isError && (
            <p className="text-xs text-[var(--text-muted)]">History is unavailable.</p>
          )}
          {historyItems.length ? (
            <ol className="space-y-2">
              {historyItems.map((event) => (
                <li key={event.id} className="rounded border border-[var(--border)] p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Badge>{event.event_type.replace(/_/g, " ")}</Badge>
                    <span className="text-xs text-[var(--text-muted)]">{formatTs(event.observed_at)}</span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {event.previous_state && event.new_state && (
                      <Badge>{event.previous_state} → {event.new_state}</Badge>
                    )}
                    {event.severity && <Badge className={severityColor(event.severity)}>{event.severity}</Badge>}
                    {event.classification && (
                      <Badge className={classificationColor(event.classification)}>
                        {event.classification}
                      </Badge>
                    )}
                    {event.rule_version && <Badge>rule {event.rule_version}</Badge>}
                    {typeof event.occurrence_count === "number" && event.occurrence_count > 1 && (
                      <Badge>occurrence {event.occurrence_count}</Badge>
                    )}
                  </div>
                  {event.text && <p className="mt-2 text-xs">{event.text}</p>}
                  {event.note && <p className="mt-1 text-xs text-[var(--text-muted)]">Note: {event.note}</p>}
                  <p className="mt-2 text-xs text-[var(--text-muted)]">
                    {event.evidence_obs_ids?.length ?? 0} verified evidence refs in this event
                  </p>
                </li>
              ))}
            </ol>
          ) : !history.isLoading && (
            <p className="text-xs text-[var(--text-muted)]">No history events available.</p>
          )}
          {history.data?.has_more && (
            <p className="text-xs text-[var(--text-muted)]">
              Showing the newest 20 events. Older events remain available through the history cursor.
            </p>
          )}
        </section>

        <section className="space-y-2">
          <h3 className="text-sm font-semibold">Workflow state</h3>
          <div className="flex flex-wrap gap-2">
            {["open", "accepted", "resolved", "false_positive"].map((state) => (
              <button
                key={state}
                type="button"
                className={state === data.state ? "btn-primary" : "btn-ghost"}
                disabled={mutation.isPending || state === data.state}
                onClick={() => mutation.mutate(state)}
              >
                {state.replace("_", " ")}
              </button>
            ))}
          </div>
          {mutation.isError && <p className="text-sm text-red-400">Could not update finding state.</p>}
        </section>
      </div>
    </div>
  );
}
