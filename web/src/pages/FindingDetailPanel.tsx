import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { Badge, Skeleton } from "../components/ui/StateViews";
import { severityColor } from "../lib/utils";

export function FindingDetailPanel({ findingId }: { findingId: number }) {
  const { orgId } = useRequireOrg();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { data, isLoading, isError } = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => api.getFinding(findingId),
  });
  const mutation = useMutation({
    mutationFn: (state: string) => api.setFindingState(findingId, state),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["finding", findingId] });
      queryClient.invalidateQueries({ queryKey: ["findings", orgId] });
      queryClient.invalidateQueries({ queryKey: ["overview", orgId] });
    },
  });

  if (isLoading) return <Skeleton className="fixed inset-y-0 right-0 z-40 m-4 h-auto w-full max-w-xl" />;
  if (isError || !data) return null;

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
            </div>
          </div>
          <button type="button" className="btn-ghost p-2" aria-label="Close" onClick={() => navigate(\`/orgs/\${orgId}/findings\`)}>
            <X className="h-5 w-5" />
          </button>
        </header>

        <section className="space-y-2">
          <h3 className="text-sm font-semibold">Affected asset</h3>
          {data.asset_value ? (
            <Link className="font-mono text-sm text-accent hover:underline" to={\`/orgs/\${orgId}/assets/\${data.asset_id}\`}>
              {data.asset_value}
            </Link>
          ) : <p className="text-sm text-[var(--text-muted)]">Asset reference unavailable</p>}
          {data.asset_scope && <p className="text-xs text-[var(--text-muted)]">Scope: {data.asset_scope}</p>}
        </section>

        <section className="space-y-2">
          <h3 className="text-sm font-semibold">Evidence references</h3>
          {data.observations?.length ? (
            <ul className="space-y-2">
              {data.observations.map((observation) => (
                <li key={observation.id} className="rounded border border-[var(--border)] p-3">
                  <p className="font-mono text-xs text-accent">
                    observation:{observation.id} · {observation.source}/{observation.key}
                  </p>
                  <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-words text-xs text-[var(--text-muted)]">
                    {observation.payload_json ?? "No stored payload"}
                  </pre>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-amber-400">
              No observation references were returned. This finding needs evidence review before it can be treated as confirmed.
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
