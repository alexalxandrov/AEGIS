import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { Badge, Skeleton } from "../components/ui/StateViews";
import { formatTs, SCOPES, scopeColor, severityColor } from "../lib/utils";

export function AssetDetailPanel({ assetId }: { assetId: number }) {
  const { orgId } = useRequireOrg();
  const qc = useQueryClient();
  const [scope, setScope] = useState("");
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);

  const { data, isLoading, isError } = useQuery({
    queryKey: ["asset", assetId],
    queryFn: () => api.getAsset(assetId),
  });

  const [issuedChallenge, setIssuedChallenge] = useState<{
    id: number; txt_name: string; txt_value: string; expires_at: number; warning: string;
  } | null>(null);
  const attributionChallenges = useQuery({
    queryKey: ["asset-attribution-challenges", assetId],
    queryFn: () => api.listAttributionChallenges(assetId),
    enabled: Boolean(assetId),
  });
  const createAttributionChallenge = useMutation({
    mutationFn: () => api.createAttributionChallenge(assetId),
    onSuccess: (challenge) => {
      setIssuedChallenge(challenge);
      qc.invalidateQueries({ queryKey: ["asset-attribution-challenges", assetId] });
    },
  });
  const verifyAttributionChallenge = useMutation({
    mutationFn: (challengeId: number) => api.verifyAttributionChallenge(challengeId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["asset", assetId] });
      qc.invalidateQueries({ queryKey: ["assets", orgId] });
      qc.invalidateQueries({ queryKey: ["asset-attribution-challenges", assetId] });
    },
  });

  const mutation = useMutation({
    mutationFn: () =>
      api.setAssetScope(assetId, { scope: scope || data!.scope, note, method: "ui" }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["asset", assetId] });
      qc.invalidateQueries({ queryKey: ["assets", orgId] });
      setErr(null);
    },
    onError: (e) => setErr(e instanceof ApiError ? e.message : "Scope update failed"),
  });

  if (isLoading) return <Skeleton className="fixed inset-y-0 right-0 w-full max-w-xl z-40 m-4 h-auto" />;
  if (isError || !data) return null;

  const selectedScope = scope || data.scope;

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/40" role="dialog" aria-modal>
      <div className="panel w-full max-w-xl h-full overflow-auto m-0 rounded-none border-l shadow-xl p-6 space-y-6">
        <div className="flex justify-between items-start gap-4">
          <div>
            <p className="label">Asset</p>
            <h2 className="text-xl font-mono break-all">{data.value}</h2>
            <Badge className={`mt-2 ${scopeColor(data.scope)}`}>{data.scope}</Badge>
          </div>
          <Link to={`/orgs/${orgId}/assets`} className="btn-ghost p-2" aria-label="Close">
            <X className="w-5 h-5" />
          </Link>
        </div>

        <section>
          <h3 className="text-sm font-semibold mb-2">Set scope</h3>
          {selectedScope === "VERIFIED" && (
            <p className="text-xs text-amber-400 mb-2">
              VERIFIED assets may be probed during active scans. Confirm intent before widening scope.
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <select className="input w-44" value={selectedScope} onChange={(e) => setScope(e.target.value)}>
              {SCOPES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <input
              className="input flex-1 min-w-[8rem]"
              placeholder={selectedScope === "VERIFIED" ? "Authorization note (required)" : "Note (optional)"}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <button
              type="button"
              className="btn-primary"
              disabled={mutation.isPending || (selectedScope === "VERIFIED" && !note.trim())}
              onClick={() => mutation.mutate()}
            >
              Apply
            </button>
          </div>
          {err && <p className="text-sm text-red-400 mt-2">{err}</p>}
        </section>


        {data.kind === "domain" && data.scope === "VERIFIED" && (
          <section className="space-y-3 rounded border border-[var(--border)] p-3">
            <div>
              <h3 className="text-sm font-semibold">Direct domain-control attribution</h3>
              <p className="mt-1 text-xs text-[var(--text-muted)]">
                Verify technical DNS control of this exact domain using a one-time TXT nonce.
                This does not prove legal ownership or company identity. DNS, CT and ASN presence alone do not raise attribution confidence.
              </p>
            </div>
            <button
              type="button"
              className="btn-ghost"
              disabled={createAttributionChallenge.isPending}
              onClick={() => createAttributionChallenge.mutate()}
            >
              {createAttributionChallenge.isPending ? "Creating challenge…" : "Create DNS control challenge"}
            </button>
            {createAttributionChallenge.isError && (
              <p className="text-xs text-red-400">
                Could not create challenge. Confirm that the domain is VERIFIED, not excluded, and has no active challenge.
              </p>
            )}
            {issuedChallenge && (
              <div className="space-y-2 rounded border border-[var(--border)] p-3">
                <p className="text-xs font-semibold">Add this TXT record at your DNS provider</p>
                <div>
                  <p className="label">TXT name</p>
                  <code className="block break-all text-xs">{issuedChallenge.txt_name}</code>
                </div>
                <div>
                  <p className="label">TXT value — shown once</p>
                  <code className="block break-all select-all text-xs">{issuedChallenge.txt_value}</code>
                </div>
                <p className="text-xs text-[var(--text-muted)]">
                  Expires: {formatTs(issuedChallenge.expires_at)}. The nonce is stored only as a hash.
                </p>
                <p className="text-xs text-[var(--text-muted)]">{issuedChallenge.warning}</p>
                <button
                  type="button"
                  className="btn-primary"
                  disabled={verifyAttributionChallenge.isPending}
                  onClick={() => verifyAttributionChallenge.mutate(issuedChallenge.id)}
                >
                  {verifyAttributionChallenge.isPending ? "Checking DNS…" : "Verify TXT challenge"}
                </button>
              </div>
            )}
            {verifyAttributionChallenge.data && (
              <div className="rounded border border-[var(--border)] p-3 text-xs">
                <Badge className={verifyAttributionChallenge.data.verified ? "text-accent" : "text-amber-300"}>
                  {verifyAttributionChallenge.data.verified ? "DNS control confirmed" : "Not yet confirmed"}
                </Badge>
                <p className="mt-2">
                  {verifyAttributionChallenge.data.message ||
                    verifyAttributionChallenge.data.reason ||
                    "The configured resolvers have not confirmed the exact TXT nonce."}
                </p>
                {verifyAttributionChallenge.data.attribution_confidence != null && (
                  <p className="mt-1 tabular-nums">
                    Attribution index: {(verifyAttributionChallenge.data.attribution_confidence * 100).toFixed(0)}%
                    {" · "}Evidence TTL: {verifyAttributionChallenge.data.confidence_ttl_seconds ?? "—"}s
                  </p>
                )}
              </div>
            )}
            {verifyAttributionChallenge.isError && (
              <p className="text-xs text-red-400">
                Verification failed or was rate-limited. Review the audit history before retrying.
              </p>
            )}
            {attributionChallenges.data?.items?.length ? (
              <div className="space-y-1">
                <p className="label">Previous challenges</p>
                {attributionChallenges.data.items.map((item) => (
                  <div key={item.id} className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge>{item.status}</Badge>
                    <span>#{item.id}</span>
                    <span className="text-[var(--text-muted)]">
                      {item.verified_at ? formatTs(item.verified_at) : "Expires " + formatTs(item.expires_at)}
                    </span>
                    <a
                      className="text-accent hover:underline"
                      href={"/api/attribution-challenges/" + item.id + "/history"}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Audit history
                    </a>
                  </div>
                ))}
              </div>
            ) : null}
          </section>
        )}
        <section>
          <h3 className="text-sm font-semibold mb-2">Findings ({data.findings.length})</h3>
          <ul className="space-y-2 max-h-40 overflow-auto">
            {data.findings.map((f) => (
              <li key={f.id}>
                <Link to={`/orgs/${orgId}/findings/${f.id}`} className="flex gap-2 text-sm hover:text-accent">
                  <Badge className={severityColor(f.severity)}>{f.severity}</Badge>
                  <span className="truncate">{f.text}</span>
                </Link>
              </li>
            ))}
          </ul>
        </section>

        <section>
          <h3 className="text-sm font-semibold mb-2">Edges</h3>
          <ul className="text-xs font-mono space-y-1 max-h-32 overflow-auto">
            {data.edges.map((e) => (
              <li key={e.id}>
                {e.src === assetId ? (
                  <>
                    → {e.dst_value}{" "}
                    <span className="text-[var(--text-muted)]">({e.kind})</span>
                  </>
                ) : (
                  <>
                    ← {e.src_value}{" "}
                    <span className="text-[var(--text-muted)]">({e.kind})</span>
                  </>
                )}
              </li>
            ))}
          </ul>
        </section>

        <section>
          <h3 className="text-sm font-semibold mb-2">Observations</h3>
          <ul className="space-y-2 max-h-60 overflow-auto text-sm">
            {data.observations.map((o) => (
              <li key={o.id} id={`obs-${o.id}`} className="border border-[var(--border)] rounded p-2">
                <p className="font-mono text-xs text-accent">
                  obs:{o.id} · {o.source}/{o.key}
                </p>
                <pre className="text-xs mt-1 overflow-auto max-h-24 text-[var(--text-muted)]">
                  {o.payload_json ?? "—"}
                </pre>
                <p className="text-xs text-[var(--text-muted)]">{formatTs(o.created)}</p>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
