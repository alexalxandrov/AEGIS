import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { useTheme } from "../context/ThemeContext";
import { Badge, EmptyState, ErrorState, Skeleton } from "../components/ui/StateViews";

export function SettingsPage() {
  const { orgId } = useRequireOrg();
  const { theme, setTheme } = useTheme();
  const qc = useQueryClient();
  const settings = useQuery({ queryKey: ["settings"], queryFn: api.getSettings });
  const exclusions = useQuery({ queryKey: ["exclusions", orgId], queryFn: () => api.listExclusions(orgId) });
  const [kind, setKind] = useState("domain");
  const [pattern, setPattern] = useState("");
  const [note, setNote] = useState("");
  const [limit, setLimit] = useState<number | null>(null);
  const save = useMutation({
    mutationFn: (value: number) => api.putSetting("scan_limit", value),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["settings"] }),
  });
  const add = useMutation({
    mutationFn: () => api.addExclusion(orgId, { kind, pattern: pattern.trim(), note: note.trim() }),
    onSuccess: () => {
      setPattern(""); setNote("");
      qc.invalidateQueries({ queryKey: ["exclusions", orgId] });
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteExclusion(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["exclusions", orgId] }),
  });
  if (settings.isLoading) return <Skeleton className="h-64" />;
  if (settings.isError || !settings.data) return <ErrorState message="Could not load settings" onRetry={() => settings.refetch()} />;
  const currentLimit = limit ?? settings.data.scan_limit ?? 300;
  return (
    <div className="space-y-5 max-w-4xl">
      <h1 className="text-2xl font-semibold">Settings</h1>
      <section className="panel p-5 space-y-4">
        <h2 className="font-semibold">Local application</h2>
        <div className="grid sm:grid-cols-2 gap-4">
          <label className="text-sm">Theme<select className="input mt-1 w-full" value={theme} onChange={(e) => setTheme(e.target.value as "dark" | "light")}><option value="dark">Dark</option><option value="light">Light</option></select></label>
          <label className="text-sm">Default scan limit<input className="input mt-1 w-full" type="number" min={1} max={5000} value={currentLimit} onChange={(e) => setLimit(Number(e.target.value))} /></label>
        </div>
        <button type="button" className="btn-primary" disabled={save.isPending || currentLimit < 1 || currentLimit > 5000} onClick={() => save.mutate(currentLimit)}>Save scan limit</button>
        {save.isSuccess && <span className="text-xs text-accent">Saved</span>}
        {save.isError && <span className="text-xs text-red-400">Save failed</span>}
        <p className="text-xs text-[var(--text-muted)]">Host binding, storage path, Ollama URL and model are configured through environment variables, not stored in the UI.</p>
      </section>
      <section className="panel p-5 space-y-4">
        <div><h2 className="font-semibold">Organization exclusions</h2><p className="text-xs text-[var(--text-muted)]">Excluded patterns are applied by the backend exclusion matcher.</p></div>
        <div className="grid sm:grid-cols-[130px_1fr_1fr_auto] gap-2">
          <select className="input" value={kind} onChange={(e) => setKind(e.target.value)}><option value="domain">Domain</option><option value="ip">IP</option><option value="cidr">CIDR</option><option value="asn">ASN</option></select>
          <input className="input" value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="example.com" />
          <input className="input" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Reason (optional)" />
          <button className="btn-primary" type="button" disabled={!pattern.trim() || add.isPending} onClick={() => add.mutate()}>Add</button>
        </div>
        {add.isError && <p className="text-xs text-red-400">Could not add exclusion.</p>}
        {exclusions.isLoading && <Skeleton className="h-20" />}
        {exclusions.isError && <ErrorState message="Could not load exclusions" onRetry={() => exclusions.refetch()} />}
        {exclusions.data?.length === 0 && <EmptyState title="No exclusions configured" />}
        {exclusions.data?.map((item) => <div key={item.id} className="flex items-center gap-2 border-t border-[var(--border)] pt-3"><Badge>{item.kind}</Badge><span className="font-mono text-sm flex-1">{item.pattern}</span><span className="text-xs text-[var(--text-muted)]">{item.note}</span><button type="button" className="btn-ghost p-2" aria-label="Delete exclusion" disabled={remove.isPending} onClick={() => remove.mutate(item.id)}><Trash2 className="w-4 h-4" /></button></div>)}
      </section>
    </div>
  );
}
