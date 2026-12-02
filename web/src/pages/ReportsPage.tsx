import { useState } from "react";
import { Download } from "lucide-react";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";

export function ReportsPage() {
  const { orgId } = useRequireOrg();
  const [hours, setHours] = useState(168);
  return (
    <div className="space-y-5 max-w-3xl">
      <h1 className="text-2xl font-semibold">Reports & exports</h1>
      <section className="panel p-5 space-y-4">
        <div><h2 className="font-semibold">Organization report</h2><p className="text-sm text-[var(--text-muted)]">Assets, findings and recent change events from the local database.</p></div>
        <label className="block max-w-xs text-sm">Change window
          <select className="input mt-1 w-full" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value={24}>24 hours</option><option value={168}>7 days</option><option value={720}>30 days</option><option value={2160}>90 days</option>
          </select>
        </label>
        <div className="flex flex-wrap gap-2">
          <a className="btn-primary" href={api.reportUrl(orgId, "json", hours)}><Download className="w-4 h-4" /> JSON</a>
          <a className="btn-ghost" href={api.reportUrl(orgId, "md", hours)}><Download className="w-4 h-4" /> Markdown</a>
          <a className="btn-ghost" href={api.reportUrl(orgId, "csv", hours)}><Download className="w-4 h-4" /> Assets CSV</a>
          <a className="btn-ghost" href={api.exportAssetsUrl(orgId)}><Download className="w-4 h-4" /> Full asset inventory</a>
        </div>
      </section>
      <p className="text-xs text-[var(--text-muted)]">PDF export and scheduled delivery are not implemented yet.</p>
    </div>
  );
}
