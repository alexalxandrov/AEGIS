import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Send } from "lucide-react";
import { api } from "../api/client";
import { useRequireOrg } from "../context/OrgContext";
import { Badge, EmptyState, ErrorState, Skeleton } from "../components/ui/StateViews";
import { formatTs } from "../lib/utils";

export function AIPage() {
  const { orgId } = useRequireOrg();
  const qc = useQueryClient();
  const [question, setQuestion] = useState("");
  const status = useQuery({ queryKey: ["ai-status"], queryFn: api.aiStatus, staleTime: 30000 });
  const history = useQuery({ queryKey: ["ai-history", orgId], queryFn: () => api.aiHistory(orgId, 30) });
  const ask = useMutation({
    mutationFn: () => api.aiAsk(orgId, question.trim()),
    onSuccess: () => {
      setQuestion("");
      qc.invalidateQueries({ queryKey: ["ai-history", orgId] });
    },
  });
  const ready = Boolean(status.data?.available && status.data?.preferred_present);
  return (
    <div className="space-y-5 max-w-5xl">
      <div><h1 className="text-2xl font-semibold">AI Analyst</h1><p className="text-sm text-[var(--text-muted)]">Read-only analysis of stored observations and findings</p></div>
      <section className="panel p-4 flex flex-wrap items-center gap-3">
        <Bot className="w-5 h-5 text-accent" />
        <div className="min-w-0 flex-1"><p className="text-sm font-medium">Ollama · {status.data?.configured_model || "checking model…"}</p><p className="text-xs text-[var(--text-muted)]">{status.data?.warning || (ready ? "Configured local model is available" : "Local Ollama unavailable")}</p></div>
        <Badge className={ready ? "text-accent border-accent/40" : "text-amber-300 border-amber-300/40"}>{ready ? "Ready" : "Unavailable"}</Badge>
      </section>
      <section className="panel p-4 space-y-3">
        <label className="text-sm font-medium" htmlFor="ai-question">Ask about this organization's evidence</label>
        <textarea id="ai-question" className="input min-h-28 w-full" value={question} onChange={(e) => setQuestion(e.target.value)} placeholder="Summarize the highest-risk exposed assets and cite supporting observations…" />
        <div className="flex items-center justify-between gap-3">
          <p className="text-xs text-[var(--text-muted)]">Answers must cite real stored IDs. The analyst has no scan or write controls.</p>
          <button type="button" className="btn-primary" disabled={!question.trim() || ask.isPending || !ready} onClick={() => ask.mutate()}><Send className="w-4 h-4" /> Ask</button>
        </div>
        {ask.isError && <ErrorState message="AI request failed. Check Ollama and the configured model." />}
        {ask.data && <article className="rounded-md border border-[var(--border)] p-4 space-y-2"><p className="text-sm whitespace-pre-wrap">{ask.data.answer}</p><div className="flex flex-wrap gap-1">{ask.data.cites.map((cite) => <Badge key={cite}>{cite}</Badge>)}</div>{ask.data.insufficient && <p className="text-xs text-amber-300">Insufficient evidence for a fully supported answer.</p>}</article>}
      </section>
      <section className="space-y-3">
        <h2 className="text-base font-semibold">Previous analyses</h2>
        {history.isLoading && <Skeleton className="h-40" />}
        {history.isError && <ErrorState message="Could not load AI history" onRetry={() => history.refetch()} />}
        {history.data?.length === 0 && <EmptyState title="No AI analyses yet" />}
        {history.data?.map((item) => <article key={item.id} className="panel p-4 space-y-2"><div className="flex flex-wrap justify-between gap-2"><span className="text-xs text-[var(--text-muted)]">{formatTs(item.created)} · {item.model || "local model"}</span><Badge>{item.kind || "analysis"}</Badge></div><p className="text-sm font-medium">{item.question}</p><p className="text-sm whitespace-pre-wrap">{item.answer}</p><p className="text-xs text-[var(--text-muted)] break-all">{item.cites_json}</p></article>)}
      </section>
    </div>
  );
}
