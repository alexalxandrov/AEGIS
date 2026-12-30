# AEGIS — актуальный анализ пробелов реализации

**Актуально на:** 2026-12-30  
**Проверенная main:** d553066a2f27f4739d8ed6f259a31452ef3b9f89  
**Источники истины:** concept.txt, roadmap.txt (v3), AGENTS.md, IMPLEMENTATION_STATUS.md.

## Вывод

Ключевые инженерные работы, отмеченные в исходной recovery gap analysis, теперь имеют merged реализации: worker leases/recovery, temporal asset graph, единая модель risk, append-only finding lifecycle/source-evaluation ledger, remediation workflow, statistical baseline, offline doctor/SQLite backup-restore и claim-level citations во всех AI entry points.

Это **не означает завершение продукта**. Roadmap v3 остаётся 0/18 полностью принятых этапов. Основные оставшиеся пробелы — source-specific reliability/coverage, универсальная temporal/source authority, calibration, реальные operator/live tests, availability monitoring, notification administration, UX/E2E/accessibility и security/release acceptance.

## Сводная таблица

| Направление | Что теперь реализовано в main | Что осталось | Приоритет |
|---|---|---|---|
| Scheduler / worker | Lease, heartbeat, fencing, reclaim, bounded retry/backoff, safe shutdown, worker-health API/UI | Retry для source-adapter ошибок, преобразуемых Runner в partial/source_errors; реальный unattended soak | P0 |
| Graph / time travel | Asset lifecycle events, as-of node reconstruction, temporal diff, cursor pagination, selected relation reconciliation | Универсальная edge reconciliation по полным source snapshots; as-of observations/findings | P1 |
| Findings lifecycle | Stable identity, recurrence/reopen, append-only event history, source-evaluation provenance | Единые expiry/authoritative lifecycle contracts для каждого finding type/source | P1 |
| Risk | Один evaluator для finding и organization score; initial history snapshot новых findings | Reassess существующих findings при всех материальных изменениях; расширение факторов и calibration | P1 |
| AI claim citations | Общий fail-closed claim validator в Analyst, Advanced и UnifiedOllamaAgent | Semantic entailment, asset association, evidence-type sufficiency, adversarial corpus и live Ollama | P1 |
| Remediation | Record/owner/action/state, append-only audit, exact-asset passive verification | Широкая source authority; повторные finding/remediation связи | P2 |
| Baseline | Versioned 7–14 day snapshots, source coverage, median/MAD, minimum sample gate, Overview UI | Операторская история, replay/calibration, richer temporal signals | P1 |
| Operator diagnostics | Offline doctor и verified backup/restore в новый путь | Реальный operator restore/upgrade drill и документированные RPO/RTO | P0/P1 |

## 1. Scheduler and worker reliability — partially closed

### Implemented
- SQLite scan-task lease metadata, heartbeat, attempts, max attempts and run_after.
- Atomic claim and fencing token; stale workers cannot finish work after their lease has expired/reclaimed.
- Bounded retry with jittered exponential backoff for worker-level transient failures.
- Reclaim of expired leases at startup/runtime, cancellation fencing and bounded graceful shutdown.
- Read-only worker-health API and Monitoring UI metrics.

### Remaining
1. Runner catches some adapter errors and returns partial/source_errors; those need per-source transient/permanent classification and idempotent source-level retry. Worker retry must not replay a completed source or whole scan without a clear contract.
2. Add live scheduler/notification soak on the operator host; CI and loopback tests are not a substitute.
3. Validate queue age, lease expiry/reclaim and cancellation behavior under real operator workload.

## 2. Graph and temporal model — implemented foundation, incomplete universal reconciliation

### Implemented
- Append-only graph asset lifecycle events: created, observed, disappeared, reappeared and retired.
- As-of node reconstruction using lifecycle history, not only first_seen.
- Historical edge state/events, arbitrary interval diffs and cursor pagination.
- Evidence-linked discovery edges and limited source-authoritative reconciliation for explicitly validated relation snapshots.
- Legacy backfills are marked with limited precision rather than invented historical dates.

### Remaining
1. Extend complete-snapshot semantics to DNS, CT, email and other relation families. A failed, partial, cached or stale source response must never close a relationship.
2. Complete as-of reconstruction for observations and findings; current as-of graph primarily addresses nodes/edges.
3. Continue testing add/remove/re-add and out-of-order event races across source families.

## 3. Findings lifecycle and source evidence — core now present

### Implemented
- Stable finding identity derived from asset + rule identity/discriminator; evidence refresh does not create a new finding identity.
- Append-only finding_event with state, evidence, note, rule/detail and resolution events.
- Recurrence/reopen semantics and occurrence_count.
- Source-evaluation ledger recording exact run, source, dataset, asset set, status, coverage, authority, timestamps and proof metadata.
- Source-authoritative automatic lifecycle policy is deliberately restricted to supported DNS A/AAAA and selected email-policy cases; incomplete, failed, cached or non-authoritative results cannot prove absence.

### Remaining
1. Define lifecycle/expiry policy for each rule family and each supported source; absence from a partial adapter run is not evidence of disappearance.
2. Add authoritative completeness contracts for other DNS record types, CT, service, certificate, vulnerability and feed findings.
3. Continue recurrence and false-positive regression coverage, including relation removal and evidence TTL expiry.

## 4. Risk Engine — unified scorer, incomplete calibration

### Implemented
- A shared read-only evaluator calculates per-finding and organization risk.
- Asset score is based on open finding scores with a cap of 100; organization score aggregates the five highest asset scores with a cap of 100.
- New evidence-backed findings receive an initial persisted risk assessment.
- Missing CVSS/EPSS/KEV values are not fabricated; source hints remain hints.

### Remaining
1. Automatically reassess an existing finding when severity, evidence, classification or rule version materially changes.
2. Incorporate CVSS, EPSS, KEV, exposure, exploitability and asset criticality only from source-backed observations with explicit provenance.
3. Isolate/remove the legacy diff.risk helper so no alternate scoring model remains.
4. Add calibration fixtures, monotonicity, boundary and organization aggregation tests.

## 5. AI grounded claims — shared validator implemented, semantic validation remains

### Implemented
- Shared fail-closed validator for AI Analyst, AI Advanced and UnifiedOllamaAgent.
- Each claim has its own text, fact/hypothesis kind and citations list.
- Citation IDs must exist and belong to the current organization.
- Claims without valid citations, malformed claims and legacy free-form answer/global-citation payloads are rejected; partial output is marked insufficient.
- AI tools remain read-only; the LLM cannot launch collectors, change scope or mutate project settings.

### Remaining
1. Citation ID existence and organization membership do not prove semantic entailment.
2. Validate per-claim asset association and evidence-type sufficiency (for example, a passive hint is not a confirmed finding).
3. Expand adversarial tests across banners, DNS TXT, CT names, HTTP headers, source errors and user-provided text.
4. Run live Ollama smoke on the operator host with the configured model and measure latency/RAM/VRAM; this has not been performed.

## 6. Remediation lifecycle — workflow implemented, source coverage constrained

### Implemented
- Remediation record linked to finding, owner, proposed action, status and timestamps.
- Append-only remediation event history with immutable SQLite triggers.
- Operator can record a plan and mark it fixed_unverified; verification_pending/verified/failed/stale are system-controlled.
- Verification is a passive scan bound to one exact asset, finding and remediation.
- Worker marks verified only when the same exact run contains a completed, source-authoritative evaluation for the finding asset and the linked finding was resolved by that evidence.
- Failed or incomplete verification does not become verified; AEGIS does not execute remediation on target systems.

### Remaining
1. Expand source-authoritative verification beyond currently supported DNS/email absence cases.
2. Connect repeated finding occurrences to previous remediation records and make recurrence/audit views clear.
3. Test stale, failure, cancellation, delayed and reappearing conditions end-to-end with representative evidence sources.

## 7. Statistical baseline — implemented first model, needs operator history and calibration

### Implemented
- Append-only versioned baseline snapshots, window 7–14 days.
- Only successful scan days count as samples; missing scan days are unknown, not zero.
- Latest completed scan day is held out for evaluation.
- Median/MAD robust profiles, robust bounds, source-coverage gating, minimum five sample days and explicit insufficient_data state.
- Overview UI exposes sample count, evaluation day, anomaly/normal state, median and MAD.

### Remaining
1. Run the model on at least 7–14 days of real operator-owned scan history; current CI tests use synthetic fixtures.
2. Add replay/calibration datasets and rate-of-change metrics.
3. Expand normal-variability modeling for DNS, CT, hosting/provider churn and source-specific sampling.
4. Tune thresholds using measured false-positive/false-negative behavior; current robust threshold is a first deterministic baseline, not a calibrated production anomaly model.

## 8. Diagnostics, backup and restore — commands implemented, operator drill pending

### Implemented
- Offline/read-only doctor checks Python/runtime dependencies, data directory, SQLite integrity/foreign keys/schema/core tables, queue age/leases and local backup inventory.
- Public-source and Ollama checks are explicit opt-ins; doctor is offline by default and does not migrate/modify the DB.
- Backup/restore uses SQLite online backup, integrity_check and foreign_key_check.
- Both operations write to a new destination; existing files are never overwritten; restore does not modify its source backup.

### Remaining
1. Perform clean install/upgrade rehearsal on the supported operator OS using a copy of the real SQLite schema.
2. Run restore drill to a separate path, inspect data consistency and document RPO/RTO; do not replace live DB without explicit backup/rollback plan.
3. Add resource budgets, retention policies, metrics and load testing.

## 9. Other roadmap items still open

- Source registry: complete per-adapter input/output, ToS/licence, quota, refresh/cache/ETag/checksum, timeout, retry and health inventory.
- Passive attribution/scope: existence vs attribution confidence, shared-hosting/CDN stop-lists, pivot depth and end-to-end asset workflow.
- Active probes: controlled-lab IPv4/IPv6, timeout, redirects, invalid TLS, rate-limit and evidence retention matrix; no live third-party targets are claimed.
- Monitoring: availability time series, p50/p95 latency, DNS anomalies, schedule missed-run and per-asset last-success/failure.
- Notifications: operator UI for opt-in channel configuration/secret masking, real Telegram/SMTP/webhook tests and weekly soak.
- Frontend: route-by-route API/feature inventory, critical user journey E2E, keyboard/accessibility/contrast and partial/stale/error states.
- Security/release: threat model, SSRF/DNS rebinding/redirect/path traversal/subprocess review, secrets/log/export/backups privacy, source licence review, legal review and complete release checklist.
- Product direction: remains blocked until MVP/release gate and owner decision; multi-tenant/hosted/billing scope is not assumed.

## Acceptance boundary

Do not mark a Roadmap stage ACCEPTED based on code presence or CI alone. Required evidence may include CI, controlled-lab integration, E2E, clean install, migration/restore rehearsal, live Ollama, external notification delivery, real source checks and unattended soak. If an operator credential, real source, hardware or authorized target is unavailable, retain UNVERIFIED/BLOCKED and report the dependency.

