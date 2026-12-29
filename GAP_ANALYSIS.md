# AEGIS recovery gap analysis

Date: 2026-12-29  
Repository: `alexalxandrov/AEGIS`  
Scope: source-level review of the current `main` implementation and the recovery changes in progress. This is a bounded engineering gap analysis, not a claim that all product-roadmap phases have passed acceptance.

## Executive result

The repair series has a stable SQLite/local-first foundation, one durable scan queue, passive domain/IP schedules, explicit VERIFIED-gated active collection, a temporal edge-event store, persisted findings/risk assessments, and an opt-in notification outbox.

The following gaps remain material:

1. Scheduled service and certificate monitoring have no complete asset-to-parent execution contract.
2. Scan-task recovery has no expiring lease/retry policy equivalent to the notification outbox.
3. Graph history supports edge reconstruction at a timestamp, but not a complete as-of inventory/observation/finding snapshot or arbitrary interval diff.
4. Risk scoring is explainable but still a small additive heuristic, not the full evidence-class and lifecycle model in the concept.
5. AI tools return source IDs, but generated prose is not validated claim-by-claim against those IDs.
6. Remediation is manual state editing; there is no fixed-unverified → verification → verified/failed/stale workflow with automatic reopen.
7. Notification transports are configured through environment variables only; there is no operator UI and no live delivery or week-long unattended validation.
8. Operator-host Ollama/model and live-source checks remain unverified.

## Findings by subsystem

### 1. Temporal graph and history

**Implemented**
- `graph_edge_history` stores first/last seen for current relationships.
- `graph_edge_event` stores active/inactive edge events, timestamps, confidence and observation IDs.
- `Graph.edges_at(timestamp)` reconstructs edge state at a supplied Unix timestamp.
- API exposes `GET /api/orgs/{org_id}/graph/at?at=...`.

**Gap**
- The API selects nodes by `asset.first_seen <= at`, but does not reconstruct whether an asset was deleted, renamed, reclassified or out of scope at that timestamp.
- Observations and findings are not assembled into a consistent organisation-wide as-of snapshot.
- There is no first-class arbitrary `from`/ `to` graph diff endpoint or temporal query language.

**Next acceptance**
- Version asset lifecycle events and reconstruct node state at time T.
- Add observation/finding as-of queries with deterministic ordering and bounded pagination.
- Add interval diff tests for edge add/remove, asset lifecycle and clock ties.

### 2. Risk engine

**Implemented**
- Findings retain evidence observation IDs and are persisted.
- `risk_assessment` stores score, level, rationale and factor JSON.
- `assess_finding` checks that evidence observations belong to the finding's asset.
- The current model explicitly avoids inventing CVSS/EPSS/KEV values when they are absent.

**Gap**
- The current score is a small additive severity/evidence/existence/attribution heuristic.
- The risk assessor does not yet consistently incorporate the local NVD/EPSS/OSV/KEV evidence layers, evidence class, exploitability, exposure, asset criticality or business impact.
- There is no calibrated validation set or documented false-positive/false-negative evaluation.
- The finding lifecycle is not integrated into risk recalculation and remediation verification.

**Next acceptance**
- Define evidence classes (CONFIRMED/PROBABLE/POSSIBLE) and hard ceilings for unverified version matches.
- Add explicit source provenance, freshness and confidence factors.
- Add deterministic unit fixtures and a reviewed calibration dataset before changing score thresholds.

### 3. AI Analyst and claim-level citations

**Implemented**
- Read-only tools are organisation-scoped.
- Tools return identifiers such as `asset:<id>`, `finding:<id>`, `obs:<id>` and `change:<id>`.
- Observation and finding lookups preserve links to underlying evidence.
- External evidence is treated as untrusted input in the agent workflow.

**Gap**
- Tool-level citation IDs do not prove that each factual sentence in a generated answer is supported by the cited records.
- There is no deterministic claim extraction / claim-to-evidence validator, nor a mandatory unsupported-claim rejection pass.
- Fact versus hypothesis labels are not enforced at sentence/claim granularity.

**Next acceptance**
- Return structured claims with explicit evidence IDs and epistemic type.
- Validate every evidence ID, organisation boundary and asset relationship before rendering.
- Reject or label unsupported claims; add adversarial fixtures for prompt injection in observations.

### 4. Scheduler and queue recovery

**Implemented**
- Due schedules are dispatched atomically into durable SQLite scan runs/tasks.
- Scan workers conditionally claim queued work.
- Startup marks in-flight scans interrupted and resumes still-queued work.
- The notification outbox has idempotency keys, expiring delivery leases, exponential backoff and terminal failure state.
- PR #26 adds active IP schedules with an exact asset-ID boundary and runtime scope re-check.

**Gap**
- Scan tasks do not have an expiring lease timestamp or automatic retry/backoff state machine.
- A worker/process interruption marks an in-flight run/task failed/interrupted; the schedule waits until its next cadence rather than performing bounded retry.
- Notification delivery retry semantics must not be confused with scan-task retry semantics.

**Next acceptance**
- Add task lease owner/expiry and atomic stale-lease reclaim.
- Define max attempts, exponential backoff, terminal failure and operator-visible retry reason.
- Test crash before execution, crash during execution, duplicate workers and lease expiry without duplicate observations/findings.

### 5. Per-asset monitoring

**Implemented**
- Passive domain cadence: CT, DNS and email policy.
- Passive IP cadence: PTR DNS, local ASN/RIR/GeoIP and local reputation-feed correlation.
- Active domain cadence: explicit HTTP/TLS metadata and HEAD-only crawler, gated by VERIFIED scope.
- PR #26 adds explicit active IP cadence through `network_scan`, with VERIFIED checked at schedule creation and again at execution. Active IP runner work is filtered to the exact selected IP asset IDs.

**Gap**
- There is no canonical `service` asset type and parent relation that defines how a service is independently scoped, scheduled and rechecked.
- Certificate intelligence is currently represented through endpoint/domain certificate observations, current certificate tables and `certificate_sha1` threat-intelligence assets. A certificate fingerprint alone is not a safe active probe target: the system needs an explicit verified parent endpoint and a deterministic policy for selecting it.
- The scheduler therefore continues to reject service and certificate asset schedules rather than guessing a target or broadening a scan to an organisation inventory.

**Next acceptance**
- Define service identity as a stable protocol/address/port tuple and a typed parent edge to a VERIFIED IP/domain.
- Define certificate-to-endpoint relations, renewal semantics and whether certificate schedules are passive CT/feed-only or may trigger an active parent-endpoint TLS check.
- Make each run carry both the scheduled asset and the exact verified probe target IDs; add tests for parent downgrade, deleted relation and OUT_OF_SCOPE transitions.

### 6. Notifications and digest

**Implemented in PR #25**
- Durable SQLite outbox and idempotent scan summaries.
- Opt-in Telegram, HTTPS webhook and TLS-protected SMTP.
- Scheduled deterministic digest; no LLM dependency.
- Retry/backoff and delivery lease recovery.
- Secrets are read from environment variables and are not persisted in the outbox.

**Gap**
- No operator-facing configuration/status UI.
- No live transport credentials or end-to-end delivery test were supplied; tests intentionally mock external delivery.
- At-least-once semantics permit a duplicate if the remote service accepts a message immediately before local process failure.

**Next acceptance**
- Add masked channel configuration and delivery health to the UI.
- Run controlled delivery tests with operator-owned endpoints.
- Validate noise levels, retries and restart recovery over a week.

### 7. Remediation lifecycle

**Implemented**
- Operator can manually set finding state to `open`, `accepted`, `resolved`, `false_positive` or `baseline`.
- Finding state changes are persisted with an operator note.

**Gap**
- There are no `fixed-unverified`, `verified`, `failed` or `stale` lifecycle states.
- Setting a finding to resolved does not automatically schedule a targeted verification.
- Failed verification does not reopen the finding with new evidence.

**Next acceptance**
- Add a remediation action record and explicit transition rules.
- Queue a scope-safe targeted recheck against the finding's exact asset.
- Verify closure from new evidence; reopen on failure and mark stale when evidence expires.

## Product decision: lightweight profile

The recovery issue made a lightweight passive profile conditional on confirmation that it remains a product requirement. No acceptance requirement or operator decision confirming that need is present in the current recovery specification. Keep the existing local-first passive profile as the canonical default; do not add a second profile merely to satisfy a conditional checklist line. Revisit only if a concrete runtime/latency/storage requirement is supplied.

## Operational checks not claimed

- No live scan of third-party targets was performed.
- No live Telegram, SMTP or webhook delivery was performed.
- No operator-host Ollama/model test was performed.
- No week-long unattended scheduler soak test was performed.
- CI tests, compileall and frontend build are not substitutes for these operational checks.

## Recommended order

1. Merge and validate PR #26 (active IP scope boundary).
2. Add scan-task lease/retry recovery.
3. Define service/certificate parent-asset contracts before implementing their schedules.
4. Add claim-level AI evidence validation and the remediation verification workflow.
5. Add full asset/observation/finding temporal snapshots and risk calibration.
6. Add notification UI and run controlled operator-host delivery/soak tests.

The recovery work must remain distinct from product phase acceptance. Formal roadmap phase count remains 0/11 until each phase's own gate is passed.
