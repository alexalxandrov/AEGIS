# AEGIS recovery gap analysis — 2026-12-29

## Scope and conclusion

This is a repository-backed gap analysis of five areas explicitly named in recovery Issue #5. It distinguishes implemented behavior from partial contracts and missing lifecycle behavior. It does not treat the existence of a table, endpoint, or helper as proof that the complete product workflow is implemented.

**Conclusion:** graph history and AI citation validation have meaningful foundations; risk has two parallel scoring paths; scheduled-scan dispatch is durable but worker retry/lease recovery is incomplete; remediation is a manual finding-state transition rather than a verified remediation workflow.

No runtime behavior or stored data is changed by this document.

## Findings at a glance

| Area | Current implementation | Remaining gap | Priority |
|---|---|---|---|
| Graph / time travel | Temporal edge events and an as-of graph endpoint | Asset lifecycle history and reliable edge-removal reconciliation | P1 |
| Risk completeness | Evidence-aware finding assessments and organization risk endpoint | Two scoring models, manual reassessment, limited source factors | P1 |
| AI claim-level citations | Citation IDs are allowlisted against the organization and persisted | Per-claim citation coverage is not enforced in every AI path | P1 |
| Scheduler retries / leases | Atomic queue claim, attempts counter, schedule catch-up, notification outbox leases | Scan-task leases/heartbeats and bounded retry/requeue are absent | P0 |
| Remediation verification | Findings can be accepted/resolved/false-positive/baselined | No remediation entity, action lifecycle, or evidence-backed verification | P2 |

## 1. Graph and time-travel

### Implemented

- `aegis/graph.py` maintains `graph_edge_history` and append-only `graph_edge_event` records.
- `aegis/store.py::edge` upserts the current edge and appends a temporal sighting through `Graph.add_edge`.
- `Graph.edges_at(timestamp)` reconstructs the latest edge state at a Unix timestamp.
- `GET /api/orgs/{org_id}/graph/at` returns nodes and edges for an as-of timestamp.
- Assets and observations carry `first_seen`, `last_seen` / `last_confirmed`; scope decisions have their own history.

### Gaps

1. The as-of endpoint selects assets by `first_seen <= at`, but does not reconstruct historical asset deletion or liveness. Current `last_seen` and `is_alive` are not an as-of asset state.
2. `Graph.remove_edge` can append an inactive edge event, but the audited collection path does not currently provide a general reconciliation pass that calls it when a relationship disappears. A missing edge can therefore remain current.
3. The one-time backfill creates a single event for each pre-existing current edge at its current `last_seen` / `first_seen`; it cannot recreate earlier relationship changes that were never recorded.
4. The graph endpoint limits returned edges but does not expose a cursor for temporal event pagination.

### Acceptance criteria

- Add asset lifecycle events (created, observed, disappeared/reappeared) and reconstruct node state as-of a timestamp.
- Reconcile selected relationships after each relevant collection and record inactive events when evidence expires or a relationship is no longer observed.
- Add tests for edge add/remove/re-add, asset disappearance/reappearance, legacy backfill and as-of reconstruction across each transition.

## 2. Risk completeness

### Implemented

- `aegis/risk_engine.py::assess_finding` calculates an explainable per-finding score using severity, evidence presence, asset existence/attribution confidence and limited InternetDB vulnerability hints.
- It stores `risk_assessment` rows with factors and rationale; `POST /api/orgs/{org_id}/risk/reassess` invokes it.
- The code explicitly avoids inventing CVSS, EPSS or KEV values when sources do not provide them.
- `GET /api/orgs/{org_id}/risk` returns open-finding counts, assessments and organization risk.

### Gaps

1. Organization-level `score` and `top_assets` still come from `diff.risk`, which is a separate severity-weighted aggregation over the top assets. Per-finding `risk_engine` assessments are not the canonical source for that aggregate.
2. Reassessment is an explicit API operation; the scan completion path does not automatically reassess new/changed findings.
3. Risk factors are incomplete: InternetDB vulnerability names are treated as hints, but CVSS/EPSS/KEV and exploitability/asset criticality are not incorporated unless a trustworthy observation exists. The code correctly returns null for absent metrics.
4. There is no documented calibration dataset or regression suite showing that score changes are monotonic and stable as evidence/confidence changes.

### Acceptance criteria

- Define one documented organization score and one per-finding score, with explicit aggregation and deduplication rules.
- Trigger reassessment for new or materially changed findings while preserving assessment history.
- Add source-specific, provenance-preserving CVSS/EPSS/KEV factors only when present in observations.
- Add tests for missing metrics, duplicate observations, confidence boundaries, severity changes and organization aggregation.

## 3. AI claim-level citations

### Implemented

- `aegis/ai_analyst.py` instructs the model to return an answer plus citation IDs.
- `_validate_cites` checks that each supplied citation identifier exists inside the current organization before it is persisted.
- `aegis/ai_advanced.py` reuses the citation validation and stores analysis/citation metadata.
- `AI.py` tool results expose stable references such as `asset:N`, `obs:N`, `finding:N` and `change:N`; the system prompt asks the model to cite material facts.

### Gaps

1. Validation checks that cited IDs exist and belong to the organization; it does not prove that each factual claim in the answer is supported by its attached citation.
2. The free-form final response from `UnifiedOllamaAgent.think_and_act` is not passed through the same post-generation citation validator.
3. Citation lists are answer-level rather than a structured claim-to-evidence map. Unsupported sentences can remain beside valid citations.
4. There is no automated check that a citation's evidence type is sufficient for the claim (for example, a passive hint versus a confirmed finding).

### Acceptance criteria

- Return structured claims with one or more evidence IDs per claim.
- Validate ID existence, organization ownership, asset association and evidence type.
- Mark unsupported claims as hypotheses/unknown or remove them; never silently borrow a citation from another claim.
- Apply the same validator to AI Analyst, AI Advanced and the AI.py report path.

## 4. Scheduler retries and lease recovery

### Implemented

- `db.claim` atomically claims queued tasks and increments `task.attempts`.
- Scan workers claim the exact run-specific task; duplicate workers cannot execute the same queued run.
- Durable per-asset schedules persist `next_run_at`; due schedules are caught up after API restart.
- PR #25 added a separate notification outbox with a delivery lease, bounded attempts and exponential backoff.

### Gaps

1. The general `task` row has an attempts counter but no lease timestamp/heartbeat. `scan_task` has no attempt counter or lease metadata.
2. `mark_stale_on_boot` marks running scans/tasks failed or interrupted; it does not requeue them with bounded backoff.
3. A worker crash after claiming a scan leaves no live lease expiry that another worker can reclaim while the process remains up.
4. Source-level failures are represented as partial/failed task statuses, but retry policy is not differentiated by transient versus permanent failure.
5. Notification outbox recovery is not a substitute for scan worker recovery; these are separate queues and acceptance contracts.

### Acceptance criteria

- Add `lease_until`, `heartbeat_at`, `attempts`, `max_attempts` and `run_after` semantics for scan tasks.
- Reclaim expired leases atomically; retry only transient failures with capped exponential backoff.
- Preserve operator cancellation and never replay a completed run.
- Add crash/restart tests covering claim, heartbeat, expiry, retry, exhaustion and duplicate-worker races.

## 5. Remediation verification

### Implemented

- Findings have states such as `open`, `accepted`, `resolved`, `false_positive` and `baseline`.
- API and CLI allow an operator to change a finding state and attach a note.
- Findings retain observation IDs, rationale and recommendation fields.

### Gaps

1. There is no remediation record/table with owner, planned action, status, timestamps or target change.
2. A finding can be marked `resolved` by state update alone; the transition does not require a later scan or new evidence.
3. No verification run is linked to a remediation attempt, and no rule checks whether the original evidence has disappeared or changed.
4. Accepted, resolved and false-positive are distinct states, but there is no enforced transition model or audit trail for every finding-state change.

### Acceptance criteria

- Introduce a remediation record linked to a finding, with proposed action, owner, status and audit timestamps.
- Require a verification scan or explicitly recorded operator evidence before marking a remediation verified/resolved.
- Preserve failed verification attempts and re-open findings when the original condition reappears.
- Keep acceptance/false-positive decisions separate from verified remediation.

## Recommended implementation order

1. **P0 — scan worker lease/retry contract.** It protects the durable scheduler's core reliability and is independent of the notification outbox.
2. **P1 — graph asset lifecycle and edge reconciliation.** This makes temporal graph answers trustworthy rather than merely queryable.
3. **P1 — unify risk aggregation and automatic reassessment.** Keep source provenance and never synthesize missing CVSS/EPSS/KEV.
4. **P1 — claim-to-evidence citation validator.** Apply it consistently to every LLM response path.
5. **P2 — remediation lifecycle and verification.** Build only after finding-state semantics and evidence linkage are stable.

## Scope decision still required

The separate lightweight/quick passive profile was conditional in recovery Issue #5. No measurable latency/storage requirement or explicit acceptance need was confirmed in the recovery specification. Decision: keep the full local-first passive profile canonical and do not add a second profile without a concrete requirement.

## Non-claims

- This report does not declare graph/time-travel, risk, citations, scheduler retry/recovery or remediation complete.
- It does not change scan behavior, scope policy, Ollama configuration, stored data or network targets.
- Product roadmap phase acceptance remains separate from completion of this recovery analysis.

## 6. Per-asset cadence extension and scope boundary

PR #28 adds active IP cadence using only the `network_scan` source.

- Active IP schedules require `VERIFIED` at schedule creation and re-check the scope immediately before execution.
- The active runner uses only IP asset IDs present in the run's `asset_ids`. A domain-scoped schedule cannot fan out to other IPs in the organisation.
- Passive domain/IP schedules remain supported; active domain schedules use HTTP/TLS metadata and the HEAD-only crawler.
- At the PR #28 snapshot, the scheduler rejected `service` and certificate-asset schedules because no canonical service identity/parent relation existed. PR #39 now implements the contract described in section 9 below; this historical gap is closed for TCP endpoints.
- Regression tests cover active IP authorization, dispatch and exact runner filtering. CI for PR #28 passed Python 3.11/3.12, compileall and frontend build.

## 7. Notifications and operational acceptance

PR #25 adds the durable notification outbox, idempotent scan alerts, opt-in Telegram/HTTPS webhook/TLS SMTP transports and scheduled deterministic digests. Notification delivery uses its own expiring lease and bounded exponential retry. This does not provide scan-task lease recovery.

Remaining operational gaps:

- Channel configuration and health are environment-only; there is no operator UI.
- External delivery tests are mocked; no live Telegram/SMTP/webhook credentials were supplied.
- At-least-once delivery means a remote accept followed by local crash before marking `sent` can cause a duplicate.
- No week-long unattended scheduler/notification soak test was performed.
- Operator-host Ollama/model and live-source checks remain unverified.

## 8. Recovery status after PR #25 and PR #28

- Notification/digest implementation is merged and CI-verified.
- Active IP cadence is merged, VERIFIED-gated and restricted to exact selected IP IDs.
- The lightweight profile was not confirmed as a product requirement and is deferred by decision.
- The repository-backed gap analysis is complete as an analysis deliverable; the technical gaps listed above remain implementation work.
- PR #39 subsequently closed the service/certificate cadence recovery item with a canonical TCP service identity, VERIFIED parent-IP contract and real asset-scoped TCP/TLS runner. Recovery Issue #5 is now 22/22; this does not close the remaining scheduler lease/retry gaps.
- Formal product roadmap acceptance remains 0/11 phases. No live-target, live-delivery, Ollama-host or week-long soak validation is claimed.


## 9. Service and certificate cadence (implemented in PR #39)

### Implemented and tested

- Open TCP ports returned by the existing bounded network scanner become canonical `service` assets (`tcp://host:port`) linked from the exact scanned IP with `exposes_service`. UDP results are not promoted to schedulable services.
- The operator must explicitly mark the service and its single parent IP `VERIFIED`. Service schedule creation and every execution re-check both assets and exclusions.
- A service check opens a real bounded TCP connection. Known TLS ports perform a real TLS handshake; the normal trust store is tried first. If validation fails, the result remains invalid and a second handshake is used only to retrieve the peer certificate fingerprint.
- The service's observed SHA-256 certificate fingerprint becomes a certificate asset connected by `presents_tls_certificate`. A certificate schedule is allowed only when exactly one service endpoint presents it and that service has exactly one VERIFIED parent IP.
- Certificate monitoring connects to that exact service endpoint, retains the endpoint port and compares the observed SHA-256 fingerprint with the selected certificate asset. SNI is used only when exactly one VERIFIED domain has a `resolves_to` edge to the parent IP; otherwise the probe uses the IP identity and does not invent a hostname.
- The API and Monitoring UI expose durable schedule creation, listing and removal. The runner uses the existing durable job queue and exact selected asset ID.

### Verification boundary

- CI includes real loopback TCP and TLS servers; the tests exercise the actual socket/TLS code, SNI propagation, fingerprint retrieval/comparison, schedule dispatch and VERIFIED parent checks.
- No external or third-party target was probed during implementation.
- UDP service monitoring, operator-host live validation and a week-long unattended soak remain outside this implementation. Scan worker lease/heartbeat/retry recovery remains a separate open gap.

## 14. Finding lifecycle history update (2026-12-30)

Branch `aegis/finding-lifecycle-history` adds an append-only timeline for finding mutations.

- SQLite `finding_event` triggers capture finding creation, state changes, reopening, evidence reference changes, notes, severity/text changes and rule-version changes in the same transaction as the underlying row update.
- `GET /api/findings/{finding_id}/history` exposes the ordered event history and observation IDs with bounded keyset pagination by event ID. Raw event IDs are retained for audit; separate verified evidence refs are resolved only against the finding's asset.
- Finding detail and organisation-list APIs expose validated evidence references with source/key metadata; IDs are checked against the finding's asset before being returned.
- Existing findings are backfilled with one `legacy_snapshot` at migration time and marked `legacy_state_snapshot`; the previous transition history is not available and is not invented.
- Event rows snapshot severity, text, identity key, rule version and occurrence count as well as evidence IDs; metadata-only updates create `details_updated` / `rule_updated` events. Finding list/detail APIs expose validated, asset-scoped evidence references with source/key metadata.
- SQLite schema v3 rebuilds the prior event table without losing event IDs or earlier event rows. Existing v2 DBs are backed up as `.pre-v3.bak` before migration.
- Tests cover the event sequence, timestamp ordering, legacy backfill idempotency, v2 event-table rebuild and multi-page API history retrieval including historical severity/text.

Still open: a formal finding identity/recurrence/reopen/stale/expiry model, rule-version provenance, enforced transition policy (including verification before resolved), suppression/false-positive policy and full false-positive/adversarial regression fixtures.

## 15. Finding identity and recurrence update (2026-12-30)

Branch `aegis/finding-lifecycle-history` adds stable identity to findings and replaces evidence-set duplicate creation with rule-instance recurrence handling.

- Identity is a deterministic digest of asset + rule kind + optional discriminator. Observation IDs are deliberately excluded so a finding survives evidence refreshes.
- SQLite schema v3 carries identity, rule version, occurrence count, first/last seen fields and historical severity/text snapshots, with a unique partial index for non-null asset/identity pairs. Existing schema-v2 files are backed up as `.pre-v3.bak` before migration.
- For the same identity, repeated identical observation IDs are idempotent; new evidence updates the same row and its evidence references. If a resolved/baseline finding reappears with a different observation set, it returns to open and occurrence_count increments. Repeated evidence alone cannot reopen it.
- `accepted` and `false_positive` suppress automatic recurrence. Manual transition to open is audited as state_changed rather than being mistaken for an evidence-driven recurrence.
- Port and CVE findings use per-instance discriminators; identity, rule-version, severity and text snapshots are also carried in finding history. Metadata-only revisions update the same finding and append `details_updated` / `rule_updated` events.
- Legacy rows are preserved. A canonical identity is assigned to one preferred legacy row per asset/rule; older duplicate rows are not merged and assetless legacy findings are left unkeyed.
- Test coverage includes duplicate-evidence idempotency, new-evidence update, recurrence, false-positive suppression, per-port separation, legacy identity backfill, v2→v3 history-table preservation and schema-v3 backup.

Still open: exhaustive rule catalogue coverage for all source adapters; stale/expiry and evidence disappearance; source-authoritative negative-result closure; additional per-instance discriminators for other rule families; verification-before-resolved; full rule-version lifecycle governance. No source outage is treated as proof that a target condition has disappeared.
## 16. Observation TTL and conservative freshness update (2026-12-30)

- Observation store APIs now accept an explicit source-provided TTL in seconds. Non-finite and negative values are rejected; zero expires at observation time; missing TTL remains unknown.
- Same-value refresh preserves an existing TTL if no replacement arrives; changed evidence does not inherit the previous value's TTL without a new TTL.
- Finding list/detail APIs include per-evidence freshness, expires_at, and aggregate evidence_freshness. Unknown evidence is not presented as expired; mixed fresh/expired evidence is explicitly reported as mixed.
- DNS history and ordinary passive DNS collectors pass source TTL into the primary observation row. Multi-resolver lookups use the minimum TTL only when all responding resolvers agree on the record set and provide TTL. Negative answers use RFC 2308 SOA negative-cache TTL (minimum of SOA RRset TTL and SOA.MINIMUM); missing SOA remains unknown. Changing TTL refreshes the same observation, while a timeout leaves TTL untouched.
- No finding state is changed by freshness evaluation. A timeout, missing source result or unpopulated TTL never resolves a finding.
- Tests cover optional TTL and freshness boundaries alongside finding API output, ordinary DNS A/AAAA TTL propagation, resolver agreement/minimum TTL, SOA negative-cache TTL calculation, missing-SOA unknown state and timeout non-mutation.

Still open: propagate source TTLs from CT/intelligence and remaining adapters; source completeness/negative-evidence contracts; event-time snapshots of TTL metadata; automated stale/expiry and resolution policy. DNS history RR TTL is already connected to the primary observation store. This update deliberately does not claim automated finding closure.

## 17. Finding classification and source diagnostics (2026-12-30)

- `finding_rules.py` now classifies current catalogued rule kinds as `fact` or `warning`, with explicit proof metadata. Hypotheses require an explicit hypothesis flag/classification; unknown/legacy rules remain `unclassified`.
- `diff.save()` applies this taxonomy on persistence and writes `classification`, `proof_class`, `rule_version` and `is_hypothesis` to the finding row. The append-only event trigger records taxonomy changes as `rule_updated`.
- Source/collector failures remain diagnostics in source_errors, scan stats and scan_task; explicit source_diagnostic events are excluded from finding persistence. A source failure is not converted to evidence about target state.
- Tests cover known fact/warning mappings, explicit hypotheses, unknown kinds, invalid taxonomy values and source-diagnostic rejection.

Still open: exhaustive catalog coverage for all current and future finding producers, adapter-specific proof semantics, and validation of source completeness. Taxonomy metadata does not itself establish semantic entailment or authorize finding closure.

## 18. Source evaluation and authoritative-negative contract (2026-12-30)

- SQLite schema v5 adds the append-only `source_evaluation` ledger with exact source/dataset/asset-set scope, scan run, source-task status, coverage-complete and absence-authoritative flags, persisted task timestamps and details.
- Recording is allowed only for a source selected in the run, a matching persisted source task with the same terminal status and task timestamps, and asset IDs belonging to the run organisation.
- Absence authority requires three explicit gates: source registry opt-in (`absence_authoritative: true`), a successful source task with complete coverage, and a globally completed scan run. The API/ledger rejects missing, partial, failed, skipped, mismatched or wildcard-scope claims.
- The read-only decision helper checks the newest result covering an asset/dataset; a newer partial/failed result supersedes an older complete result. An evaluation for a different asset set does not supersede a result for the queried asset.
- Source evaluation rows are immutable; scan detail includes parsed source_evaluations. The ledger does not modify findings.

DNS A, CT (crt.sh), DNS PTR, local ASN/RIR/GeoIP, HTTP/TLS, crawler, DNS brute and domain/IP network-scan are wired to append execution-only source_evaluation rows. Exact asset sets are recorded separately for each dataset: domain DNS, reverse DNS on actually queried public IPs, local IP enrichments, and explicitly selected active probes after scope approval. Every row retains the persisted terminal task status. The ledger distinguishes source-task identity from dataset scope, so one DNS task can produce both domain DNS and IP PTR evaluations, and one network-scan task can produce domain and IP scan evaluations.

All of these rows deliberately set coverage_complete=false and absence_authoritative=false. A successful collector invocation is not enough to certify complete per-asset coverage or prove that an empty response means absence. Active probe scopes are only recorded after the per-target scope gate passes. The source registry remains non-authoritative by default.

Still open: adapter-specific completeness and authoritative-negative semantics; remaining adapter integrations (notably vulnerability sources and global feeds); freshness policy; disappeared-evidence fixtures; and any automatic stale/closure transition. A source outage or incomplete run must never close a finding.

## 19. Findings UI audit/freshness surfacing (2026-12-30)

- Findings list now surfaces classification, aggregate evidence freshness, occurrence count and verified evidence source names.
- Finding detail surfaces proof class, rule version, first/last seen, recurrence, observation source/key plus TTL/freshness and newest audit events.
- Finding history supports descending cursor pagination for efficient latest-event display. Existing ascending cursor behavior remains available.
- UI presentation is metadata only: it does not change finding state based on evidence expiry and does not treat unknown classification as fact.

## 20. Execution-only DNS/CT source evaluation integration (2026-12-30)

- runner.run_org() now returns the exact in-scope domain asset IDs traversed for the selected DNS and CT adapters.
- jobs.execute_run() persists source_evaluation rows for dns (domain_dns_records) and crt.sh (ct_certificate_names) using the matching persisted scan_task terminal status.
- Each row records only the domain asset IDs actually traversed by the runner. Empty scope produces no row; partial/failed task states remain partial/failed in the ledger.
- These entries are explicitly execution-only: coverage_complete=0 and absence_authoritative=0. The adapters do not yet prove complete per-asset coverage or distinguish every authoritative negative response from incomplete/ambiguous responses.
- Regression tests verify exact domain-only scope, asset isolation, successful and partial task recording, and refusal to create an evaluation without an exact scope.

This connects real collectors to the audit ledger but does not yet authorize an absence or mutate a finding.

## 21. Exact-scope execution ledger expansion (2026-12-30)

- DNS PTR is recorded separately from domain DNS. Only globally routable IP rows actually passed to the PTR resolver are included.
- Local IP-to-ASN, RIR allocation and GeoIP evaluations use only the IP asset IDs passed to those local lookup functions.
- HTTP/TLS, crawler and DNS-brute evaluations capture the individual domain asset only after the active target has passed the existing scope check and the corresponding adapter branch is entered.
- Network-scan uses separate dataset keys for domain and IP targets. IP scan IDs are added only after the active scope check succeeds and the scan call is attempted.
- One persisted source-task status may back multiple dataset evaluations, but the dataset keys remain distinct. All remain execution-only with coverage/absence flags false.
- Regression tests verify the PTR scope, selected IP-only local enrichments, active domain source scope after the scope gate, and distinct ledger dataset keys/statuses.

No new live scan was executed to implement this wiring. The changes are limited to code paths, controlled test fixtures and GitHub Actions.

## 22. Selected-IP public-feed correlation ledger (2026-12-30)

- The public-IP feed matcher receives only the exact IP inventory rows selected for the current scan (or all eligible IP inventory when no asset filter is supplied).
- The runner returns those actual IP asset IDs under the `public_feeds` scope key; the scan worker records dataset `ip_public_feed_correlation` against the persisted `public_feeds` source-task status.
- Feed snapshot metadata remains attached to the existing feed asset, while findings/intel matches remain attached to their IP assets. The ledger entry records the IPs that were actually checked against the local feed snapshot, not a claim that they are absent from every threat feed.
- Entries remain execution-only with `coverage_complete=0` and `absence_authoritative=0`; local feed cache age/completeness is not yet represented as an authoritative negative-result contract.
- Tests verify selected-IP scope, source-task identity, exact dataset key and asset isolation.

The global government-advisory collector remains intentionally unscoped: it is an intelligence snapshot, not a target-specific evaluation.

## 23. Per-asset DNS A authoritative-negative proof (2026-12-30)

- DNS A is the first source dataset with a per-asset resolver proof contract. All resolvers must agree on the same explicit negative result (`NXDOMAIN` or `NoAnswer`); a fresh cache miss is required for negative proof.
- Positive answers, timeout, no response, mixed outcomes, disagreement, missing resolver rows and cached negative results never authorize absence.
- The runner returns exact `domain_dns_A_rrset` results per domain asset with cache provenance. The jobs recorder persists them after both source task and global scan run have completed successfully, in the same SQLite transaction as the terminal run status. Cache-hit/fresh-query provenance is scoped to the worker thread; result maps must equal the exact asset scope with no missing or extra IDs.
- The DNS registry opts in only for `domain_dns_A_rrset` and only proof classes `nxdomain_consensus` / `nodata_consensus`; other DNS datasets do not inherit that authority.
- The source-evidence decision helper remains read-only. After persistence, a separate rule-specific lifecycle policy now consumes only eligible `domain_dns_A_rrset` decisions and resolves the corresponding `DNS_A_PRESENT` identities.
- Tests cover resolver consensus, negative proof classes, cache rejection, partial outcomes, registry dataset allowlisting, asset-level isolation and completed-run gating.

The narrow DNS A lifecycle is implemented separately below. Still open: generic stale/expiry state machine and authoritative closure contracts for other DNS RR types and other source adapters. A DNS A negative cannot be reused to close findings that depend on AAAA, MX, TXT, PTR, CT, TLS, services or vulnerability intelligence.

## 24. Read-only finding revalidation status (2026-12-30)

- Finding list/detail APIs now emit `revalidation_status`: `current` when all complete supporting evidence is fresh, `partial` when fresh and expired evidence are mixed, `required` when every complete supporting observation is expired, and `unknown` when freshness cannot be established.
- An evidence set with invalid IDs, foreign-asset references, truncation, missing/unknown TTL or incomplete resolution is never treated as current or fully expired. The API exposes completeness and invalid-ID counts so consumers can explain the decision.
- Findings UI shows the revalidation state and explains that expired evidence requires a fresh check, not an automatic resolution. The finding's persisted state and risk score are deliberately unchanged.
- Regression tests cover incomplete evidence, a mixture of expired/fresh observations and all-expired evidence, along with API/UI production build.

The first source-authoritative exception is now implemented only for `DNS_A_PRESENT` on a fresh, complete, per-asset DNS A resolver consensus. All other freshness/revalidation statuses remain read-only: a stale state machine, scheduling/performing targeted revalidation, and closure policies for other exact finding identities remain open.

## 25. Narrow DNS A finding resolution lifecycle (2026-12-30)

Branch `aegis/finding-lifecycle-history` adds the first automatic source-authoritative finding lifecycle transition, limited to one current-state rule.

- `DNS_A_PRESENT` is emitted from a validated IPv4 `dns_A` observation and keyed by domain asset + A-record value. Historical `DNS_NEW` and `DNS_CHANGE` findings are not eligible.
- A negative DNS A result may resolve only an open/baseline `DNS_A_PRESENT` with one exact same-asset A observation, when the scan and DNS task are globally complete, task/evaluation timestamps match, the exact asset-result set is present, at least two resolvers agree on fresh NXDOMAIN/NODATA, no cache is used, and the DNS registry allowlists that exact dataset and proof class.
- The closure writes `resolution_source_evaluation_id` and `resolution_proof`; the append-only timeline classifies it as `source_resolved`.
- A subsequent fresh positive DNS A resolver consensus reopens the same automatically resolved identity only when the same A observation is refreshed during that scan. It increments the occurrence count, clears resolution metadata, and produces a `reopened` event.
- Before reopening, the policy revalidates the prior source evaluation, prior scan/task terminal statuses, timestamps, negative proof and exact evidence identity. Manual resolutions and operator suppressions are not auto-reopened.
- Schema v6 adds resolution provenance to finding and event rows. Schema-v5 databases are backed up as `.pre-v6.bak`; old event IDs/rows survive the event-table rebuild.
- CI and tests passed on implementation head `91538aeb4dda7f11bd0bee3100a3a068f37e2a91`; a further guard now verifies the previous scan/task timestamps before reopening and has its own regression test.

Still open: generic stale/expiry scheduling and evidence disappearance; authoritative completeness contracts for AAAA/MX/TXT/PTR, CT, TLS/services, vulnerability sources and feeds; broader rule catalog/proof governance. Time-based TTL expiry or an unavailable source does not close a finding.
## 26. DNS AAAA authoritative finding lifecycle (2026-12-30)

Branch `aegis/finding-lifecycle-history` extends the narrow DNS-A lifecycle to an independent IPv6 RRset.

- The runner resolves AAAA separately, validates/canonicalizes IPv6-only responses, records `dns_AAAA` observations and creates IPv6 inventory/edges.
- The source evaluation ledger carries a distinct `domain_dns_AAAA_rrset` dataset and scope. The DNS registry allowlists that dataset independently; the shared task must complete successfully, otherwise neither A nor AAAA negative evidence can close findings.
- `DNS_AAAA_PRESENT` uses a separate rule identity based on domain asset and canonical IPv6 value.
- A fresh, non-cached, complete resolver consensus NXDOMAIN/NODATA evaluation closes only the corresponding same-asset AAAA finding. A later fresh positive consensus reopens the same identity and increments occurrence count.
- `source_resolved` history preserves the source evaluation ID and proof class through the later reopen. A and AAAA proofs are never interchanged.
- Tests cover independent runner scopes, IPv6 consensus classification, AAAA closure/reopen, cache/failed-result denial and stale negative replay. Full tests and CI passed on implementation/test head `aaa4ec711bad91ab47e47a13a2f8475c7b180529`.

Still open: authoritative resolution contracts for MX/TXT/NS/SRV/CAA/PTR, CT, TLS/services, vulnerability sources and feeds.

## 27. Manual passive revalidation for findings (2026-12-30)

Branch `aegis/finding-lifecycle-history` adds an explicit revalidation request path from finding detail.

- `POST /api/findings/{id}/revalidate` is available only for open/baseline findings on domain/IP assets that are not out of scope.
- The request requires complete asset-scoped evidence references and derives sources only from an explicit passive-adapter allowlist. Unsupported and active-only sources are returned as unsupported; the endpoint never silently adds active web/TLS, crawler or port-scan sources.
- The resulting scan carries the exact finding asset ID and a `revalidation_finding_id` marker. Queued/running requests for the same finding are reused; an immediate SQLite write transaction serializes the deduplication check and queue insert.
- The source allowlist is derived from `jobs.default_sources('passive')`, matching the actual `execute_run()` dispatch path. Runner-only tentacles that are not dispatched independently (`threat_intel`, `passive_dns`) are rejected as unsupported so the operator does not receive a false-positive queued revalidation.
- Finding detail UI exposes a passive-only revalidation action, shows the run ID and supported/unsupported sources, and refreshes finding/history/scan queries after queue success.
- Tests cover exact asset scoping, source allowlisting, active-only rejection, duplicate queued-run reuse, closed/suppressed state rejection and foreign evidence rejection.

The request does not directly change finding state. TTL expiry only makes evidence due for revalidation; it is never interpreted as disappearance. Automatic closure remains restricted to the existing exact, fresh, non-cached, per-asset DNS A/AAAA resolver-consensus proof contracts.

Still open: generic stale scheduling/expiry, adapter TTL propagation beyond the sources already covered, authoritative negative/positive proof contracts for other datasets and their disappeared-evidence regression fixtures. No source outage or missing observation is used as a negative proof.

## 28. Canonical finding writer and static producer inventory (2026-12-30)

The last direct production finding writer outside `diff.save()` was `AEGISEngine.add_finding()`. It previously wrote rows directly and could bypass stable rule identity, recurrence, canonical evidence handling and lifecycle history.

- Engine findings now use the shared `diff.save()` implementation and therefore receive the same identity, classification, recurrence and append-only `finding_event` semantics as scan-generated findings.
- The engine checks that the asset belongs to its own organization and requires at least one valid observation reference belonging to that exact asset. Arbitrary, foreign, malformed and missing citations cannot be attached.
- An optional identity discriminator supports multiple instances of one rule on one asset; deterministic dictionary key ordering preserves identity across equivalent input objects. Existing positional arguments remain compatible and confidence is retained.
- Tests exercise idempotency, evidence replacement, resolved-to-open recurrence, per-instance identity, missing-evidence rejection and cross-organization asset rejection.
- A new AST-based regression extracts literal kind strings from the current `classify()`, `compute()` and `static_checks()` implementations, then requires each to be present in both the explicit producer inventory and canonical rule catalogue. The generated DNS A/AAAA kinds are explicitly covered separately.

This closes one bypass and hardens the current static producer inventory. It does not mean every future adapter has an authoritative proof contract: dynamic/legacy rule kinds stay unclassified until registered, and remaining source/dataset proof contracts plus semantic rule reviews remain open.
## 29. Primary DNS A/AAAA TTL and cache-hit confirmation semantics (2026-12-30)

- The primary `runner.cached_dns()` A/AAAA path now copies the resolver's consensus-derived TTL into the matching `dns_A` / `dns_AAAA` primary observation.
- Only a fresh cache-miss query updates the observation timestamp and TTL. A cache hit can still keep known IP inventory and `resolves_to` graph edges intact, but it no longer refreshes the underlying observation or extends its evidence lifetime.
- Per-asset DNS A/AAAA source-evaluation details include the TTL and cache provenance.
- The DNS history collector keeps its independent positive RRset / negative SOA TTL rules, and the ordinary DNS record collector continues to pass actual adapter-provided TTL values.
- Regression tests assert min TTL persistence for agreeing A/AAAA resolver results, then pin the observation timestamp and verify that a later cache hit cannot move it forward or modify the TTL.

Missing TTL and resolver disagreement remain `unknown`; no value is synthesized. This change fixes primary DNS evidence freshness and does not expand automatic closure beyond the existing authoritative A/AAAA proof contracts.
## 30. Email-policy exact-scope source evaluation (2026-12-30)

- The email-policy collector now reports the exact domain asset on which its SPF/DMARC/DKIM check was attempted.
- `jobs._SOURCE_EVALUATION_DATASETS` maps that scope to the persisted `email_policy` source task and dataset `domain_email_policy`; the append-only ledger therefore records exact run/source/task status and asset set.
- The row is execution-only: both `coverage_complete` and `absence_authoritative` stay false. A completed query batch is not a complete negative proof for all mail-policy records or DKIM selectors.
- Regression tests cover asset-scope isolation in `runner.run_org()` and verify the ledger's exact dataset, asset set and non-authoritative flags.

Remaining work is a trustworthy per-record completeness and negative-proof contract for SPF, DMARC and DKIM before any mail-policy finding can be resolved automatically.
## 31. Runner-to-ledger source-scope consistency guard (2026-12-30)

- Added an AST regression that discovers literal scope keys emitted by the runner through `record_source_scope()`, `source_asset_ids[...]` and `source_asset_ids.setdefault()`.
- Every discovered runner scope must exist in `jobs._SOURCE_EVALUATION_DATASETS`; otherwise the source-evidence test fails. This prevents a collector from being integrated into runner execution but silently omitted from the durable coverage ledger.
- The test is intentionally one-way: job-owned or service-level datasets may exist in the ledger without being emitted by `runner.py`, but every runner-emitted scope needs a registered exact source/task/dataset mapping.
- The guard complements email-policy execution-only coverage and does not upgrade coverage/absence-authority flags for any adapter.
## 30. Email-policy positive TXT TTL propagation (2026-12-30)

- The email-policy adapter now returns source-provided TXT RRset TTL metadata for positive SPF, DMARC and DKIM selector answers.
- SPF and DMARC each retain their own RRset TTL. The aggregate DKIM selector observation uses the minimum TTL among positive selector answers only when every positive answer has a TTL.
- Missing/unknown policy answers and positive DKIM responses with incomplete TTL metadata remain freshness-unknown. No negative TTL is invented.
- Runner stores the TTL map on the corresponding `email` observation rows but skips the private `_ttls` helper field itself.
- Tests cover extraction, conservative unknown handling and end-to-end observation persistence.

Email-policy source evaluation remains execution-only and non-authoritative. The configured DKIM selector list is bounded, so absence from that list is not complete proof that the domain has no DKIM policy; TTL metadata does not change that proof boundary.
## 32. Email-policy consensus snapshots (2026-12-30)

- SPF and DMARC policy checks now require complete agreement from the configured DNS resolvers before returning either a positive policy value or `status=missing`.
- Any resolver disagreement, absent response, timeout or partial positive response is reported as `unknown`; one resolver seeing a policy is not enough to promote the policy to a verified result.
- Resolver result metadata is preserved as per-asset SPF/DMARC evaluations in the exact `domain_email_policy` source-evaluation row, alongside the matching domain asset ID set.
- This evaluation is audit-only: the overall source-evaluation remains `coverage_complete=false` and `absence_authoritative=false`. No `NO_SPF` or `NO_DMARC` finding is auto-resolved from these snapshots.
- Positive SPF/DMARC/DKIM TTL values continue to use actual TXT RRset TTLs. No negative TTL is guessed. DKIM selector enumeration remains bounded and is not a completeness proof.
- Tests cover resolver agreement/disagreement, missing-vs-unknown classification, TXT TTL extraction, per-asset runner propagation and durable source-evaluation detail preservation.

The exact per-policy SPF/DMARC datasets now have narrowly scoped lifecycle policies: a fresh policy-present resolver consensus closes only the matching `NO_SPF`/`NO_DMARC` finding, and a later fresh complete missing-policy consensus reopens only a finding previously closed by that policy's source evaluation. Generic `domain_email_policy` remains execution-only, and DKIM stays non-authoritative because its selector list is bounded.
## 33. Exact SPF and DMARC finding lifecycle

- Split source-evaluation contracts now exist for `domain_email_spf` and `domain_email_dmarc`; the registry explicitly allowlists only those datasets and their corresponding policy-present proof classes.
- A fresh agreeing TXT resolver consensus that confirms SPF/DMARC presence resolves only the matching open/baseline `NO_SPF` or `NO_DMARC` finding with exact same-asset evidence. The event records `source_resolved`, source-evaluation ID and proof marker.
- A later fresh and complete TXT consensus that confirms the relevant policy is missing reopens only the same identity if its previous resolution provenance points to a valid matching email-policy evaluation. It increments recurrence and preserves the prior proof in the append-only event history.
- `diff.save()` is prevented from reopening source-resolved email findings solely because observation IDs changed; exact policy lifecycle validation owns that state transition.
- The aggregate email-policy ledger row remains non-authoritative. Partial/failed tasks, resolver disagreement, timeout, cached data, fewer than two resolvers, manual resolution without source provenance, accepted and false-positive states cannot close/reopen automatically.

DKIM remains non-authoritative because the configured selector list is bounded; this lifecycle applies only to the separately evaluated SPF and DMARC records.