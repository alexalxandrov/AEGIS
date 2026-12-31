# AEGIS — current implementation snapshot

**As of:** 2026-12-30  
**Main:** d553066a2f27f4739d8ed6f259a31452ef3b9f89  
**Architecture:** Python + FastAPI, React/Vite, SQLite, local-first, no Docker, local/optional Ollama.

## Current status — authoritative summary

- Repair Issue #5 remains complete: 22/22 checklist items and 8/8 repair acceptance checks.
- Roadmap v3 remains **0/18 fully accepted product stages**. The stages contain code-complete foundations, but full acceptance still requires operator, source-coverage, end-to-end, security, calibration or soak evidence.
- The five original engineering workstreams are integrated:
  - PR #43 — worker lease/retry/recovery in main.
  - PR #44 — claim validation in UnifiedOllamaAgent, reapplied via PR #48.
  - PR #45 — canonical finding/organization risk scorer, reapplied via PR #49.
  - PR #46 — temporal asset lifecycle and graph diffs, reapplied via PR #50.
  - PR #47 — source-evaluation ledger and finding lifecycle, reapplied via PR #51.
- Subsequent product foundations integrated:
  - PR #52 — remediation records, append-only audit and passive evidence-bound verification.
  - PR #53 — versioned statistical baseline snapshots, median/MAD and insufficient-data gates.
  - PR #54 — offline/read-only doctor and verified SQLite backup/restore CLI.
  - PR #55 — one shared fail-closed claim validator across AI Analyst, AI Advanced and UnifiedOllamaAgent.

## Verified in CI

The merged PRs above passed their respective Python tests and/or full CI workflow including frontend production build. Current merged implementations include regression tests for worker leases, temporal graph reconstruction, finding recurrence/source authority, remediation state transitions, baseline sample coverage, backup/restore safety and claim-level citation rejection.

CI does **not** prove the following operator-side properties, none of which is claimed as performed here:

- clean install and upgrade/restore rehearsal on the operator's own supported OS and a copy of their real SQLite database;
- live Ollama/model quality, latency and memory tests on the configured host;
- real external-source connectivity on a controlled, owner-authorized target;
- real Telegram/SMTP/HTTPS-webhook delivery with operator credentials;
- a week-long unattended scheduler/notification soak;
- baseline calibration against at least 7–14 days of the operator's actual scan history;
- full source-authoritative absence semantics for every collector/finding type;
- complete security/privacy/legal review and release acceptance.

## Current remaining implementation gaps

| Area | Implemented foundation | Still incomplete |
|---|---|---|
| Data/source contracts | SQLite schema, migrations, evidence IDs, source registry and source-evaluation ledger | Canonical contract documentation and complete source adapter inventory/refresh/retry/health isolation |
| Discovery/scope | VERIFIED/CANDIDATE/THIRD_PARTY/OUT_OF_SCOPE, exclusions, passive filtering and active preflight checks | Full attribution confidence, bounded pivot/stop-list contract, comprehensive controlled-lab coverage |
| Graph/time travel | Asset lifecycle events, as-of nodes, edge history and paged temporal diffs | General source-authoritative edge reconciliation and as-of observations/findings |
| Findings | Stable identity, recurrence, append-only audit, narrow authoritative DNS/email resolution | Uniform lifecycle/expiry and authoritative absence policy for all source families |
| Risk | Unified finding/org score and initial historical snapshots | Full CVSS/EPSS/KEV/exposure/criticality contribution, reassessment on all material changes, calibration |
| AI | Claim-level citation IDs validated against organisation records; read-only tools | Semantic entailment, asset association and evidence-type sufficiency, full adversarial dataset and operator-host live model |
| Scheduler | Durable leases, heartbeats, fencing, bounded retry/reclaim and worker health | Source-adapter-specific transient retry, operational soak and resource tuning |
| Monitoring | Per-asset schedules for supported domain/IP/TCP-service/certificate profiles | Availability time series, p50/p95 latency, generalized source/schedule health and missed-run reporting |
| Remediation | Plan, owner/action/status, immutable event history and evidence-bound passive verification | Broader authoritative source coverage; verified linkage when findings recur across remediation attempts |
| Baseline | 7–14 day sample window, source coverage, robust median/MAD, Overview UI | Real-world history, replay/calibration, rate-of-change and richer DNS/CT/hosting variability models |
| Notifications | Durable outbox, Telegram/SMTP/HTTPS transports, retry and digest | Operator UI/secret management, real external delivery and unattended soak |
| UI/release | React routes and key workflows, worker health, remediation and baseline views | Full route-by-route inventory, E2E, accessibility, usability and error/stale/partial-state audit |
| Operations/security | JSON/CSV/Markdown exports, offline doctor, verified backup/restore helpers | Real restore drill/RPO/RTO, retention, metrics/resource budgets, load tests, full threat model and legal/security review |

## Agent handoff rules

The canonical rules remain in AGENTS.md: no Docker, no direct main commits, one branch/PR per task, backups before database migrations, no writes to user databases without explicit authorization, active work only on VERIFIED/non-excluded targets, and no claims of validation without actual test evidence.

The older implementation notes below are retained as historical recovery history. When they conflict with this snapshot or the current Roadmap v3 / Gap Analysis, use the current snapshot, roadmap.txt, concept.txt, and AGENTS.md.

---

## Recovery update (2026-12-29)

### Merged into main — data integrity and scope repair

PR #6 was merged as `1509b0452fdb88ef675aab126d28c085613db71e`.

- Engine observations now persist through the original SQLite connection; the erroneous `sqlite3.connect(str(self.db))` path was removed.
- SQLite observation-write errors propagate instead of being silently represented as success.
- Scope action logging uses the caller-owned connection and transaction.
- Certificate Intelligence checks both domain and destination-IP `VERIFIED` scope and exclusions immediately before TLS probing.
- `ScopeUpdate` API no longer reads a nonexistent request field; denied scope changes are committed to the audit log.
- Legacy database migration safely adds `verified_by` before normalizing that legacy column.
- Legacy TLS fingerprint uses SHA-256 of the complete DER certificate.
- GitHub Actions Python tests (Python 3.11 and 3.12) and frontend build passed for the merged repair PR.

The suspicious SQLite files named like `<sqlite3.Connection object at ...>` were inspected and removed in PR #9. Five identical non-empty files contained a valid SQLite schema with 23 tables and zero rows; the other two files were zero-byte placeholders. No observations or other user records were lost.

### Merged into main — starter/runner parity

PR #7 was merged as `beba0a4fd41faf34ca03017b3494d47bf4a4c00e`.

- `starter.py` creates durable scan records through `jobs.create_run()` and executes `jobs.execute_run()` synchronously in the foreground.
- API and CLI use the same `jobs.default_sources()` profile and the same `runner.run_org()`, diff and findings path.
- The passive CLI profile covers the full organization inventory; active HTTP/TLS and network-scan sources remain opt-in and scope-gated.
- Scan output is derived from persisted run/task status and real runner statistics rather than legacy per-tentacle call counts.
- Python tests on Python 3.11 and 3.12, compileall, and frontend build passed for the merged PR.

This closes the CLI/API orchestration parity item; it does not mark AEGIS concept-complete. Clean-install and real local smoke validation remain outstanding.

## Backend and agent work status (2026-12-02)

## Unified Ollama agent and active scope status (2026-12-02)

This section supersedes earlier statements in this document that described scope enforcement as deferred or informational-only.

- `AI.py` is now a compatibility launcher for the unified AEGIS Ollama agent; it no longer loads a separate GGUF model through llama.cpp.
- Startup waits up to 900 seconds for the configured Ollama model, warms it up, and runs passive collection/analysis cycles. Default monitoring interval is 900 seconds.
- Agent prompts and model-facing tool descriptions are in Russian. Model output is instructed to be Russian.
- Active collector execution is guarded in both `aegis.engine` and `aegis.runner`: it requires explicit active mode, a VERIFIED asset, and a non-excluded target.
- VERIFIED remains a manual operator attestation, not an automated ownership proof. CANDIDATE and THIRD_PARTY assets are eligible for passive enrichment; PR #17 subsequently closed the audited Engine/Runner OUT_OF_SCOPE passive-collection gap. New collectors and legacy entry points must retain regression coverage for this invariant.
- CI verified Python compilation, Python tests, and frontend build on the feature branch before the final merge commit. The current PR's final merge commit is being revalidated.
- No configured Ollama URL, host, port, resolver address, or network endpoint was changed by the unified-agent work.


The current implementation milestone includes the unified Ollama agent and its CLI entry point. Existing frontend pages remain as supplied by the recovery branch; this pass focuses on the backend, safe active-scope enforcement, local monitoring, evidence provenance and repeatable validation.

Active collectors require both an explicit active mode and a VERIFIED asset. Enforcement runs at the engine and runner boundaries immediately before active work; exclusions are checked as well. Scope labels do not alter evidence-derived risk scoring. CANDIDATE and THIRD_PARTY assets remain available for passive enrichment. PR #17 added a generic Engine denial and inventory-wide Runner filters for OUT_OF_SCOPE assets; this is covered by regression tests.

The scan orchestrator passes the selected source set down to the runner. Selecting one source must not silently execute unrelated collectors. Sources without an integrated orchestration adapter terminate as `skipped`. Worker execution now claims only its own scan task atomically, closes job-owned connections on all exit paths, finalizes cancellation states and calculates progress from per-source task completion. Findings created by the diff engine require observation IDs belonging to the same asset; DNS timeouts are distinguished from explicit no-answer results.

# AEGIS — Implementation status and recovery plan

Last reviewed: 2026-12-29
Current branch: `main` (PR #2 merged)
Product target: `concept.txt` + `roadmap.txt`
Deployment constraints: local-first, SQLite default, no Docker, loopback bind by default.

## Current state

The recovery branch repairs the most dangerous regressions introduced in the December 1–2 rewrite and restores a runnable path toward the product concept. It is a substantial recovery milestone, not yet a completed implementation of every roadmap requirement.

### Implemented in this branch

- Restored the full SQLite domain schema: organizations, seeds, assets, observations, edges, findings, tasks, source registry/health, action log, scan runs/tasks, change events, scope decisions, exclusions, evidence, AI analyses, risk assessments and orchestration state.
- Added migrations for reduced/legacy database structures. Existing observation and finding rows are preserved when old constraints/tables are rebuilt.
- Added a versioned SQLite backup (`*.pre-v1.bak`) before migrating an existing unversioned database.
- Observation storage is time-series capable: unchanged values refresh `last_confirmed`; changed values append evidence-backed rows. CT certificate observations are aggregated into deterministic snapshots to avoid false changes caused by row ordering.
- Active execution is gated by VERIFIED scope at the engine and runner boundaries. VERIFIED is an explicit operator attestation; automatic proof-of-ownership validation (DNS TXT or .well-known challenge) is not implemented.
- Starter accepts multiple targets and runs passive collectors by default. Active collectors require `--active` plus VERIFIED scope. Regression tests use fake collectors and do not send scans to public IPs.
- Runner separates passive DNS/CT/mail-policy collection, local IP-to-ASN matching and local CVE/EPSS enrichment from explicitly selected active HTTP/TLS, bounded network scanning, DNS wordlist enumeration and robots-aware same-origin crawling. A/AAAA records create linked IPv4/IPv6 assets.
- CLI seed, scan, run, probe and digest commands retain scope metadata; active runner operations are gated by VERIFIED and exclusions. DNS brute enumeration remains an explicitly selected active source and discovered names are linked into the graph.
- Active probes require an explicit operator-selected active/full mode and VERIFIED scope; exclusion checks run before an active operation. Subnet expansion is bounded and IPv4/IPv6 aware.
- Replaced the FastAPI stub with local API routes for organizations, seeds, assets, scope metadata, graph, findings, changes, scans, sources, exclusions metadata, settings, AI and JSON/CSV/Markdown reports. Active/full API jobs flow through the runner's VERIFIED/exclusion checks.
- Existing frontend code is retained but is outside the current implementation scope; no UI/site work is being done until the backend is complete.
- Scan startup recovery preserves queued runs for restart and marks only in-flight runs interrupted; the API resumes durable queued work on startup. Worker task claims are run-specific, scan completion/cancellation/failure states are persisted, and progress is derived from terminal source-task states. DNS brute selection is propagated into the active runner.
- IP-to-ASN enrichment uses a local IPtoASN SQLite range snapshot; RDAP, RIPEstat/BGP and archive lookup tentacles were removed from the active package. The crawler remains an active, page-limited, same-origin collector that respects robots.txt, bounds HTML evidence and applies a per-host delay.
- AI analyst prompts serialize collected evidence as untrusted data and explicitly instruct the model to ignore embedded instructions/prompt injection. Finding creation in both the diff engine and generic engine validates observation IDs against the finding's asset.
- Removed local fake pytest shims, added real development pytest and CI for Python tests/compileall and frontend build.

## Verified behavior and safety invariants

- An arbitrary new domain/IP is not marked VERIFIED by discovery.
- Engine rejects active collectors for CANDIDATE, THIRD_PARTY and OUT_OF_SCOPE assets; active collectors run only after VERIFIED scope and exclusion checks pass.
- Explicit operator attestation can mark an asset VERIFIED and is recorded in scope history.
- Starter can inventory operator-supplied targets passively. Active execution additionally requires a prior explicit VERIFIED scope decision for each target.
- Network scanner unit tests use mocked subprocesses and TEST-NET addresses; no public network scan is part of CI.
- API contract tests cover health, organization creation, seed creation and operator-selected active scan creation. Backend tests now cover run-confined task claiming, source progress, cancellation cleanup, DNS brute propagation, observation provenance and inventory baselines.
- Migration tests cover legacy observation/finding preservation, timeline history and backup file creation. A further fixture covers an organization table without its `created` column.

## Remaining work before concept-complete

### P0 — deployment and operational validation
- Perform a clean local install from the recovery branch on the operator's machine and inspect the resulting SQLite backup/migration.
- Run starter with passive collectors first, then validate active modules against a controlled local lab service. No real scan against public DNS resolver addresses was run in this development pass; active integration tests mock the network collectors.
- Verified scope enforcement bypass paths in `aegis/scope.py` and `aegis/exclusions.py`: `set_scope()` exclusion check now applies to all states (not just VERIFIED); `is_excluded()` now correctly handles CIDR patterns via a dedicated branch; both bypass paths fixed. All 235 regression tests pass.

### P1 — source and job orchestration
- Complete live health checks, centralized public-feed refresh policy, retry/backoff and durable failure isolation. API-key and per-object quota-bound providers are removed rather than wrapped.
- Add retry/backoff and lease-expiry recovery for queued tasks; current workers perform atomic run-specific claims and persist cancellation/progress, but do not yet implement a full retry scheduler or expired-lease reclamation.
- Continue integrating supported passive sources (CT, DNS, SPF/DKIM/DMARC and selected public TI file feeds) with durable provenance and health history. RDAP, RIPEstat/BGP, WHOIS and archive APIs are intentionally not part of the replacement design.
- Expand active collector integration coverage, source-specific timeouts/rate limits and bounded target expansion. API active/full modes and the worker path are enabled; DNS brute is explicitly propagated, but real lab validation and all per-source failure cases remain outstanding.

### P2 — graph, findings and risk
- Complete temporal graph traversal, snapshots/time travel and relationship confidence.
- Diff findings, risk scoring and generic finding creation accept only integer observation IDs that resolve to the same asset; boolean/float/foreign references are rejected. A new API endpoint `POST /api/orgs/{org_id}/risk/reassess` persists explainable risk snapshots, and `GET /api/orgs/{org_id}/risk` returns the latest snapshot per open finding while retaining historical assessments.
- Implement fully explainable risk scoring for CVSS, EPSS, KEV, exposure, reachability and confidence without inventing missing values.
- Inventory baselines now persist an organisation-level baseline timestamp, so existing assets are hidden from future NEW_ASSET events while assets discovered later remain visible. Remediation revalidation and further baseline/diff edge-case coverage remain outstanding.

### P3 — AI Analyst

Implemented in the current recovery increment:
- The primary `POST /api/ai/ask` route now uses `aegis.ai_advanced.ask_with_tools`.
- The AI Analyst can request only fixed read-only database queries. The AI.py scheduler runtime exposes fixed inventory, findings, observations and changes tools; direct passive collection from the LLM is disabled so collection goes through durable jobs. An explicitly enabled active tool remains VERIFIED/exclusion-gated. No arbitrary SQL, shell, Python execution or file writes are exposed.
- Citation IDs are validated against the SQLite records and organisation ownership before they are returned or saved. Supported identifiers include observations, findings, assets, changes, events, risk assessments and scan runs.
- Collected evidence and tool results are serialized as data and marked untrusted in the prompt. Finding explanations reference the finding ID; raw finding text is not spliced into the operator question.
- AI.py uses the same configured Ollama backend as the AI Analyst, waits up to 15 minutes for the configured model, warms it up and keeps it loaded while the agent runs. No silent model downgrade occurs.
- Regression tests cover tool allowlisting, organisation isolation, strict arguments, prompt-data separation and evidence-aware cache invalidation.

Remaining AI work:
- Citation validation currently proves that referenced IDs exist in the right organisation; it does not independently prove that every sentence, number, date or causal interpretation in the model's answer is entailed by those records.
- Fact-versus-hypothesis labeling and claim-level citation grounding still need deterministic enforcement and additional adversarial prompt-injection tests across collector evidence types.
- Validate the full Ollama lifecycle on the operator's Linux inference host. No Ollama URL, host, port, resolver value or network collector address was changed in this increment.

### P4 — product finish (deferred)
- Website/UI implementation and browser validation are explicitly deferred by the operator; do not spend the current development pass on frontend work.
- After backend completion, complete source diagnostics, settings, scan details, evidence browsing and error/loading/empty states.
- Add PDF exports and scheduled report delivery after deterministic report generation is stable.
- Add backups/restore UI and operator audit controls.
- Polish responsive layout, keyboard navigation and accessibility.

## Latest verified revision

- Main merge commit: `dafc0a445f2c49d942a4b59ba2babfadd50edbd7`.
- PR #2 (unified Ollama agent, Russian prompts, monitoring loop and VERIFIED scope enforcement) was merged into `main` on 2026-12-02.
- Full GitHub Actions CI run [#1090](https://github.com/alexalxandrov/AEGIS/actions/runs/46960742792) passed on merge commit `003c32d41c8492bfe87f8ecf37bc90797a099919`: Python compilation, Python test suite and frontend production build.
- The final documentation-updated branch head `b53fb2c0d3dfab27a73e9c9be160796c10c1e60c` passed Python tests in [run #257](https://github.com/alexalxandrov/AEGIS/actions/runs/46961287533). The documentation-only commit did not change frontend code.
- The actual merge commit is the current `main` head. GitHub did not return a separate workflow run for the merge commit itself.
- Live inference and native tool calling against the operator's Ollama host have not been tested from GitHub Actions; they require the local operator-side smoke test.
- The branch does not modify configured Ollama URL/model, resolver values or network target addresses.

## Known limitations in the current recovery branch

- Source registry refresh defaults to metadata-only; optional live health probes remain available. Public feed publisher terms/refresh intervals still apply; centralized retry/backoff and durable health history remain incomplete.
- The API supports passive, active and full scan modes. Active/full execution is explicit operator selection and additionally gated by VERIFIED scope; tests mock network activity.
- Worker execution is atomic per run and persists source progress and cancellation, but retries, lease expiry and a full scheduler remain incomplete.
- Monitoring is backed by stored change events/diff logic; full continuous monitoring/scheduler semantics still need validation.
- Reports currently support JSON, CSV and Markdown; no PDF or scheduled delivery.
- AI Analyst backend routes exist, but a full citation-grounding and prompt-injection audit remains outstanding.
- Frontend files were not changed in this pass; browser-based end-to-end validation has not been performed.
- GitHub Actions is the reproducible execution evidence for this pass. A clean local install and real network validation have not yet been performed.

## Acceptance gate for concept-complete

Do not mark AEGIS complete until all of the following pass on a clean machine and in CI:

1. Fresh install starts without Docker, initializes SQLite, binds to 127.0.0.1 by default and serves the UI/API from one local process.
2. Upgrade of representative existing databases preserves every row and has a tested restore path.
3. Active execution is allowed only after explicit VERIFIED scope and exclusion checks; passive enrichment of CANDIDATE/THIRD_PARTY inventory is separately permitted.
4. Complete passive filtering for OUT_OF_SCOPE assets across every legacy enrichment path, then add automatic ownership-proof options only after a separate operator-approved design.
5. Repeated unchanged collection refreshes confirmation timestamps without duplicating observations; changed values append history and create traceable change events.
6. Graph edges, findings and risk factors are traceable to stored evidence and source metadata.
7. Source outage is isolated and visible; worker resumes safely after interruption and honors cancellation/backoff.
8. Ollama analysis is read-only, citation-validated and resistant to prompt injection from untrusted evidence.
9. Main UI workflows, exports, error states and accessibility checks pass end-to-end.
10. Python tests, static checks and frontend production build pass from a clean checkout.


## Provider-quota cleanup and local snapshots (2026-12-02)

This section supersedes the earlier reconnaissance-expansion notes below the
"Latest verified revision" heading wherever they describe adapters now removed.
The earlier notes are historical and must not be read as the active source list.

### Removed from the collector/engine path

- IPinfo and Shodan InternetDB per-IP lookups.
- RIPEstat/BGP, RDAP and WHOIS tentacles; the WHOIS Python dependency.
- Team Cymru live WHOIS/DNS ASN lookup.
- NVD per-CPE API calls, CIRCL Vulnerability-Lookup, GitHub GHSA REST enrichment
  and FIRST per-CVE EPSS API calls.
- Common Crawl CDX, Wayback CDX, DNS-over-HTTPS cross-checks and archive adapters.
- Optional archive/search-provider aggregators whose providers need separate
  API credentials or have service-specific quotas.

Old provider names do not trigger requests. Registry refresh removes stale source
rows from its default canonical inventory; runner no longer invokes the retired
per-IP or domain-registration branches.

### Local replacements

- `aegis/tentacles/local_vuln_db.py` stores NVD 2.0 CVE/CPE applicability data
  and FIRST EPSS scores in a dedicated SQLite database. It supports full NVD
  yearly feeds, recent/modified delta feeds, and FIRST's daily complete CSV.
  CPE/CVE/EPSS lookups during scans are local-only.
- `aegis/tentacles/local_ip_asn.py` imports IPtoASN's combined IPv4/IPv6 TSV.GZ
  dataset into a dedicated SQLite range index. The scan-time collector resolves
  all global inventory IPs locally and adds evidence-backed ASN graph edges.
  No IP is submitted to a remote ASN lookup API.
- IPtoASN publishes the source dataset in the public domain (PDDL 1.0). The
  dataset is updated separately with `python starter.py --sync-local-asn`.
- NVD/EPSS commands are explicit: `--sync-local-intel-full` builds the initial
  NVD mirror; `--sync-local-intel` checks recent/modified NVD metadata and
  downloads the current daily EPSS CSV.

### New bulk intelligence layers (2026-12-02)

- OSV: `aegis/tentacles/local_osv_db.py` imports the complete public multi-ecosystem
  all.zip snapshot into SQLite. Package/PURL/version matching is local-only;
  the live querybatch and per-vulnerability detail client have been removed; the runner reads the local SQLite snapshot only.
  The importer preserves the upstream advisory JSON and records matching
  affected packages. A HEAD ETag is used when available to avoid re-downloading
  an unchanged archive.
- GeoIP: `aegis/tentacles/local_geoip.py` imports the monthly DB-IP City Lite
  IPv4/IPv6 CSV.GZ release into an offline SQLite range index. It records
  country, region, city and approximate coordinates without sending inventory
  IPs to a lookup API. DB-IP requires CC BY 4.0 attribution; AEGIS exposes
  attribution text and URL in each result payload.
- RIR: `aegis/tentacles/rir_stats.py` imports the consolidated NRO delegated
  resource dataset and indexes IPv4/IPv6/ASN allocation records locally.
  The runner records registry, country, allocation date and status evidence
  for every matching public IP.
- CT mirror: `aegis/tentacles/ct_mirror.py` refreshes the official CT log list,
  supports operator-selected RFC6962 logs, persists each log's cursor and
  indexes SAN/CN names. Each invocation has a work budget but no cumulative
  history cap: repeated syncs resume from the last returned leaf. Short
  get-entries responses advance by actual response length; 429/503 trigger
  backoff. A local CT index is used instead of crt.sh when all selected logs
  are caught up to their reported tree sizes.
- Public feeds: removed arbitrary parser truncation of large IPsum, Feodo,
  DShield and other feed records; CIDR correlation was changed from
  target-by-network nested loops to an indexed prefix lookup. File-size safety
  ceilings and publisher refresh policy remain.
- Government advisories: CISA KEV and RSS, NSA catalogue and CIA public
  reading-room collection no longer discard records after the first 500/1000.
  HTTP payload safety limits remain.
- Background jobs now include local RIR and DB-IP GeoIP data in their default
  local-first profile. Standalone local-RIR/GeoIP sources trigger a runner pass.
- Passive inventory iteration no longer truncates the first 300 assets/IPs.
  The legacy run limit is now reserved for per-invocation active network probes.

### Remaining external data access

- Official bulk endpoints remain necessary for refreshes: NVD, FIRST EPSS,
  OSV, IPtoASN, NRO/RIR and selected CT logs.
- Previously cached crt.sh rows are a local-only fallback while the selected CT mirror is incomplete; live per-domain crt.sh requests and automatic refreshes are disabled.
  When the selected logs are fully mirrored to their current reported tree sizes,
  CT name lookup is local. Fullness applies only to selected logs, not every
  CT log worldwide. The current parser does not yet validate signed tree-head
  signatures or Merkle inclusion proofs; treat indexed rows as source-attributed
  discovery evidence, not as cryptographically verified consistency proofs.
- Public feed publishers may change formats, update schedules, availability
  and licence terms. AEGIS caches responses and observes known refresh intervals
  and Retry-After/backoff; it does not bypass provider policy.
- DNS and explicitly selected active probes continue to use external network
  infrastructure and its ordinary operational policies.

"Unlimited" in this branch means removing account keys, paid per-user quotas,
per-object lookup APIs and arbitrary total-record truncation wherever a public
bulk dataset or local index can replace them. It does not mean infinite disk,
RAM, bandwidth or permission to evade publisher restrictions. File and record
size ceilings remain explicit safety checks; they must fail loudly rather than
silently truncate a dataset.

### Operator commands

Initial local datasets: `python starter.py --sync-local-all-full`.
Incremental refresh of all snapshots: `python starter.py --sync-local-all`.
Both commands run datasets sequentially, collect per-source errors and continue
refreshing independent snapshots. The full variant builds yearly NVD history;
the incremental variant updates recent/modified NVD feeds plus daily EPSS.

Incremental refresh:

- `python starter.py --sync-local-asn`
- `python starter.py --sync-local-rir`
- `python starter.py --sync-local-geoip`
- `python starter.py --sync-local-osv`
- `python starter.py --sync-local-intel`

Certificate Transparency mirror:

- `python starter.py --refresh-ct-log-list`
- `python starter.py --list-ct-logs`
- `python starter.py --sync-ct-log LOG_NAME --ct-max-entries-per-run 10000`
- `python starter.py --sync-ct-selected --ct-max-entries-per-run 10000` to resume all logs previously selected by the operator.

Repeat the same CT command to resume from its durable per-log cursor. Do not
select every log without considering storage, bandwidth and operator terms.

### Verification state

- Added local IPtoASN and NRO/RIR import/lookup tests.
- Added local OSV full-archive import, offline package matching and collector
  tests. This covers exact versions and ecosystem version ranges.
- Added CT leaf parser tests for X.509 and precertificate entries, short
  get-entries responses, durable cursor resume, local name lookup and log-list
  cache behaviour.
- Added tests that CISA KEV and RSS parsing preserve records beyond 500.
- Added tests for public feed matching and cache retry backoff. Public feed
  parsing no longer stops at fixed 100k/250k/300k record thresholds.
- GitHub Actions workflow exists for compileall and pytest, but no workflow run
  or combined status is currently returned for the latest draft PR head.
  No test pass is claimed until an actual run completes.
- AI Analyst/Ollama, model selection, prompts, configuration and AI call paths
  were not modified in this ingestion pass.

### SQLite artefact cleanup (2026-12-29)

The seven root-level files named like `<sqlite3.Connection object at ...>` were inspected before removal. Five non-empty files (172,032 bytes each) had the same Git blob SHA; the SQLite database was structurally valid and all 23 tables had zero rows, including assets, observations, findings and action logs. The other two files were zero-byte placeholders. No observations or other user records were present in these artefacts. They were removed from the tracked repository in a dedicated cleanup PR; the historical blobs remain recoverable through Git history.

### Crawler policy gap (next repair block)

The concept's strict no-resource-content rule takes precedence over the older contradictory paragraph that proposed storing raw HTML. PR #10 is merged: crawler uses same-origin sitemap/robots URL inventory and HEAD-only page checks; runner persists structured status/header observations with no page-body findings or raw HTML evidence. Regression tests cover body non-access, cookie exclusion, same-origin/scheme redirect rules and VERIFIED scope. CI passed on Python 3.11/3.12 and frontend build.


### Merged into main — persistent monitoring cadence

PR #11 was merged as `92b99188c06028be379a166616325fb50509f005`.

- SQLite stores one monitoring schedule per domain asset with `critical` (1h), `high` (6h) and `standard` (24h) cadence tiers.
- The API process atomically dispatches due schedules into durable, asset-scoped `scan_run` jobs and advances `next_run_at` in the same transaction.
- Overlapping queued/running scans for one asset are not dispatched; overdue schedules are picked up after API restart.
- Passive CT/DNS/email-policy collection is the default. Active HTTP/TLS and metadata-only HEAD crawler require explicit opt-in, current `VERIFIED` scope and no exclusions.
- Runner and diff are restricted to the selected domain asset; other inventory assets are not crawled by the scheduled job.
- Python tests on Python 3.11 and 3.12, compileall and frontend build passed for the merged PR.

Known boundaries: PR #20 unified the AI.py passive domain cycle with the durable scheduler and disabled direct passive LLM collection. PR #21 extended passive cadence to IP assets with asset-scoped PTR, local ASN/RIR/GeoIP and reputation-feed enrichment. Active IP, service and certificate cadence are not implemented. PR #25 added optional Telegram/email/HTTPS-webhook alerts and scheduled deterministic digests. The monitoring roadmap remains incomplete.


## Roadmap phase-count record (2026-12-29)

- Formal roadmap phases closed: **0/11**. Each phase has implemented components, but none has passed every phase-level acceptance criterion and its required operational validation.
- Recovery checklist in GitHub Issue #5: **21/22** work items complete (95.5%); **8/8** recovery acceptance checks complete (100%). These are repair-plan figures, not product-completion percentages.
- Phase 5 is partial: the merged scheduler supports passive and active domain/IP cadence; PR #25 added opt-in Telegram/email/HTTPS webhook delivery and scheduled deterministic digests. Service/certificate cadence, notification UI and week-long unattended validation remain open.
- CI for merged PRs #6–#12 passed Python 3.11/3.12 tests, compileall and frontend build. Clean install, operator-host Ollama lifecycle and controlled real-network smoke checks remain unverified.

See `roadmap.txt → Фиксация прогресса на 2026-12-29` for the per-phase breakdown.


### Merged into main — active entry-point and HTTP metadata audit

PR #14 was merged as `020199befc06392d749b496694fecfac0aeb802f`.

The audit covered Engine-registered active tentacles, runner/API/CLI/orchestrator jobs, the unified Ollama agent, starter Certificate Intelligence and legacy HTTP helpers.

- Engine gates `mode="active"`, `requires_scope=True` and legacy `active=True` classes through `scope.require_active`.
- Runner checks every selected domain and network-scan IP immediately before active work; API jobs, CLI commands and the AI agent use those Engine/Runner gates.
- Starter Certificate Intelligence checks both domain and destination IP scope/exclusions before TLS; crawler is active and VERIFIED-gated.
- Subtakeover now requires every CNAME destination to exist as a separate domain asset, be VERIFIED and pass exclusions before HTTP checks.
- Legacy HTTP/TLS helpers and webscan now use HEAD only, do not read resource bodies, do not follow redirects automatically, do not fall back to GET, and exclude cookies/query values from stored metadata.
- Regression tests cover the legacy active flag, body non-access, cookie/query filtering and independently verified CNAME targets. Python 3.11/3.12, compileall and frontend build passed.

At the time of this historical PR #15 entry, passive OUT_OF_SCOPE filtering was still open. It was subsequently closed by PR #17; see the dated enforcement section below.

## OUT_OF_SCOPE passive collection enforcement (2026-12-29)

PR #17 was merged as `e2e0fa25fe576eec6a2214a22c4ab5cd9eb99473`.

- The generic Engine now rejects passive tentacle execution for assets explicitly marked `OUT_OF_SCOPE` and records the denial in the action log.
- The unified runner skips `OUT_OF_SCOPE` domain assets and excludes `OUT_OF_SCOPE` IP/CPE/CVE/package assets from inventory-wide passive enrichment, including local IP-to-ASN, RIR, GeoIP, public-feed, DNS PTR and TLS-correlation paths.
- `CANDIDATE` and `THIRD_PARTY` remain eligible for passive enrichment; active probes remain separately gated by `VERIFIED` and exclusions.
- Regression tests cover the generic Engine denial, domain runner filtering and local IP intelligence filtering.
- GitHub Actions passed Python tests, Python compileall and frontend production build.

This closes the previously documented passive `OUT_OF_SCOPE` filtering gap in the audited Engine/Runner paths. PR #18 later added CI clean-install/API smoke, and PR #19 reconciled architecture docs. These repairs do not close any product roadmap phase: operator-host Ollama smoke tests, controlled-lab validation and other phase-level acceptance criteria remain outstanding.

## Phase 0 clean-install smoke gate (2026-12-29)

PR #18 was merged as `65fbac803813d43edb364fb56300ea4261dbef43`.

- Added a CI integration test that creates a fresh temporary SQLite data directory, runs `python -m aegis init`, starts `python -m aegis serve` with `AEGIS_HOST=127.0.0.1`, and verifies the local `/api/health` endpoint and core tables.
- The test runs without Docker and without contacting operator-supplied targets or Ollama.
- GitHub Actions passed Python tests (including the new subprocess/API smoke test), Python compileall and frontend production build.
- Corrected stale API/CLI text that incorrectly described scope enforcement as disabled/deferred.

This validates the reproducible fresh SQLite + local API startup path in CI. It does not replace the operator-host Ollama/model smoke test, live source diagnostics, or clean install on the actual target machine; Phase 0 remains partial.

## Architecture documentation reconciliation (2026-12-29)

The concept, README and run guide distinguish the current implementation from historical architecture proposals: SQLite/local-first/no Docker; `VERIFIED` for active work; `OUT_OF_SCOPE` excluded from all collection; durable per-domain scheduling through `aegis.jobs`. PR #20/#21 routed AI.py passive domain/IP monitoring through the durable dispatcher; PR #25 added opt-in alert delivery and scheduled digests; PR #28 added VERIFIED-only active IP cadence with exact asset filtering; PR #38 extended that profile with passive IP enrichment sources. Service/certificate cadence remains open pending a canonical parent-asset contract.

## Recovery checklist update (2026-12-29)

- PR #17: passive `OUT_OF_SCOPE` enforcement in generic Engine and unified Runner; regression tests and CI passed.
- PR #18: fresh SQLite install and loopback API health smoke test in CI without Docker; Python tests, compileall and frontend build passed.
- PR #19: concept/README/RUN/implementation status reconciled with SQLite/local-first/no-Docker architecture and current scheduler boundaries.
- Recovery issue #5 now records 22/22 work items complete (100%) and 8/8 repair acceptance criteria complete. PR #39 implements TCP service and certificate cadence with explicit VERIFIED service/IP parents and a real asset-scoped runner. Recovery counters do not imply product-phase completion; product roadmap acceptance remains 0/11.

## AI scheduler integration (2026-12-29)

PR #20 was merged as `b6a9f46aad7eddfd4ec06b24738468668602bfd0`.

- AI.py now creates missing passive schedules for explicitly selected domain targets and uses the same SQLite durable dispatcher and scan queue as the API.
- Existing operator schedules, including disabled schedules and their cadence, are preserved. OUT_OF_SCOPE assets are not scheduled.
- Direct passive collection from the LLM is disabled in scheduler mode; the AI loop analyzes evidence while durable workers perform collection.
- Asset-scoped DNS runs now limit PTR enrichment to selected IP assets and IPs linked to selected domains through `resolves_to`, with regression coverage.
- The new tests, Python 3.11/3.12 suites, compileall and frontend production build passed in CI workflows #1180 and #341.
- PR #21 subsequently added passive IP cadence and exact inventory filtering for IP enrichment. Remaining boundary at that milestone: active IP plus service/certificate cadence was incomplete. PR #28 subsequently added active IP cadence; service/certificate cadence remains open and recovery Issue #5 is now 21/22.

## Passive IP monitoring (2026-12-29)

PR #21 was merged as `e8affc07f907fc2bb2d39e1930314df3039ee7d2`.

- Durable monitoring schedules now support passive IP assets as well as domains.
- IP profile: PTR DNS, local IP-to-ASN/RIR/GeoIP snapshots and local correlation against public reputation feeds.
- The runner filters each IP enrichment adapter by the exact asset IDs in a scheduled run. Unrelated inventory IPs are not queried or enriched by that run.
- Active IP schedules remain disabled; service and certificate cadence are not yet implemented.
- CI workflows #1189 (Python 3.11 + compileall + frontend build) and #350 (Python 3.12 tests) passed.

## Notification delivery and scheduled digests (2026-12-29)

PR #25 was merged as `4c7a868e8e8c7cdcbe1bd7be909b0fa5dc2bfc95`.

- Added SQLite `notification_outbox` with idempotency keys, delivery leases, bounded retries/exponential backoff and terminal failure state.
- Scan alerts are queued only for new evidence-backed findings and new assets; unchanged static findings do not produce repeat alerts.
- Optional Telegram Bot API, HTTPS webhook and SMTP delivery are configured only through environment variables. Secrets are not stored in SQLite or Git.
- Scheduled deterministic digests are opt-in through `AEGIS_DIGEST_INTERVAL_HOURS` and do not require Ollama.
- API/AI scheduler loops dispatch the outbox; foreground CLI scans drain queued alerts after completion.
- CI workflows #1208 (Python 3.11 tests, compileall, frontend build) and #369 (Python 3.12 tests) passed.
- Delivery is at-least-once; a process crash after remote acceptance but before local acknowledgement can cause a duplicate.

## Alerts and scheduled digests (2026-12-29)

PR #25 was merged as `4c7a868e8e8c7cdcbe1bd7be909b0fa5dc2bfc95`.

- Added SQLite `notification_outbox` with channel-specific idempotency, delivery leases, bounded retries, exponential backoff and terminal failure state.
- Scan alerts are queued only for new findings or new assets/change events; repeated unchanged findings do not generate duplicate scan summaries.
- Telegram Bot API, HTTPS webhook and TLS-protected SMTP are opt-in through environment variables. Secrets are not stored in the database.
- Scheduled deterministic digests use `AEGIS_DIGEST_INTERVAL_HOURS`; no LLM is required.
- API/AI scheduler dispatches the outbox; foreground CLI scans also drain queued alerts.
- CI passed Python tests on 3.11/3.12, compileall and frontend production build.
- External delivery was mocked in tests; no live channel or week-long soak test is claimed.

## Active IP monitoring scope fix (2026-12-29)

PR #28 added explicit active IP cadence through `network_scan`.

- Active schedules for IPs require `VERIFIED` scope at creation and re-check scope immediately before execution.
- The active IP runner now filters to the exact IP IDs in `asset_ids`. A domain-scoped run can no longer fan out into unrelated organisation IP inventory.
- Passive remains the default; active IP schedule includes passive IP enrichment plus `network_scan`, still restricted to the exact scheduled IP IDs.
- Regression tests cover scope authorization, durable schedule dispatch and exact runner target filtering.
- Service and certificate schedules remain unsupported pending a canonical service/certificate-to-verified-parent execution contract.

## Recovery gap analysis (2026-12-29)

See `docs/GAP_ANALYSIS_2026-12-29.md` for the evidence-based subsystem review and acceptance work remaining.

- Temporal graph: edge `edges_at(timestamp)` exists; complete as-of asset/observation/finding reconstruction and arbitrary interval diff remain open.
- Risk: persisted explainable heuristic exists; full evidence classes, calibrated model and lifecycle integration remain open.
- AI: tools return organisation-scoped evidence IDs; sentence/claim-level citation validation remains open.
- Scan queue: queued work resumes after restart and in-flight work is marked interrupted; expiring scan-task leases and bounded retry/backoff remain open. Notification outbox has its own retry/lease logic.
- Remediation: manual finding state updates exist; automatic targeted verification and reopen-on-failure remain open.
- Notifications: transports and digest outbox exist; configuration UI and live delivery/soak validation remain open.
- Lightweight profile was conditional in recovery issue; no confirmed requirement was found, so the full local-first passive profile remains canonical.

Recovery counters must not be conflated with roadmap completion. Formal product roadmap remains 0/11 phases accepted.


## Service and certificate monitoring (PR #39)

- TCP service assets are materialized from actual open-port results as canonical `tcp://host:port` identities and linked to the exact parent IP with `exposes_service`.
- Service and certificate schedules use the existing durable SQLite dispatcher and scan queue. Service and certificate schedules are active-only.
- Scheduling requires a VERIFIED service and exactly one VERIFIED parent IP. Certificate scheduling additionally requires exactly one presenting service endpoint. The runner repeats both scope and exclusion checks immediately before the probe.
- Service checks perform a real bounded TCP connection. Known TLS ports are inspected with a real TLS handshake; normal certificate validation is attempted first, and an invalid certificate is explicitly marked invalid while a second connection retrieves its fingerprint for evidence.
- Certificate checks compare the observed SHA-256 fingerprint with the selected certificate asset. SNI is taken only from exactly one VERIFIED domain linked to the parent IP; otherwise no hostname is inferred.
- The Monitoring page now exposes schedule creation/list/removal. UDP service scheduling is not enabled.
- CI runs real loopback TCP and TLS integration tests, Python compilation/tests and frontend production build. No public or third-party targets were probed. Operator-host/live-target validation and the week-long unattended soak remain unclaimed.

## Scan worker lease and retry recovery (2026-12-29; branch `aegis/stage-06-scan-worker-leases`)

Stage 06 implementation work is in review on a dedicated branch; this does **not** mark Roadmap stage 06 accepted.

### Implemented in the branch

- SQLite schema version 2 additively extends `task` and `scan_task` with `max_attempts`, `lease_until`, `heartbeat_at`, `lease_token`; `scan_task` also persists `attempts` and `run_after`. Existing rows receive conservative defaults; the migration retains the established pre-v1 backup naming for databases whose `user_version` was not set.
- `db.claim()` atomically claims an eligible task, increments attempts, and assigns a unique fencing token plus expiry. `heartbeat_task()` renews only the current, unexpired lease. Token-guarded `finish()` rejects stale or expired owners.
- Scan workers start a heartbeat thread (30-second cadence, 120-second lease). Worker checkpoints, finalization and cancellation verify lease ownership; an old worker cannot mark a reclaimed run complete/cancelled.
- `recover_expired_tasks()` atomically reclaims expired scan leases. Remaining attempts are requeued with persisted jittered exponential backoff (30-second base, 900-second cap); the default budget is three total attempts. Exhausted work reaches a terminal failed state. Operator cancellation wins over retry.
- Startup recovery reclaims in-flight scan work from the prior process in batches of at most 250. Runtime scheduler ticks also reclaim expired leases. `kick_queued()` starts only scans whose persisted `run_after` is due.
- Source-task rows record their attempt/lease state. Retry clears run progress and prior transient stats so the next run has an honest progress view.
- Read-only `GET /api/worker-health` and the Monitoring UI expose scheduler running/stopping state, last successful tick/error type, active in-process workers, queued/due/running scans, expired leases and oldest queued-task age.
- `stop_scheduler()` closes worker dispatch before stopping the scheduler, then gives in-flight scan threads a bounded drain window (30 seconds by default). It never force-cancels a scan; if the deadline expires, the task/run lease is left intact and the incomplete drain is logged.
- API startup starts the scheduler (re-opening dispatch) before resuming queued scans. Startup recovery and runtime lease reaping exclude scan IDs whose local worker threads are still alive, preventing duplicate I/O during same-process lifespan restarts. After a real process exit, those threads are gone and expired leases are recovered normally.
- Retry classification is deliberately conservative: timeouts, connection/OS failures and SQLite busy/locked/temporary operational errors are transient; unknown worker exceptions fail closed.

### Regression coverage added

- Claim/heartbeat/finish fencing, including rejecting completion after expiry.
- Startup recovery with remaining attempts, persisted backoff and retry exhaustion.
- Operator cancellation preserved during restart recovery.
- Recovery of more than one startup batch.
- Two independent workers contending for the same scan task; exactly one claim succeeds.
- Completed/cancelled task replay is rejected; queued tasks respect `run_after`.
- Shutdown closes dispatch and boundedly drains workers; new scans are rejected during shutdown.
- A controlled blocked scan retains its original running status and lease when the drain deadline expires, then completes normally when released.
- Same-process startup does not reclaim a lease while the owning worker thread is still alive.

### Validation boundary and remaining work

- GitHub Actions passed Python compilation, the full Python test suite and frontend production build on code commit `c7fa5a146f20c8c7213b95582d86ae68f660e594` (CI run [#52635412719](https://github.com/alexalxandrov/AEGIS/actions/runs/52635412719); separate tests run [#52635412626](https://github.com/alexalxandrov/AEGIS/actions/runs/52635412626)).
- Source adapters whose errors are caught by Runner and returned as `source_errors` still yield a partial scan; adapter-level automatic retry remains deferred until each adapter has a source-specific transient/permanent error contract and idempotency review.
- The bounded shutdown policy is covered by controlled tests, but no operator-host validation or week-long unattended scheduler/notification soak is claimed. No public or third-party target was probed.

Roadmap stage 06 remains `PARTIAL` until PR review, final branch-head CI and operator-side operational acceptance (including unattended soak) are completed.
