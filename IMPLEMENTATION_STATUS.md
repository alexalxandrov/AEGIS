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
- VERIFIED is currently a manual operator attestation, not an automated ownership proof. Passive collectors still enrich candidate and third-party assets. The OUT_OF_SCOPE passive-filter gap described in this 2026-12-02 snapshot is addressed in PR #16 on its feature branch; it remains unaccepted until the current CI matrix passes and the PR is merged.
- CI verified Python compilation, Python tests, and frontend build on the feature branch before the final merge commit. The current PR's final merge commit is being revalidated.
- No configured Ollama URL, host, port, resolver address, or network endpoint was changed by the unified-agent work.


The current implementation milestone includes the unified Ollama agent and its CLI entry point. Existing frontend pages remain as supplied by the recovery branch; this pass focuses on the backend, safe active-scope enforcement, local monitoring, evidence provenance and repeatable validation.

Active collectors require both an explicit active mode and a VERIFIED asset. Enforcement runs at the engine and runner boundaries immediately before active work; exclusions are checked as well. Scope labels do not alter evidence-derived risk scoring. CANDIDATE and THIRD_PARTY assets remain available for passive enrichment. At the time this 2026-12-02 snapshot was written, full passive exclusion of OUT_OF_SCOPE assets was a validation gap; PR #16 implements the missing target-level filters, pending CI acceptance and merge.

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
- The shared source refresh path is implemented for CLI/API: it persists both `source_registry` state and `source_health`, isolates an unexpected per-provider adapter exception, checks fixed public fixtures or local snapshot state, and reuses publisher TTL/backoff policy for cached feeds. The persisted health tables currently hold the latest state, not an append-only health timeline. Current real-world availability still requires an operator-side check.
- Add a durable retry scheduler and lease-expiry recovery for queued tasks; current workers perform atomic run-specific claims and persist cancellation/progress, but do not yet implement a complete persisted retry policy or expired-lease reclamation.
- Core passive source integrations exist: selected CT log mirror, multi-resolver DNS and append-only DNS history, SPF/DKIM/DMARC, RIPE RIS MRT archive, local IPtoASN/NRO/RIR/GeoIP snapshots, local NVD/EPSS/OSV, SSLBL and selected public IP/CIDR feeds. RDAP, WHOIS, RIPEstat and Team Cymru per-object lookup APIs are retired; BGP is provided through public RIPE RIS bulk archives rather than per-IP APIs. Shodan InternetDB, Wayback and Common Crawl adapters are also excluded from the current source design.
- Expand active collector integration coverage, source-specific timeouts/rate limits and bounded target expansion. API active/full modes and the worker path are enabled; DNS brute is explicitly propagated, but real lab validation and all per-source failure cases remain outstanding.

### P2 — graph, findings and risk
- Complete temporal graph traversal, snapshots/time travel and relationship confidence.
- Diff findings, risk scoring and generic finding creation accept only integer observation IDs that resolve to the same asset; boolean/float/foreign references are rejected. A new API endpoint `POST /api/orgs/{org_id}/risk/reassess` persists explainable risk snapshots, and `GET /api/orgs/{org_id}/risk` returns the latest snapshot per open finding while retaining historical assessments.
- Implement fully explainable risk scoring for CVSS, EPSS, KEV, exposure, reachability and confidence without inventing missing values.
- Inventory baselines now persist an organisation-level baseline timestamp, so existing assets are hidden from future NEW_ASSET events while assets discovered later remain visible. Remediation revalidation and further baseline/diff edge-case coverage remain outstanding.

### P3 — AI Analyst

Implemented in the current recovery increment:
- The primary `POST /api/ai/ask` route now uses `aegis.ai_advanced.ask_with_tools`.
- The AI Analyst can request only fixed read-only database queries. The unified AI.py runtime exposes fixed inventory, findings, observations, changes, collectors and passive-collection tools; it does not expose arbitrary SQL, shell, Python execution or file writes. Tool arguments are validated and organisation-scoped.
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

- Source registry initialization is metadata-only; `aegis check` and `POST /api/sources/refresh?network=true` perform explicit fixed-fixture/local-state checks through the shared refresh path. `source_registry` and `source_health` persist the latest status, not an append-only health timeline. Public-feed TTL/Retry-After/backoff and per-source exception isolation exist; a durable scheduled retry queue for failed providers remains incomplete.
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

Known boundaries: only domain assets are supported; the global `AI.py` cycle is not yet unified with the scheduler; alert delivery and scheduled digests are not implemented. The monitoring roadmap remains incomplete.


## Roadmap phase-count record (2026-12-29)

- Formal roadmap phases closed: **0/11**. Each phase has implemented components, but none has passed every phase-level acceptance criterion and its required operational validation.
- Recovery checklist in GitHub Issue #5: **17/22** work items complete (77.3%); **7/8** recovery acceptance checks complete (87.5%). These are repair-plan figures, not product-completion percentages.
- Phase 5 is partial: the merged per-domain scheduler supports critical/high/standard intervals of 1h/6h/24h and passive-first asset-scoped jobs. Alerts, scheduled digest, non-domain cadence and a week-long unattended test remain open.
- CI for merged PRs #6–#15 passed Python 3.11/3.12 tests, compileall and frontend build. Clean install, operator-host Ollama lifecycle and controlled real-network smoke checks remain unverified.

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

The separate passive `OUT_OF_SCOPE` hard-filter is implemented in PR #16 (CI green; merge pending): Engine denies direct passive tentacles for excluded assets; Runner filters excluded domains, IPs, CPE/CVE/package assets and graph targets; DNS history and Certificate Intelligence skip excluded roots/inventory names/endpoints; BGP RIS correlation skips excluded IP/ASN targets; the direct CLI DNS diagnostic fails closed for names marked OUT_OF_SCOPE. Candidate and third-party assets remain passively enrichable. Regression tests verify that collectors are not called for excluded targets.


### Passive OUT_OF_SCOPE hard filter (PR #16; CI green, merge pending)

This follow-up turns the scope contract's `OUT_OF_SCOPE = nothing` into a target-level invariant across passive collection. Engine checks direct passive tentacle calls; Runner filters domain, IP, CPE, CVE and package inventories before local/public-feed enrichment and prevents graph links to excluded destinations; DNS history and Certificate Intelligence filter roots, inventory names, endpoints and graph nodes; BGP RIS correlation skips excluded IP/ASN assets; the standalone CLI DNS command blocks explicitly excluded names. `CANDIDATE` and `THIRD_PARTY` remain eligible for passive enrichment. Regression tests cover both blocked targets and preserved candidate/third-party behavior. GitHub Actions passed on head 7506171a367ee5f9c346ccc29d60e2b9e4b291d3: Python CI, Python 3.12 test workflow, compileall and frontend production build. PR #16 is still open and has not been merged; the main branch remains unchanged.


### Tentacle contract unification (PR #16; CI green, merge pending)

- `aegis.tentacles.base.BaseTentacle` is the single canonical interface: `run(target)` returns an observation mapping for Engine persistence.
- Historical import `aegis.tentacle.Tentacle` now aliases `BaseTentacle`; the conflicting `run(conn, asset)` shape is removed.
- Added `examples/tentacle_example.py` outside the Engine's auto-discovered package, plus `docs/TENTACLE_CONTRACT.md`.
- Added a no-network engine integration test. CI passed on head `c63c9b1efcc324089068a3f207f1a60d349a9067`: Python 3.11, Python 3.12, compileall and frontend production build.
- PR #16 remains open; these changes have not been merged into `main`. Local clean-install and Ollama-host verification remain outstanding.


### Scope transition audit (PR #16; CI green, merge pending)

`scope.set_scope()` now records successful state transitions in the shared `action_log` as well as `scope_decision`, using the caller's SQLite connection and transaction. A regression test verifies that rolling back the caller transaction rolls back the asset state, scope decision and audit event together. CI passed on head `5bee556a5dbfacf9153fed3bee7599dbeb7f93d3` in Python 3.11 and 3.12; compileall and frontend build also passed. PR #16 remains open and unmerged.


### Fresh-install CI smoke check (PR #16; CI green, local validation pending)

Added `tests/test_clean_install_smoke.py`. In a fresh temporary `AEGIS_DATA` directory the test runs `python -m aegis init`, validates the created SQLite database, checks the required core tables and `PRAGMA integrity_check`, and confirms the default bind host is `127.0.0.1`. It sets an unreachable local Ollama URL but does not call the Ollama API, and uses no Docker. GitHub Actions passed on head `a626589ec486107f37440b1982c0e337e21198da`: Python 3.11 CI and full test suite, Python 3.12 full test suite, compileall and frontend build. This is CI evidence only; a clean install and Ollama lifecycle on the operator's Linux host remain outstanding.


### Source registry health consistency (PR #16; CI green, merge pending)

`aegis check` previously wrote only `source_health`, leaving `source_registry.available`, `last_ok` and `last_error` stale for the API. CLI now uses the same `sources.refresh(network=True)` path as the API, so registry and latest health columns are updated together. `sources.refresh()` also isolates unexpected per-source adapter exceptions and continues checking remaining sources. A regression test checks healthy, failed and exception-raising sources and confirms synchronized `source_registry`/`source_health` state. CI passed on head `0eafa54c1f51ae498b1fdbe843990d683adb1c9e`: Python 3.11 and 3.12 full test suites, compileall and frontend build. Live source availability and current publisher policies still require a check from the operator's environment.


### Government advisory health semantics (PR #16; CI green, merge pending)

The registry no longer reports Government advisories healthy merely because public feed URLs are configured. `check_source()` now requires a saved `public_advisories` observation, checks its `last_confirmed`/`first_seen` age against the collector's 12-hour cache window, parses the stored report and reports partial provider failures as degraded. The registry refresh passes its SQLite connection into the health adapter. Tests cover missing, fresh, stale and partially failed collection states. A first test run caught a query against a nonexistent `observation.timestamp` column; the query was corrected to the actual `first_seen` and `last_confirmed` schema fields. CI passed on head `ea288149e6a94159975393e43ba65f60be8ec1a9`: Python 3.11 and 3.12 full suites, compileall and frontend production build.


### Temporal graph removal idempotency (PR #16; CI green, merge pending)

`Graph.remove_edge()` previously looked for any historical `active=1` event, so repeated removals could append duplicate inactive events after the relationship was already absent. It now checks only the latest event state (ordered by `observed_at,id`) and emits a tombstone only when the latest temporal state is active or the current edge row still exists. `tests/test_graph_temporal.py` verifies reconstruction before/after add, remove and re-add, evidence IDs/confidence, and that a repeated removal does not create a third event. CI passed on head `ecc0bdb248d7864a0a30ba973850d5f56d996fa9`: Python 3.11 and 3.12 full suites, compileall and frontend build.


### Scan queue restart semantics audit (PR #16; CI green, merge pending)

Clarified that `db.claim()` is an atomic status claim, not a time-based lease: the task schema has no lease expiry or heartbeat. Scan startup recovery intentionally marks in-flight `scan_run` rows `interrupted`, their `scan_task`/queue task rows failed, and leaves never-started queued runs queued for dispatch. This avoids silently replaying potentially active collection after a process restart, but automatic retry/backoff and expiring leases are not implemented. Added `tests/test_queue_recovery.py` to lock down this restart behavior, and corrected misleading lease wording in `db.py`/`jobs.py`. CI passed on head `372dcece5614092c4b91abae31d11987da60f943`: Python 3.11, Python 3.12, compileall and frontend production build.


## Confidence scoring foundation (2026-12-29; PR #16, partial)

- Added observation-level `evidence_class` and `attribution_confidence` without
  changing existing passive/active `source_class` semantics.
- Added deterministic asset confidence aggregation. Repeated observations
  within one declared class do not stack; distinct reviewed classes combine;
  TTL-expired evidence is excluded.
- Tentacles can declare evidence class, existence confidence and direct
  attribution confidence. Unclassified adapters do not raise the asset scores.
- Attribution is deliberately not inferred from DNS, ASN, CDN, domain-name
  shape, or VERIFIED scope.
- Tests cover class aggregation, repeat observations, TTL expiry, separate
  attribution, persistence and Engine metadata propagation.
- Remaining: classify each adapter's provenance/independence, document
  calibration limits, add graph-edge confidence correlation, and validate on
  permitted seed domains. Phase 1 remains partial.
