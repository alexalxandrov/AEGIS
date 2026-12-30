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

## Finding lifecycle event history (2026-12-30; branch `aegis/finding-lifecycle-history`)

A SQLite append-only `finding_event` timeline records changes to finding records from the moment the migration is installed.

- Database triggers record `created`, `state_changed`, `reopened`, `evidence_updated`, `note_updated`, `details_updated` and `rule_updated` events, including previous/new state, current observation IDs, severity, text, identity key, rule version, occurrence count, actor label, note and a fractional Unix timestamp.
- Triggers make the audit path independent of whether a state/evidence update originates in the API or another SQL caller. Events are written in the same transaction as the finding mutation.
- Separate SQLite guards reject UPDATE and DELETE on `finding_event`; only INSERT is allowed, preserving the append-only audit contract.
- `GET /api/findings/{finding_id}/history` returns the finding's ordered event timeline and parsed observation IDs with bounded keyset pagination (`after_id`, `limit`, `next_after_id`). Event responses preserve the immutable raw `obs_ids` while exposing separate `evidence_obs_ids`/`evidence_refs` validated against the finding's asset.
- `GET /api/findings/{id}` and the organisation findings list expose compact `evidence_refs` (`id`, `source`, `key`, timestamps) and distinct source names. Every returned reference is revalidated against the finding's asset ID; foreign-asset and invalid IDs are omitted. Full observation payloads remain detail-only.
- Existing findings receive one `legacy_snapshot` with `history_precision=legacy_state_snapshot` at migration time. The migration does not fabricate prior state transitions; a marker prevents duplicate snapshots.
- Regression tests cover create, accepted, reopened, evidence update, note/detail/rule updates, legacy backfill idempotency, timestamp ordering, event immutability, foreign-evidence filtering and multi-page read-only API history.

### Remaining Stage 07 work

- The remaining stale/expiry model is deliberately split: TTL freshness is read-only; manual passive revalidation can be requested from a finding, but time passing never resolves it.
- Generic source-authoritative resolution remains limited to the DNS A/AAAA RRset contracts. Other DNS RRsets, CT, TLS/services, vulnerability intelligence, feeds and other adapters still need exact per-asset positive/negative completeness contracts before they may close findings.
- The revalidation endpoint starts passive sources only, scopes the scan to the finding's exact asset, rejects incomplete/foreign evidence references, reports unsupported/active-only sources, and deduplicates queued/running runs. Active probes remain an explicit operator scan workflow.
- A general stale state transition, automated retry cadence and disappeared-evidence/authoritative-negative regression model for the remaining datasets are not implemented.
- The API still permits manual `resolved`; verification-before-resolved policy is not enforced. Legacy audit snapshots do not reconstruct pre-migration transitions.

Stage 07 remains PARTIAL; the manual revalidation action is an operator-assisted refresh path, not generic automatic closure.

## Finding identity, recurrence and suppression (2026-12-30; branch `aegis/finding-lifecycle-history`)

SQLite schema version 3 adds stable identity/recurrence fields and severity/text snapshots to finding history. Existing v2 databases are backed up to `.pre-v3.bak` before migration.

- `finding_identity_key()` produces an opaque deterministic key from the asset, rule kind and optional stable discriminator. It excludes observation IDs and timestamps, so the same condition keeps its identity as evidence changes.
- A partial unique index on `(asset_id, identity_key)` prevents duplicate active records for the same rule instance. `NEW_PORT` and `NEW_VULN` use per-port/per-CVE discriminators so separate exposures are not collapsed into one finding.
- `diff.save()` still requires valid observation IDs belonging to the same asset. Re-saving the same evidence IDs is idempotent. New evidence updates the existing finding and its `last_seen`; the previous observation IDs remain preserved in append-only event history.
- New evidence reopens a `resolved` or `baseline` finding only when its observation-ID set changes. The same evidence cannot reopen a resolved finding. A real recurrence increments `occurrence_count`; a manual operator change back to `open` is recorded as `state_changed`, not a recurrence.
- `accepted` and `false_positive` are explicit suppression states and are not auto-reopened by source evidence. `diff.visible()` applies the same identity/evidence/suppression semantics before presentation.
- Finding rows carry `identity_key`, `rule_version`, `first_seen`, `last_seen` and `occurrence_count`. Event rows snapshot identity, rule version, occurrence count, severity and text alongside evidence IDs. Metadata-only changes are recorded as `details_updated` or `rule_updated` without creating a new finding. `GET /api/findings/{id}` includes linked observations with source/key; history endpoint exposes the rule/identity snapshot.
- Legacy migration preserves every old finding row. For each asset/rule group, only one preferred legacy row receives the canonical identity; duplicate historical rows are not silently merged. Assetless legacy findings are left without identity. Existing schema-v2 databases are backed up to `.pre-v3.bak` before migration; older schema-v1 backup coverage remains in the migration tests.
- Regression tests cover deduplication, new-evidence updates, recurrence, manual state changes, suppression, per-port identity, legacy duplicate preservation, v2→v3 event-table rebuild, severity/text snapshots, metadata-only updates and schema-v3 backup.

### Remaining Stage 07 work

- The base fact/warning/hypothesis/unclassified taxonomy is now enforced by `diff.save()` and the current rule catalogue. Remaining work is to catalogue every legacy/future producer and validate all adapter-specific proof semantics.
- Stale/expiry and source-authoritative finding closure are not implemented. A missing/failed/partial source must not resolve a finding.
- Explicit per-instance discriminators are currently supplied for ports and CVEs; other rule families need one when multiple independent instances can occur on the same asset.
- Rule version defaults to `1`; version bumps remain a rule-authoring responsibility. A full disappeared-evidence/authoritative-negative regression model remains open.
- The API still permits manual `resolved`; verification-before-resolved policy is not enforced.

This is a stable identity/recurrence increment, not full Stage 07 acceptance.
## Observation TTL and conservative finding freshness (2026-12-30; branch aegis/finding-lifecycle-history)

- store.observe() and store.observe_with_id() accept an optional source-provided TTL in seconds. Negative/non-finite TTL values are rejected; zero means expiry at the observation timestamp; None means unknown.
- Identical-value refreshes preserve an existing source TTL when no replacement is supplied; a changed observation without a new TTL does not inherit the old value's TTL.
- Runner _observe() accepts and passes an explicit TTL through to the store. Both DNS history and the ordinary passive DNS collector now propagate TTL into primary observations: positive RRset TTL is retained, negative answers use the RFC 2308 SOA negative-cache TTL (min(SOA RRset TTL, SOA.MINIMUM)) when present, and multi-resolver collection uses the minimum TTL only when answers agree and every responding resolver supplies one. Other adapters do not yet set this systematically; dedicated DNS history tables retain their own TTL/event history as well.
- Finding list/detail APIs expose each evidence reference's TTL, expires_at and freshness (fresh, expired, mixed, or unknown), plus aggregate evidence_freshness and the evaluation timestamp. They also expose read-only `revalidation_status` (`current`, `partial`, `required`, `unknown`) and `needs_revalidation`; unknown/foreign/invalid/truncated/incomplete evidence sets force `unknown` rather than false currentness.
- Missing TTL remains unknown; absent SOA metadata on NXDOMAIN/NODATA and legacy callback negative/zero sentinels remain unknown. Positive RRset TTL=0 remains an explicit immediate expiry. One unknown supporting reference prevents an aggregate claim that all evidence expired. A mixed set of fresh and expired observations is reported as mixed, not fresh. No finding state is mutated and no source outage is interpreted as resolution.
- Regression coverage includes valid mixed/fully expired evidence and incomplete/foreign evidence sets; the API emits a revalidation hint without modifying finding state or risk.
- Tests cover TTL validation, same-evidence refresh, replacement TTL, changed-evidence TTL reset, freshness boundaries, API freshness output, DNS history RR TTL propagation, ordinary DNS A/AAAA TTL propagation, resolver agreement/minimum-TTL selection, SOA negative-cache TTL calculation, missing-SOA unknown state, TTL refresh in place and timeout non-mutation.

### Remaining freshness work

- Extend source-provided TTL propagation beyond both DNS collectors to other adapters (CT/intelligence/etc.); DNS RR TTL is wired into the primary observation store.
- Define source-authoritative negative evidence and completeness contracts before any automatic stale/resolved transition.
- Historical event evidence refs currently preserve observation IDs and resolve current observation metadata; a historical snapshot of the TTL/last-confirmed values at event time is not yet stored.

This is a freshness metadata foundation, not automated finding expiry or closure.

## Finding taxonomy and source-diagnostic boundary (2026-12-30; branch `aegis/finding-lifecycle-history`)

- `finding_rules.py` is now used by `diff.save()`; the catalogue maps known rule kinds to `fact` or `warning` and a corresponding `proof_class`.
- Explicit hypothesis flags/classification produce `classification=hypothesis` and `proof_class=inferred`. The hypothesis flag accepts only boolean or integer 0/1; strings such as `"yes"` are rejected.
- Unknown/legacy rule kinds remain `unclassified`; the implementation does not guess them into facts or warnings. Explicitly supplied classification values are restricted to `fact`, `warning`, `hypothesis` and `unclassified`.
- Classification, proof class and rule version are persisted on findings. Existing SQLite triggers append `rule_updated` events for classification/proof/rule-version changes, and the history API exposes the event snapshots.
- Source/collector failures remain on the diagnostics path (`CollectorItems.source_errors`, `scan_task` status and scan stats). `finding_rules.is_source_diagnostic()` and `diff.save()` provide a guard so an explicit `source_diagnostic` event is not stored as a target finding.
- Regression tests cover known fact/warning rules, explicitly marked hypotheses, unknown kinds, invalid taxonomy values and diagnostic rejection.

### Remaining taxonomy work

- Catalogue every legacy and future finding producer; this catalogue currently governs the `diff.save()` rule path, not arbitrary direct SQL writes.
- Validate semantic proof strength and source completeness for each adapter-specific rule; `proof_class` is provenance metadata, not an automated truth/entailment score.
- Add adapter-specific regression fixtures as additional sources and finding rules are integrated.

This is the base classification contract, not completion of every future finding rule.

## Source coverage and authoritative-negative evidence contract (2026-12-30; schema v5, branch `aegis/finding-lifecycle-history`)

- New append-only SQLite `source_evaluation` rows record the exact `run_id`, organisation, source, dataset key, asset ID set, terminal source-task status, `coverage_complete`, `absence_authoritative`, task timestamps and result details.
- Recording validates that the source was selected in `scan_run.sources_json`, the matching `scan_task` exists, task status matches the recorded status and the task has persisted terminal timestamps. Caller-supplied times cannot override the persisted task times.
- Every asset ID must belong to the run's organisation; wildcard dataset keys, non-terminal states, empty/duplicate/invalid asset IDs and incomplete authoritative claims are rejected.
- Absence authority is opt-in only: `source_registry.meta_json` must explicitly contain `absence_authoritative: true`; the source task must be `done`, coverage must be explicitly complete, and the global scan run must also be `done`.
- `evaluate_absence_authority()` returns an explainable decision for one exact asset/source/dataset. A later partial/failed/skipped result covering that same asset/dataset supersedes an older successful result. A result that does not cover the asset does not supersede its earlier evaluation.
- SQLite guards reject UPDATE/DELETE on the ledger. `jobs.get_run()` exposes parsed `source_evaluations` on scan detail.
- The runner appends execution-only source evaluations for exact scopes traversed by CT (crt.sh), DNS PTR, other DNS record collectors, local ASN/RIR/GeoIP, IP public-feed correlation, HTTP/TLS, crawler, DNS brute and domain/IP network-scan adapters. Separate dataset keys distinguish domain DNS from IP PTR and domain scans from IP scans. Active collector scopes are captured only after the existing per-target scope gate succeeds. These non-A datasets still set coverage_complete=false and absence_authoritative=false. DNS A is handled separately under its own exact dataset and proof contract below. No ledger entry mutates or closes a finding.

### Remaining integration work

- Extend the integrated DNS/CT/PTR/local-IP/HTTP/TLS/crawler/DNS-brute/network-scan adapters with explicit per-asset completeness and trustworthy negative-result metadata; their current entries are execution-only and cannot prove absence.
- Wire the remaining adapters (especially vulnerability sources and global advisory snapshots) to exact dataset scopes without treating cache hits, skipped work or global feed snapshots as target absence.
- Keep `absence_authoritative` false for sources that cannot prove a negative result. No source registry entry is opted in by default.
- Implement stale/resolved policy only after real adapter contracts and disappeared-evidence/partial-coverage regression fixtures are in place.

This is a source-completeness foundation, not an automated finding closure implementation.

## Findings UI: classification, freshness and history (2026-12-30)

- Findings list displays the rule classification, aggregate evidence freshness, recurrence count and verified evidence source names.
- Finding detail displays proof class, rule version, first/last seen, occurrence count, verified evidence references with per-observation TTL/freshness and the latest audit events.
- The history endpoint supports newest-first cursor pagination (order=desc, before_id) as well as the existing oldest-first (after_id) flow. The UI requests the latest 20 events.
- The UI does not equate fact with semantic proof: it shows the rule taxonomy/proof metadata and keeps unclassified explicit. Expired/unknown evidence does not trigger a state change.

## DNS A per-asset authoritative-negative evidence (2026-12-30; branch `aegis/finding-lifecycle-history`)

- New `aegis.dns_evidence.classify_dns_rrset_result()` classifies one domain's A RRset from the actual resolver response map. Positive coverage requires matching non-empty answers from all configured resolvers; an authoritative negative requires every resolver to return the same explicit `NXDOMAIN` or `NoAnswer` outcome.
- Timeouts, no-response, missing resolver outcomes, disagreement, mixed positive/negative results and cache-hit negative answers remain `unknown`/incomplete. A cached positive result is non-negative and therefore cannot authorize absence for that asset.
- `runner.cached_dns()` retains separate cache provenance metadata without changing its existing result object/API. The metadata is worker-thread-scoped, so a concurrent cache hit cannot overwrite another worker's fresh-query provenance. The DNS A runner emits an exact per-domain `domain_dns_A_rrset` result and an explicit asset scope.
- `jobs._record_source_evaluations()` persists the DNS A per-asset results only when the exact source scope is covered. The per-asset result map must equal the scope's asset-ID set (no missing or extra assets). It writes coverage/authority only if every scoped domain has a complete positive/negative result, the DNS source task is terminal `done`, and the global scan run has already been persisted as `done`. The ledger write follows the terminal run update in the same SQLite transaction.
- The DNS source registry opts into absence proof only for dataset `domain_dns_A_rrset` and proof classes `nxdomain_consensus` / `nodata_consensus`. Source registry also has an exact dataset allowlist; authority cannot be reused for AAAA, MX, TXT, PTR or another DNS dataset.
- `evaluate_absence_authority()` remains a decision-only API. It grants authority only to the exact asset/source/dataset in the latest applicable evaluation and returns the stored proof class. It does not resolve or mutate a finding.
- Regression tests cover resolver consensus, cache-hit rejection, timeout/mixed/missing responses, registry proof-class and dataset allowlists, per-asset isolation, exact asset-set rejection (including extra results), global partial-run rejection, cross-thread cache provenance and runner/jobs integration.

### Remaining DNS/finding lifecycle work

## DNS A authoritative finding lifecycle (2026-12-30; branch `aegis/finding-lifecycle-history`)

SQLite schema v6 adds `resolution_source_evaluation_id` and `resolution_proof` to findings, and corresponding source-evaluation/proof snapshots to the append-only event timeline. `source_resolved` distinguishes evidence-backed closure from a manual `state_changed`. Existing schema-v5 databases are backed up as `.pre-v6.bak` before migration; existing event rows and IDs are preserved during the additive event-table rebuild.

- The first automated policy is intentionally restricted to `DNS_A_PRESENT` facts backed by exactly one validated same-asset `dns_A` observation and identity `(asset, DNS_A_PRESENT, IPv4)`.
- A `domain_dns_A_rrset` negative result closes only those open/baseline findings when the exact scan run and DNS task are both `done`, timestamps match the persisted task, asset set and per-asset result map are exact, at least two resolvers agree on fresh NXDOMAIN/NODATA, `cache_hit=false`, and source registry/dataset/proof allowlists authorize the result.
- A later fresh positive resolver consensus reopens the same source-resolved identity only when the same validated A-observation is refreshed during that completed scan. It increments `occurrence_count` and clears resolution provenance; the history trigger records `reopened`.
- Prior resolution provenance is rechecked against the persisted source evaluation, scan/task completion and timestamps before reopening. Manual `resolved`, `accepted` and `false_positive` states are not automatically reopened.
- `jobs.execute_run()` applies this narrow policy only after source evaluations are persisted in the same terminal scan transaction. Lifecycle result IDs/errors are included in scan stats.
- The policy does not close `DNS_NEW`, `DNS_CHANGE`, AAAA/MX/TXT/PTR, TLS, service, port, vulnerability or any other rule kind. TTL expiry, timeout, missing/failed/partial scans, cached negatives and non-authoritative evaluations do not close findings.
- Regression coverage includes authoritative negative closure, `source_resolved` audit data, partial/cache/single-resolver rejection, foreign-source evidence, accepted suppression, positive recurrence, manual resolution preservation and post-record scan/task timestamp tampering.

### Remaining DNS/finding lifecycle work

- Stale/expiry scheduling and generic resolution for other rule kinds/datasets remain open. Evidence freshness remains a read-only hint outside the DNS A policy.
- Other DNS RR types and adapters remain execution-only until they provide exact per-asset completeness and positive/negative proof contracts.
- Rule catalog coverage, full rule-version governance, and disappeared-evidence fixtures for other datasets remain open. An A-record absence never closes unrelated findings.

This completes one deliberately narrow authoritative DNS A lifecycle path, not general automatic stale/closure acceptance.
## DNS AAAA authoritative evidence and finding lifecycle (2026-12-30)

The DNS source evaluates A and AAAA as separate exact per-domain RRsets.

- The domain runner performs an independent AAAA lookup, validates IPv6 only, records `dns_AAAA` observations, creates IPv6 IP assets and `resolves_to` edges, and stores per-asset `domain_dns_AAAA_rrset` evidence.
- The DNS registry allowlists `domain_dns_AAAA_rrset` separately from A. Jobs record separate source scopes/datasets and only persist authority when the shared DNS task and global scan are terminal `done`, with an exact asset-result map. Failure in either lookup makes the shared DNS task partial and prevents negative closure for both datasets.
- `diff.compute()` emits `DNS_AAAA_PRESENT` only from a valid same-domain IPv6 observation, with a per-record identity that is independent of A findings.
- `apply_dns_aaaa_lifecycle_policy()` is restricted to `DNS_AAAA_PRESENT`: it checks exact dataset, exact same-asset dns_AAAA evidence, fresh non-cached resolver consensus (at least two resolvers), proof allowlist and persisted task/run timestamps.
- Fresh authoritative NXDOMAIN/NODATA closes only the matching AAAA finding and records `source_resolved`; a later positive consensus reopens that same identity, increments occurrence count and preserves the prior closure proof/evaluation ID in the immutable event.
- The A policy cannot close AAAA and vice versa. Cached/partial/failed/disagreeing/malformed results do not resolve findings.
- Regression tests cover independent A/AAAA runner execution and scopes, IPv6 positive/negative resolver consensus, AAAA closure/reopen, cache/failed-result denial and stale evaluation replay.

Only A and AAAA have authoritative DNS lifecycle policies. Other DNS RRsets and non-DNS sources remain non-authoritative until their per-dataset completeness/proof contracts are implemented.

## Manual passive finding revalidation (2026-12-30; branch `aegis/finding-lifecycle-history`)

- `POST /api/findings/{finding_id}/revalidate` creates a passive scan tied to one finding and one exact asset ID.
- Only open/baseline findings with complete, valid observation references belonging to that asset are eligible. Foreign IDs, invalid refs, truncated/incomplete evidence and empty source sets are rejected.
- Evidence source names are mapped through an explicit passive adapter allowlist. Domain/IP-incompatible adapters and unknown sources are reported as unsupported. The endpoint never promotes an unsupported source to active mode.
- The scan payload carries `revalidation_finding_id`; queued/running requests for the same finding are reused.
- The passive allowlist is derived from `jobs.default_sources('passive')` and kept aligned with `execute_run()` dispatch. Runner tentacles that are not actually dispatched as independent scan sources (currently `threat_intel` and `passive_dns`) are reported as unsupported rather than creating an empty scan. `BEGIN IMMEDIATE` serializes the deduplication check and queue insertion to avoid concurrent duplicate requests.
- The finding detail UI exposes a “Queue passive revalidation” action for eligible workflow states when evidence is not fully current. It reports the run ID, selected passive sources and unsupported sources.
- TTL expiry remains a freshness/revalidation signal only. The action does not mutate finding state; only a registered source-specific authoritative proof policy (currently exact DNS A/AAAA) may close a finding.
- Tests cover exact asset scoping, passive-only source selection, active-only rejection, duplicate request reuse, closed/suppressed state rejection and foreign-evidence rejection.

This adds an operator-assisted refresh path; it does not implement generic stale-state automation or broaden authoritative closure beyond the DNS A/AAAA contracts.

## Canonical engine finding persistence and producer audit (2026-12-30; branch `aegis/finding-lifecycle-history`)

- The remaining production finding writer outside the scan diff path was `AEGISEngine.add_finding()`. It previously inserted directly into `finding`, so it could bypass canonical stable identity, deduplication/recurrence and the expected event timeline.
- The engine method now routes through `diff.save()`. It verifies that the asset belongs to the engine's organization, filters observation references to the exact same asset, and rejects findings without at least one valid observation.
- The method accepts an optional deterministic `identity` object for multiple instances of one rule on the same asset. Existing positional parameters remain unchanged; confidence remains persisted after canonical row selection, and suppressed findings are not modified.
- Engine regression tests cover foreign-observation filtering, same-identity idempotency, evidence update, recurrence after resolution, per-instance discriminator stability, missing-evidence rejection and cross-organization asset rejection.
- `tests/test_diff.py` now parses the AST for `classify()`, `compute()` and `static_checks()` to extract literal finding kinds and asserts they are included in the producer inventory and registered rule catalogue. The computed DNS A/AAAA event kinds are additionally asserted explicitly because their names are constructed from validated RR types.
- Dynamic caller-supplied or legacy rule kinds remain `unclassified` unless separately registered; the AST test does not claim to catalogue arbitrary future adapter behavior.

This closes the direct legacy engine-writer bypass and makes new static diff producer omissions fail CI. Exhaustive adapter-level semantic proof review and full future rule catalogue governance remain open.
## Primary DNS A/AAAA TTL and cache freshness (2026-12-30; branch `aegis/finding-lifecycle-history`)

- The primary resolver already returns the minimum RRset TTL only when resolver answers agree and every responding resolver supplies TTL. The domain runner now persists this value on the exact `dns_A` / `dns_AAAA` observation.
- A cache miss/fresh resolver response updates the observation's `last_confirmed` and TTL. A cache hit remains useful for inventory and graph continuity, but it does not call `store.observe()`; it therefore cannot move `last_confirmed` forward or restart the TTL clock.
- DNS A/AAAA source-evaluation details now also retain the returned TTL alongside cache provenance.
- The existing DNS-record collector path continues to pass source-provided TTLs, while the DNS history collector continues to retain positive RRset TTL and RFC 2308 negative SOA TTL when available.
- Regression tests verify A and AAAA minimum TTL persistence on fresh queries and prove cache hits leave both the TTL and confirmation timestamp unchanged.

No TTL is synthesized when resolvers disagree, the RRset TTL is missing, or the result comes only from a cached lookup. Freshness remains unknown rather than being guessed.
## Email-policy source evaluation scope (2026-12-30; branch `aegis/finding-lifecycle-history`)

- `runner._run_source_checks()` now records `email_policy` scope only for the exact domain asset whose SPF/DMARC/DKIM check is attempted.
- `_SOURCE_EVALUATION_DATASETS` maps this scope to persisted task `email_policy` and exact dataset `domain_email_policy`. The ledger recorder therefore uses the matching terminal scan-task status, scan run, organization and exact asset IDs.
- Email-policy evaluations remain `coverage_complete=false` and `absence_authoritative=false`. A task finishing does not prove the absence of a mail policy: the current collector does not yet provide a complete per-record resolver-consensus/negative-proof contract, especially for DKIM selectors.
- Regression tests assert the runner returns only the selected domain asset and that ledger rows preserve exact scope/dataset/status without granting automatic closure authority.
## Runner/source-evaluation mapping guard (2026-12-30; branch `aegis/finding-lifecycle-history`)

- `tests/test_source_evidence.py` now parses the runner AST and extracts every literal source scope passed to `record_source_scope()`, assigned through `source_asset_ids[...]`, or added through `source_asset_ids.setdefault()`.
- The test asserts that every runner-emitted scope exists in `jobs._SOURCE_EVALUATION_DATASETS`; adding a new scope without an exact source/task/dataset mapping fails CI.
- It complements the per-dataset execution-only coverage tests and prevents silent omission from the source-evaluation audit. It does not grant any adapter authority by itself.
## Email-policy TXT TTL propagation (2026-12-30; branch `aegis/finding-lifecycle-history`)

- `Email.check()` now retains the resolver-provided TTL for positive SPF and DMARC TXT answers and the minimum TTL across positive DKIM selector answers.
- The helper returns these values in a private `_ttls` map; `runner._run_source_checks()` consumes it as observation metadata and does not persist the helper field as an observation.
- Missing/unknown SPF or DMARC answers receive no synthetic negative TTL. The DKIM aggregate TTL is unknown if any positive selector response lacks a TTL.
- Regression tests cover positive SPF/DMARC/DKIM values, min-DKIM-TTL aggregation, missing/unknown TTL handling and persistence into the email observations.

Email-policy source evaluation deliberately remains `coverage_complete=false` and `absence_authoritative=false`; TXT TTL freshness does not make absence authoritative, especially for the bounded DKIM selector list.
## Email-policy resolver consensus and per-asset audit snapshots (2026-12-30; branch `aegis/finding-lifecycle-history`)

- SPF and DMARC are now classified from the complete TXT RRset returned by the configured resolvers. A positive policy is accepted only when all resolvers agree; an explicit missing policy is emitted only for a complete, agreeing negative TXT answer.
- A resolver timeout, missing resolver response, disagreement, or partial positive answer produces `status=unknown`, even when one resolver returned a matching SPF/DMARC string. The stable reason code `resolver_disagreement` is preserved for callers.
- Per-asset SPF and DMARC evaluations are carried from the runner into the `domain_email_policy` source-evaluation details. The ledger records the exact domain asset set, resolver coverage, policy presence, proof marker and unknown state.
- The source-evaluation remains deliberately non-authoritative: `coverage_complete=false`, `absence_authoritative=false`, and no finding lifecycle policy consumes these diagnostic snapshots. This prevents a successful batch with a bounded DKIM-selector list from being misrepresented as complete mail-policy coverage.
- Existing source-provided positive TXT TTL values are still attached to their corresponding email observations; unknown/missing values receive no synthetic TTL.
- Regression coverage includes complete positive/negative TXT consensus, partial/disagreeing resolver responses, stable error reason, TTL propagation and preservation of per-asset policy snapshots in the ledger.
## Exact SPF and DMARC finding lifecycle (2026-12-30; branch `aegis/finding-lifecycle-history`)

- The aggregate `domain_email_policy` record remains diagnostic-only and non-authoritative because it also includes a bounded DKIM selector inventory.
- SPF and DMARC now have separate source-evaluation datasets: `domain_email_spf` and `domain_email_dmarc`. The Email policy registry allowlists only these exact datasets and their corresponding proof classes (`spf_policy_present_consensus`, `dmarc_policy_present_consensus`).
- A dataset receives `coverage_complete=true` and `absence_authoritative=true` only when the global run and email-policy task are both `done`, the exact evaluated asset set is represented, each asset has a complete TXT resolver consensus, at least two resolvers agree, and the result is not cached.
- A fresh policy-present consensus resolves only the matching open/baseline warning (`NO_SPF` or `NO_DMARC`), after validating its one same-asset missing-policy observation and stable rule identity. The finding is updated to reference the positive policy observation; the trigger records `source_resolved` with the exact source-evaluation ID/proof.
- A later complete, fresh missing-policy consensus reopens only a finding previously closed by the matching email-policy source evaluation. Prior evaluation source/dataset/status/task timestamps/proof are revalidated. It increments occurrence count and records `reopened` while preserving the previous closure proof in history.
- `diff.save()` no longer reopens a source-resolved `NO_SPF`/`NO_DMARC` row on observation-ID change alone; the exact per-policy lifecycle owns recurrence. Manual `resolved` rows without source-resolution provenance, `accepted`, `false_positive`, partial runs, cached results, single-resolver results, timeouts and unknown answers remain untouched.
- DKIM remains non-authoritative: the current selector list is bounded and does not prove the absence of every possible DKIM selector.