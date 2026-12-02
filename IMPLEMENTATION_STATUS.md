## Backend-first work status (2026-12-02)

The current implementation milestone intentionally excludes website/UI work. Existing frontend files are left untouched; this pass focuses on the CLI, collector pipeline, local API backend, SQLite job lifecycle, graph/evidence handling, risk calculations and reports.

Ownership, permission, exclusion and scope enforcement are deferred by operator request. Scope labels remain inventory metadata only: they do not authorize, block, filter collector execution, or change risk scoring. Active collectors still require the operator to choose an active/full run mode; this is an execution-mode choice, not an ownership check.

The scan orchestrator passes the selected source set down to the runner. Selecting one source must not silently execute unrelated collectors. Sources without an integrated orchestration adapter terminate as `skipped`. Worker execution now claims only its own scan task atomically, closes job-owned connections on all exit paths, finalizes cancellation states and calculates progress from per-source task completion. Findings created by the diff engine require observation IDs belonging to the same asset; DNS timeouts are distinguished from explicit no-answer results.

# AEGIS — Implementation status and recovery plan

Last reviewed: 2026-12-02
Recovery branch: `aegis/recovery-2026-12-02`
Product target: `concept.txt` + `roadmap.txt`
Deployment constraints: local-first, SQLite default, no Docker, loopback bind by default.

## Current state

The recovery branch repairs the most dangerous regressions introduced in the December 1–2 rewrite and restores a runnable path toward the product concept. It is a substantial recovery milestone, not yet a completed implementation of every roadmap requirement.

### Implemented in this branch

- Restored the full SQLite domain schema: organizations, seeds, assets, observations, edges, findings, tasks, source registry/health, action log, scan runs/tasks, change events, scope decisions, exclusions, evidence, AI analyses, risk assessments and orchestration state.
- Added migrations for reduced/legacy database structures. Existing observation and finding rows are preserved when old constraints/tables are rebuilt.
- Added a versioned SQLite backup (`*.pre-v1.bak`) before migrating an existing unversioned database.
- Observation storage is time-series capable: unchanged values refresh `last_confirmed`; changed values append evidence-backed rows. CT certificate observations are aggregated into deterministic snapshots to avoid false changes caused by row ordering.
- Scope labels remain available as inventory metadata. Ownership verification and scope-based execution enforcement are intentionally deferred at the operator request.
- Starter accepts multiple targets, runs passive collectors by default and has explicit `--active` opt-in. All supplied targets are treated uniformly; scope labels do not gate execution. Regression tests use fake collectors and do not send scans to public IPs.
- Runner separates passive DNS/CT/mail-policy collection, local IP-to-ASN matching and local CVE/EPSS enrichment from explicitly selected active HTTP/TLS, bounded network scanning, DNS wordlist enumeration and robots-aware same-origin crawling. A/AAAA records create linked IPv4/IPv6 assets.
- CLI seed, scan, run, probe and digest commands use informational scope labels; DNS brute enumeration is an explicit active source and discovered names are linked into the graph.
- Active probes are enabled by explicit operator-selected active/full mode; ownership, permission, scope and exclusion callbacks do not gate execution. Subnet expansion is bounded and IPv4/IPv6 aware.
- Replaced the FastAPI stub with local API routes for organizations, seeds, assets, scope metadata, graph, findings, changes, scans, sources, exclusions metadata, settings, AI and JSON/CSV/Markdown reports. API active/full modes use explicit operator selection and are not scope-gated.
- Existing frontend code is retained but is outside the current implementation scope; no UI/site work is being done until the backend is complete.
- Scan startup recovery preserves queued runs for restart and marks only in-flight runs interrupted; the API resumes durable queued work on startup. Worker task claims are run-specific, scan completion/cancellation/failure states are persisted, and progress is derived from terminal source-task states. DNS brute selection is propagated into the active runner.
- IP-to-ASN enrichment uses a local IPtoASN SQLite range snapshot; RDAP, RIPEstat/BGP and archive lookup tentacles were removed from the active package. The crawler remains an active, page-limited, same-origin collector that respects robots.txt, bounds HTML evidence and applies a per-host delay.
- AI analyst prompts serialize collected evidence as untrusted data and explicitly instruct the model to ignore embedded instructions/prompt injection. Finding creation in both the diff engine and generic engine validates observation IDs against the finding's asset.
- Removed local fake pytest shims, added real development pytest and CI for Python tests/compileall and frontend build.

## Verified behavior and safety invariants

- An arbitrary new domain/IP is not marked VERIFIED by discovery.
- Engine runs an explicitly selected active collector regardless of CANDIDATE, VERIFIED, THIRD_PARTY or OUT_OF_SCOPE labels.
- Explicit operator attestation can mark an asset VERIFIED and is recorded in scope history.
- Starter accepts `127.0.0.1`, `1.1.1.1`, and `8.8.8.8` uniformly; active execution is controlled by the operator-selected mode, not scope labels.
- Network scanner unit tests use mocked subprocesses and TEST-NET addresses; no public network scan is part of CI.
- API contract tests cover health, organization creation, seed creation and operator-selected active scan creation. Backend tests now cover run-confined task claiming, source progress, cancellation cleanup, DNS brute propagation, observation provenance and inventory baselines.
- Migration tests cover legacy observation/finding preservation, timeline history and backup file creation. A further fixture covers an organization table without its `created` column.

## Remaining work before concept-complete

### P0 — deployment and operational validation
- Perform a clean local install from the recovery branch on the operator's machine and inspect the resulting SQLite backup/migration.
- Run starter with passive collectors first, then validate active modules against a controlled local lab service. No real scan against public DNS resolver addresses was run in this development pass; active integration tests mock the network collectors.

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
- Make all AI tools strictly read-only and allow-listed; validate every citation against stored IDs.
- Add prompt-injection isolation for collected web/repository/banner/document content.
- Verify that answers distinguish observed facts, hypotheses and missing evidence.
- Test optional Ollama behavior with unavailable service/model and configured model; do not silently downgrade.

### P4 — product finish (deferred)
- Website/UI implementation and browser validation are explicitly deferred by the operator; do not spend the current development pass on frontend work.
- After backend completion, complete source diagnostics, settings, scan details, evidence browsing and error/loading/empty states.
- Add PDF exports and scheduled report delivery after deterministic report generation is stable.
- Add backups/restore UI and operator audit controls.
- Polish responsive layout, keyboard navigation and accessibility.

## Latest verified revision

- Previous baseline code/tests were verified on `56314e203b1f19bf79243fb8015c3836c41e8426`; that successful run predates the provider-quota cleanup below.
- The prior GitHub Actions run [#376](https://github.com/alexalxandrov/AEGIS/actions/runs/46890098919) passed on the earlier baseline only. The current quota-cleanup head has no returned workflow runs or combined status checks; do not treat it as CI-verified.
- Draft PR: [#1 — Restore AEGIS scope-first core and complete local operator workflows](https://github.com/alexalxandrov/AEGIS/pull/1), base `main`.
- The open draft PR has since grown; use the live PR page for the current diff summary.
- The PR remains draft; it has not been merged into `main`.

## Known limitations in the current recovery branch

- Source registry refresh defaults to metadata-only; optional live health probes remain available. Public feed publisher terms/refresh intervals still apply; centralized retry/backoff and durable health history remain incomplete.
- The API supports passive, active and full scan modes. Active/full execution is explicit operator selection and is not gated by ownership or scope labels; tests mock network activity.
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
3. Scope labels are informational only; operator-selected active collection is not blocked by ownership or scope metadata.
4. Reintroduce ownership, scope and exclusion authorization only as a separately designed operator-controlled subsystem when requested.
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

### Remaining external data access

- OSV.dev remains the package/PURL query provider. Its current public API
  documentation states that no request-rate limit is applied. A 100-package
  batch is an HTTP transport batch size only; all input packages are processed
  in sequential batches.
- Public feed files (CISA/NSA/CIA, abuse.ch SSLBL, IPsum, Feodo, Spamhaus,
  FireHOL, Blocklist.de and DShield) remain, with local caches and publisher
  refresh intervals. No listed IP is contacted.
- crt.sh remains the CT discovery source with a persistent SQLite cache: 24-hour
  normal TTL and up to 30-day stale fallback. This reduces repeat queries but
  does not bypass the public service's usage policy.
- DNS and active scanning still rely on remote network infrastructure and its
  ordinary operational policies. The project does not claim that external
  services are unlimited or that publisher restrictions can be bypassed.

### Commands

- `python starter.py --sync-local-asn`
- `python starter.py --sync-local-intel-full` for initial NVD history + EPSS
- `python starter.py --sync-local-intel` for incremental NVD + daily EPSS
- `python starter.py --doctor` to inspect local snapshot readiness

### Verification state

- Added tests for local IPtoASN import, IPv4/IPv6 matching, local-only lookup,
  atomic preservation of the previous database on failed refresh and graph
  provenance.
- Added tests for persistent CT cache/stale fallback, local NVD/EPSS import,
  complete OSV/IP-to-ASN batching, untruncated 205-result local CPE lookup,
  untruncated 60-advisory package graph propagation and cache-aware doctor health checks.
- Added `.github/workflows/tests.yml` for Python compileall and pytest, including
  a manual `workflow_dispatch` trigger. The workflow is present but has not
  produced a run visible to the connected GitHub status tools.
- The GitHub connector returns no workflow runs and no combined status checks
  for the current draft PR head. The cleanup is not claimed CI-green. A clean
  local install and test execution remain required.
- AI Analyst/Ollama, models, prompts, configuration and AI call paths were not
  changed in this cleanup pass.
