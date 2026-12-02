## Backend-first work status (2026-12-02)

The current implementation milestone intentionally excludes website/UI work. Existing frontend files are left untouched; this pass focuses on the CLI, collector pipeline, local API backend, SQLite job lifecycle, graph/evidence handling, risk calculations and reports.

Ownership, permission, exclusion and scope enforcement are deferred by operator request. Scope labels remain inventory metadata only: they do not authorize, block, filter collector execution, or change risk scoring. Active collectors still require the operator to choose an active/full run mode; this is an execution-mode choice, not an ownership check.

The scan orchestrator now passes the selected source set down to the runner. Selecting one source must not silently execute unrelated collectors. Sources without an integrated orchestration adapter terminate as `skipped` rather than remaining queued. Job-owned database connections are closed on completion, cancellation, startup recovery and early-return paths.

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
- Runner separates passive DNS/CT/RDAP/mail policy/Wayback collection from explicitly selected active HTTP/TLS, bounded network scanning, DNS wordlist enumeration and robots-aware same-origin crawling. A/AAAA records create linked IPv4/IPv6 assets.
- CLI seed, scan, run, probe and digest commands use informational scope labels; DNS brute enumeration is an explicit active source and discovered names are linked into the graph.
- Active probes are enabled by explicit operator-selected active/full mode; ownership, permission, scope and exclusion callbacks do not gate execution. Subnet expansion is bounded and IPv4/IPv6 aware.
- Replaced the FastAPI stub with local API routes for organizations, seeds, assets, scope metadata, graph, findings, changes, scans, sources, exclusions metadata, settings, AI and JSON/CSV/Markdown reports. API active/full modes use explicit operator selection and are not scope-gated.
- Existing frontend code is retained but is outside the current implementation scope; no UI/site work is being done until the backend is complete.
- Scan startup recovery preserves queued runs for restart and marks only in-flight runs interrupted; the API resumes durable queued work on startup.
- RIPEstat BGP and Wayback CDX are exposed as first-class passive tentacles; crawler is an active, page-limited, same-origin collector that respects robots.txt, bounds HTML evidence and applies a per-host delay.
- AI analyst prompts serialize collected evidence as untrusted data and explicitly instruct the model to ignore embedded instructions/prompt injection.
- Removed local fake pytest shims, added real development pytest and CI for Python tests/compileall and frontend build.

## Verified behavior and safety invariants

- An arbitrary new domain/IP is not marked VERIFIED by discovery.
- Engine runs an explicitly selected active collector regardless of CANDIDATE, VERIFIED, THIRD_PARTY or OUT_OF_SCOPE labels.
- Explicit operator attestation can mark an asset VERIFIED and is recorded in scope history.
- Starter accepts `127.0.0.1`, `1.1.1.1`, and `8.8.8.8` uniformly; active execution is controlled by the operator-selected mode, not scope labels.
- Network scanner unit tests use mocked subprocesses and TEST-NET addresses; no public network scan is part of CI.
- API contract tests cover health, organization creation, seed creation and operator-selected active scan creation.
- Migration tests cover legacy observation/finding preservation, timeline history and backup file creation. A further fixture covers an organization table without its `created` column.

## Remaining work before concept-complete

### P0 — deployment and operational validation
- Run the latest CI after the current page and network-scan hardening commits; fix every failure.
- Perform a clean local install from the recovery branch on the operator's machine and inspect the resulting SQLite backup/migration.
- Test starter with passive collectors first. Do not run active scans against public DNS resolvers; use a clearly owned loopback/lab service for active verification.

### P1 — source and job orchestration
- Complete live health checks and source-specific quotas, backoff, rate limits, legal/source terms metadata and failure isolation.
- Complete worker leasing/recovery, retries, cancellation semantics, progress accounting, crash recovery and scheduler behavior.
- Integrate the remaining passive sources (RDAP, RIPEstat/BGP, CT, Wayback, DNS, SPF/DKIM/DMARC and selected public TI feeds) with durable provenance, source health and per-source error reporting.
- Complete active collector integration in the job path with operator-selected scan mode, per-host timeouts/rate limits and bounded target expansion. API active/full mode is already exposed; integration coverage remains incomplete.

### P2 — graph, findings and risk
- Complete temporal graph traversal, snapshots/time travel and relationship confidence.
- Require every finding and risk factor to cite real observation/evidence IDs; audit existing finding producers for unsupported claims.
- Implement fully explainable risk scoring for CVSS, EPSS, KEV, exposure, reachability and confidence without inventing missing values.
- Complete baseline/diff semantics and remediation revalidation.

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

- Earlier recovery HEAD `53a706c974a2135c52dcb58ce26f2259236ff0da` passed both Python and frontend CI jobs.
- Subsequent backend changes are under CI validation; check the branch's latest Actions runs before treating them as verified.
- Draft PR: [#1 — Restore AEGIS scope-first core and complete local operator workflows](https://github.com/alexalxandrov/AEGIS/pull/1), base `main`.
- PR changes: 54 files, 4563 additions, 1667 deletions.
- The PR remains draft; it has not been merged into `main`.

## Known limitations in the current recovery branch

- Source registry refresh in the UI is metadata-only; it does not yet perform live source health checks.
- Scan history launches passive jobs only. Active scan API is deliberately disabled.
- Monitoring is backed by stored change events/diff logic; full continuous monitoring/scheduler semantics still need validation.
- Reports currently support JSON, CSV and Markdown; no PDF or scheduled delivery.
- AI Analyst page is wired to Ollama status/history/ask API, but citation grounding and prompt-injection resistance still need a full audit.
- The UI uses working pages for the main operator sections, but end-to-end browser testing has not been performed here.
- This session could read and write the GitHub repository and inspect Actions, but DNS in the execution environment prevented cloning GitHub for a local runtime test. GitHub Actions is the available reproducible execution evidence.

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
