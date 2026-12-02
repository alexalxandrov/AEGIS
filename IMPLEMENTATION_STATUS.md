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
- New discoveries default to CANDIDATE. Active execution is blocked centrally until the asset is VERIFIED; de-scoping clears stale verification metadata.
- Starter now accepts multiple targets, runs passive collectors by default and has explicit `--active` opt-in. Loopback is recorded as operator self-scope; public resolver targets remain CANDIDATE. Regression tests use fake collectors and do not send scans to public IPs.
- Runner separates passive DNS/CT/RDAP/mail policy collection from active resolver probing, HTTP/TLS, crawling and brute-force.
- CLI seed, scan, run, probe and digest commands have been aligned to the scope model; brute force requires explicit active opt-in.
- Low-level network scan helpers and ProjectDiscovery httpx require a caller-supplied central authorization callback. Subnet expansion is bounded and IPv4/IPv6 aware.
- Replaced the FastAPI stub with local API routes for organizations, seeds, assets, scope, graph, findings, changes, scans, sources, exclusions, settings, AI and JSON/CSV/Markdown reports. Active API scans remain disabled pending full pipeline validation.
- Added missing Vite entrypoint and wired Overview, Assets, Graph, Findings, Monitoring, Scan history, Sources, Reports, AI Analyst and Settings pages.
- Removed local fake pytest shims, added real development pytest and CI for Python tests/compileall and frontend build.

## Verified behavior and safety invariants

- An arbitrary new domain/IP is not marked VERIFIED by discovery.
- Engine blocks an active collector for CANDIDATE and OUT_OF_SCOPE.
- Explicit operator attestation can mark an asset VERIFIED and is recorded in scope history.
- Starter test covers `127.0.0.1`, `1.1.1.1`, and `8.8.8.8`: only loopback is self-verified; both public IPs remain candidates and active fake collector calls are denied.
- Network scanner unit tests use mocked subprocesses and TEST-NET addresses; no public network scan is part of CI.
- API contract tests cover health, organization creation, CANDIDATE seed, VERIFIED note requirement and active-scan denial.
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
- Integrate active collectors into one job path that always applies scope/exclusions/egress policy per target immediately before network activity.
- Keep active API jobs disabled until these checks and rate limits are tested end-to-end.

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

### P4 — product finish
- End-to-end validate all screens and operator workflows in a real local browser.
- Complete source diagnostics, settings, scan details, evidence browsing and error/loading/empty states.
- Add PDF exports and scheduled report delivery after deterministic report generation is stable.
- Add backups/restore UI and operator audit controls.
- Polish responsive layout, keyboard navigation and accessibility.

## Latest verified revision

- Recovery HEAD: `3d41885ffe1a812913b214c9e2a3a4dcc2f7b20c`
- GitHub Actions run: [46871830752](https://github.com/alexalxandrov/AEGIS/actions/runs/46871830752) — completed successfully.
- `python` job: success (dependency installation, Python compile check and pytest suite).
- `frontend` job: success (npm install and Vite production build).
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
3. Passive seed ingestion never implies ownership. Active collector calls for CANDIDATE/THIRD_PARTY/OUT_OF_SCOPE are denied and audited; authorized VERIFIED targets pass.
4. Every active helper, including subprocess tools, applies the same scope/exclusion/egress decision per target.
5. Repeated unchanged collection refreshes confirmation timestamps without duplicating observations; changed values append history and create traceable change events.
6. Graph edges, findings and risk factors are traceable to stored evidence and source metadata.
7. Source outage is isolated and visible; worker resumes safely after interruption and honors cancellation/backoff.
8. Ollama analysis is read-only, citation-validated and resistant to prompt injection from untrusted evidence.
9. Main UI workflows, exports, error states and accessibility checks pass end-to-end.
10. Python tests, static checks and frontend production build pass from a clean checkout.
