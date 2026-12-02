# AEGIS — Implementation status and recovery plan

Last reviewed: 2026-12-02
Working branch: aegis/recovery-2026-12-02
Target: conformance with concept.txt and roadmap.txt
Execution environment: GitHub repository access only; local checkout/runtime is not available in this session.

## Executive summary

The repository contains useful building blocks, but HEAD on 2026-12-02 is not a working implementation of the product concept. It has two competing execution paths, a reduced database schema, a starter that used to mark arbitrary targets VERIFIED, a placeholder FastAPI application, and a React tree without the Vite entrypoint. Several modules and tests describe themselves as simplified test stubs rather than production implementations.

The recovery branch addresses the first blockers: durable schema/migrations, append-only observation history, a central scope gate in the engine, passive-first runner behavior, and a safer starter. These changes have not yet been executed against a local checkout; CI must validate them before further claims are made.

## Verified repository findings

### Architecture and data integrity

- The December 1 starter rewrite replaced the richer schema with a reduced schema. The reduced schema omitted organization, seed, edge, source registry/health, action log, scope decisions, exclusions, evidence, change events, and complete AI-analysis records, while existing modules continued querying those structures.
- The reduced observation table had UNIQUE(asset_id, source, key), which prevents a time series and conflicts with store.observe().
- The reduced finding table used type/description while current modules expect kind/severity/state/text/obs_ids and risk metadata.
- The old db.migrate() implementation was a no-op.
- AEGISEngine previously marked arbitrary targets VERIFIED and invoked active tentacles without checking scope.
- BaseTentacle documented scope requirements but did not enforce them.
- runner.run_org() called require_active() before its source collection path, preventing passive discovery for CANDIDATE assets. Other paths incorrectly promoted CT/Wayback/brute-force discoveries to VERIFIED.
- The current change set restores the broad storage model additively, preserves legacy rows while rebuilding incompatible legacy tables, and adds a central engine gate. Review migration behavior on a copy of a real pre-existing data/aegis.db before using it operationally.

### Execution and collectors

- starter.py previously ran DNS, WHOIS, RDAP, port scan, TLS, HTTP, crawler, CT, BGP, and DNS brute force together against any supplied target. This was not acceptable for arbitrary Internet IPs.
- PortScanTentacle opens TCP connections to ports 1..1024; TLS/HTTP/crawler and active DNS brute-force modules also generate traffic.
- network_scan.py invokes external nmap/naabu/subfinder/sslscan/dig/traceroute binaries and contains subnet scanning functionality. It needs the same central authorization model and explicit limits.
- runner.py contains documented test-oriented simplifications and placeholder/stub collection paths. It is not yet a complete passive-source pipeline.
- Source registry is minimal and includes placeholder metadata (for example a non-real-looking EmailCheck URL); source capability, terms, reliability and licensing metadata need review.

### API and UI

- aegis/api/app.py currently returns a bare FastAPI app and mounts no application routers.
- The evidence router exists separately but is not mounted.
- The web package contains React pages and components, but web/src/main.tsx and web/src/App.tsx were absent in the reviewed tree, although web/index.html imports main.tsx.
- No GitHub Actions workflow was present and the GitHub Actions runs endpoint returned zero runs.
- The root pytest.py and pytest/ compatibility shims shadow the real pytest package and make pytest-based fixtures unreliable. They must be removed in favor of a real development dependency.
- Tracked pyc files, generated SQLite databases/WAL files, local tool binaries, and machine-specific assistant memory paths appear in repository history/tree. These should be cleaned from the active tree after checking that no needed source or user data is lost.

## Recovery branch changes already committed

1. c926252 — expanded SQLite schema, added migrations for the short-lived reduced schema, preserved legacy observations/findings, and implemented a run-aware atomic task claim.
2. 44c5d25 — replaced the auto-VERIFIED, unguarded engine with CANDIDATE-by-default asset creation and a central active scope gate.
3. b3d5d5a — changed BaseTentacle.record() to use change-aware observation storage.
4. 42562a9 — separated passive runner work from active web/crawler/brute-force probes; discoveries no longer become VERIFIED.
5. d610b8f — added organization-specific engine contexts.
6. b2accd3 — persisted scope decisions and cleared stale verification metadata on de-scoping.
7. ed13b8c / 28c9832 — made starter passive-first, multi-target capable, loopback-aware, and stopped persisting AI prose as a security finding.
8. 9d65f86 — restored product-oriented README and documented safe starter semantics.

All these changes are pending runtime and CI validation.

## Work still required, by priority

### P0 — make the repository reproducibly runnable

- Remove the fake pytest shims and install real pytest in development/CI.
- Add CI that installs requirements, runs the full tests, builds the frontend, and checks import/compile errors.
- Verify database migration against copies of legacy databases from the repository and a representative local database; add migration fixtures.
- Fix tests that encode obsolete behavior and add tests that assert active collectors are never called for CANDIDATE, THIRD_PARTY, or OUT_OF_SCOPE assets.
- Check that all dependencies imported by real collectors are present in requirements.txt.
- Remove duplicate definitions/imports and tracked runtime artifacts after inventory.

### P1 — one coherent discovery and orchestration path

- Retire the test-only engine path or make it the sole engine; do not maintain two independent orchestration systems.
- Make collectors implement a stable contract: source ID, passive/active mode, scope requirement, timeout, quota/rate policy, evidence format, and structured errors.
- Make every discovery result CANDIDATE by default. Apply THIRD_PARTY and OUT_OF_SCOPE classifications explicitly.
- Implement passive collection for DNS record types, CT, RDAP/WHOIS, BGP/ASN, Wayback, InternetDB, and optional public TI sources. Every result must record provenance and timestamps.
- Make source failures isolated and visible in source health; one failed source must not abort a run.
- Complete task lease recovery, cancellation, retries/backoff, and per-source run accounting.
- Integrate safe active probes (DNS brute/wildcard detection, limited TCP port scan, TLS, HTTP headers, crawler honoring robots.txt and request spacing) only behind the single scope gate.
- Enforce egress restrictions for loopback/private/link-local/reserved addresses and explicit exclusions where a source/collector must never touch them.

### P2 — graph, history, evidence and risk

- Implement graph traversal with attribution/existence confidence and temporal edges.
- Record Observation only when the value changes; update last_confirmed when unchanged.
- Implement graph snapshots/time travel and first-class change events linked to source Observation IDs.
- Require all findings to reference real observation IDs; no evidence-free finding insertion.
- Complete explainable risk scoring with provenance for CVSS, EPSS, KEv, exploit signals, exposure, reachability and confidence. Never synthesize missing values.
- Add baseline, anomaly and remediation revalidation flows.

### P3 — complete AI Analyst

- Make Ollama optional for ingestion and core application functionality, but required for the complete local analyst workflow.
- Enforce strictly read-only, allow-listed AI tools; LLM has no write or network side-effect tools.
- Validate all citations against stored IDs and ensure cited evidence supports each factual claim.
- Add prompt-injection isolation for evidence collected from websites, repositories, banners and documents.
- Keep model configuration external and fail explicitly when the configured model is missing; do not silently downgrade.

### P4 — usable product

- Implement FastAPI routers for organizations, assets, seeds, scope decisions, graph, observations, findings, runs, source health, AI analysis, and reports.
- Serve the built React app from the same local FastAPI process and mount API routes consistently.
- Add the missing Vite entrypoint and application router, wire real API state, loading/error/empty states, and user actions.
- Complete dashboard, asset detail/timeline, graph, finding evidence, scan progress, source diagnostics, settings, and exports.
- Add report export (JSON/CSV/Markdown initially; PDF later), and operator audit history.
- Add notification delivery only after configuration, retry and secret-handling rules exist.

## Architecture decisions to resolve in docs

- Operational rules and current project setup require local SQLite and no Docker. Any concept sections that prescribe PostgreSQL/Docker must be reconciled so the product specification has one deployable default. PostgreSQL can remain a future optional backend only if the user explicitly chooses it.
- The product is not a mass Internet scanner. Passive public datasets may expand discovery, but active work must stay inside explicitly verified scope and documented rate/target limits.
- Keep NOMAD separate from AEGIS. It is a different UI/service and must not be imported into the AEGIS product path.

## Acceptance gate for “concept complete”

Do not mark the product complete until all of the following are demonstrated in CI and a clean local install:

- Fresh install starts without Docker, initializes SQLite, and binds UI/API to 127.0.0.1 by default.
- Existing database upgrade preserves every row and can be rolled back from a backup.
- Passive discovery can ingest a seed without treating it as verified ownership.
- Active collector invocation against CANDIDATE/THIRD_PARTY/OUT_OF_SCOPE is denied and audited; VERIFIED authorized target succeeds.
- Every graph edge, finding and risk statement can be traced to stored evidence and source metadata.
- Re-running unchanged collection refreshes confirmation timestamps without duplicating observations; changed values create history and diff events.
- A source outage is isolated and visible; scheduler resumes safely after interruption and honors cancellation/backoff.
- Ollama analysis is grounded, citation-validated, and cannot mutate application state or initiate network activity.
- UI covers the principal operator journeys and works from the one local server process.
- Tests, static checks and frontend build all pass on a clean machine.

## Current validation status

- GitHub branch creation and file API writes: verified.
- Local Python tests: not run in this session; no local clone/runtime was available.
- Frontend build: not run.
- Network collector execution: intentionally not run during code recovery.
- External active scans of 1.1.1.1 / 8.8.8.8: not authorized and not run.
