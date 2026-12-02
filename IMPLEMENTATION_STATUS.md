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
- Runner separates passive DNS/CT/RDAP/mail policy/Wayback collection from explicitly selected active HTTP/TLS, bounded network scanning, DNS wordlist enumeration and robots-aware same-origin crawling. A/AAAA records create linked IPv4/IPv6 assets.
- CLI seed, scan, run, probe and digest commands use informational scope labels; DNS brute enumeration is an explicit active source and discovered names are linked into the graph.
- Active probes are enabled by explicit operator-selected active/full mode; ownership, permission, scope and exclusion callbacks do not gate execution. Subnet expansion is bounded and IPv4/IPv6 aware.
- Replaced the FastAPI stub with local API routes for organizations, seeds, assets, scope metadata, graph, findings, changes, scans, sources, exclusions metadata, settings, AI and JSON/CSV/Markdown reports. API active/full modes use explicit operator selection and are not scope-gated.
- Existing frontend code is retained but is outside the current implementation scope; no UI/site work is being done until the backend is complete.
- Scan startup recovery preserves queued runs for restart and marks only in-flight runs interrupted; the API resumes durable queued work on startup. Worker task claims are run-specific, scan completion/cancellation/failure states are persisted, and progress is derived from terminal source-task states. DNS brute selection is propagated into the active runner.
- RIPEstat BGP and Wayback CDX are exposed as first-class passive tentacles; crawler is an active, page-limited, same-origin collector that respects robots.txt, bounds HTML evidence and applies a per-host delay.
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
- Complete live health checks and source-specific quotas, backoff, rate limits, legal/source terms metadata and failure isolation.
- Add retry/backoff and lease-expiry recovery for queued tasks; current workers perform atomic run-specific claims and persist cancellation/progress, but do not yet implement a full retry scheduler or expired-lease reclamation.
- Integrate the remaining passive sources (RDAP, RIPEstat/BGP, CT, Wayback, DNS, SPF/DKIM/DMARC and selected public TI feeds) with durable provenance, source health and per-source error reporting.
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

- Backend code and regression tests were verified on `56314e203b1f19bf79243fb8015c3836c41e8426`.
- GitHub Actions run [#376](https://github.com/alexalxandrov/AEGIS/actions/runs/46890098919) completed successfully: Python test/compile job and frontend production build both passed. This verifies CI, not a clean installation or live network scan.
- Draft PR: [#1 — Restore AEGIS scope-first core and complete local operator workflows](https://github.com/alexalxandrov/AEGIS/pull/1), base `main`.
- PR changes: 54 files, 4563 additions, 1667 deletions.
- The PR remains draft; it has not been merged into `main`.

## Known limitations in the current recovery branch

- Source registry refresh defaults to metadata-only; live health probes are available as an optional path but source-specific quotas, backoff and durable health history are not complete.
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


## Reconnaissance expansion (2026-12-02)

- Added `starter.py --doctor`: Python/module and optional binary inventory, storage
  writability/free space, SQLite integrity/core schema/foreign-key checks, DNS/TLS
  diagnostics and per-source health checks against fixed public fixtures. It never
  imports or invokes the AI/LLM subsystem and never scans user targets.
- Added optional no-key public government intelligence: CISA KEV JSON, CISA Alerts RSS
  and NSA public advisory catalogue metadata. KEV CVEs and advisory documents are
  persisted as graph nodes with source-observation provenance and a 12-hour refresh cache.
- Added optional WHOIS registration enrichment with seven-day cache; registrant and
  contact PII are deliberately excluded. Nameserver discoveries become graph edges.
- The browser helper delegates navigation to the AEGIS same-origin crawler. The crawler
  now discovers sitemap URLs, allows configurable per-run page/depth limits, uses
  GET-only requests, respects robots.txt, and refuses cross-origin redirects.
- Shodan-like no-key coverage currently comes from Shodan InternetDB; this is a public
  dataset lookup, not a replacement for Shodan's paid global scan index. Censys/Shodan
  authenticated search APIs are not used. Publicly released CIA FOIA documents are a
  separate historical-document corpus, not a live cyber threat feed.
- No AI/LLM modules, prompts, model calls or AI API routes were modified in this pass.

- Wayback CDX now exposes historical original URLs with timestamp/status/MIME metadata;
  URL nodes are linked as passive evidence and are not automatically fetched or probed.


## No-key reconnaissance expansion (2026-12-02)

- Added CIRCL Vulnerability-Lookup and FIRST EPSS adapters. CVE identifiers are validated before requests; EPSS is queried in batches, CIRCL is capped at 20 records per run, source errors are isolated, and each enrichment is stored against an existing CVE-hint asset. A CVE/EPSS match is intelligence evidence, not proof of host exploitability or an automatic finding.
- Added public IP-reputation correlation for Feodo Tracker (recommended active C2 list), Spamhaus DROP (CIDR list), FireHOL Level 1 (aggregated netset) and ThreatHive (CC BY 4.0). Added IPsum daily public-domain feed from 30+ upstream lists; stores per-IP overlap count separately as `source_count`, explicitly not a probability or severity value. Added CINS Army's publicly downloadable 15,000-address text list; this is explicitly distinguished from the full Sentinel customer-only CINS Active Threat Intelligence service. Added Blocklist.de 48-hour all/SSH/Apache/Mail attacker exports (30-minute refresh) and SANS DShield Top IPs plus top attacking /24 network feed (hourly refresh, attribution required, no resale). DShield network matches are lower-level subnet context, not proof against every host in the range. The feed bodies are cached per source (15 minutes for Feodo, 24 hours for Spamhaus/FireHOL, and 1 hour for ThreatHive), bounded in size, and matched locally against discovered inventory IPs. No listed IP is contacted. Matches are stored as observations with a graph edge to a feed asset.
- Added a 25-tool local OSS inventory covering network scanners, passive enumerators, HTTP/TLS tools, crawlers, content discovery and public-profile OSINT.
- Added Common Crawl CDX URL discovery. The latest index catalogue is cached for 24 hours; per-domain URL evidence is cached for seven days; each request is paced and responses are bounded. URLs are never fetched automatically.
- Added explicit opt-in `gau` and `waybackurls` adapters for passive URL-history expansion. The adapters use local binaries, enforce output/timeout caps, accept only HTTP(S) URLs on the seed domain or its subdomains, preserve case-sensitive paths, store URL evidence and graph edges, and never fetch returned URLs.
- Added unauthenticated Cloudflare/Google DNS-over-HTTPS A/AAAA cross-check for seed domains only, with resolver consensus, per-provider DNSSEC AD flags, a 12-hour result cache and graph edges to discovered IPs. Extended the cross-check to Quad9 using standard RFC 8484 wire-format messages, with bounded DNS compression parsing and a three-resolver consensus result.
- Extended existing CVE enrichment with GitHub Global Security Advisories (reviewed GHSA, CVSS, package ranges and patches), capped at five CVEs per scan to fit the unauthenticated API budget; per-CVE observation cache remains 24 hours.
- Added OSV.dev package-version querybatch adapter for PURL/package inventory (100 package queries per batch, up to 50 vulnerability detail records). Runner matches only explicit `package` assets and creates graph edges from package assets to CVE hints; no speculative version inference.
- Added CycloneDX JSON, SPDX JSON and Syft JSON SBOM importer. It stores only explicit PURL components as package assets, appends component evidence, caps input at 50 MiB / 50,000 components and deduplicates by PURL.
- Added `aegis sbom import ORG PATH` and PURL package seeds in the CLI/API; PURL values preserve case to avoid changing case-sensitive package coordinates.
- Expanded the local OSS catalogue from 25 to 43 utilities, including additional DNS enumerators, passive subdomain tools, crawlers, archive search, ASN/CIDR mapping, document metadata, Syft, Trivy, Grype and OSV-Scanner. Detection only; doctor does not invoke any binary. The starter doctor detects binary availability only; it does not invoke any scanner.
- jobs default sources now include vuln_intel and public_feeds; both can be omitted in a caller-supplied exact source selection. Source errors are retained separately and do not discard partial results.
- These adapters require no API keys, subscriptions or user accounts. This does not mean unlimited requests: public providers retain their own fair-use, rate and terms limits. OpenPhish community feed is intentionally not integrated because its free community-use terms exclude business-operational use. Shodan/Censys full search is not represented as no-key functionality.
- AI code, prompts, model invocations and AI routes were not modified.

- Added direct JSON SBOM import API (`POST /api/orgs/{org_id}/sbom`) plus a local Syft directory scanner (`python -m aegis sbom scan ORG PATH`). The Syft adapter is explicitly limited to `dir:` local filesystem scans, with 50 MiB output cap, bounded timeout, no shell, no Docker/registry inputs; imported components feed the OSV package-version query.
- Added `python -m aegis tools [--json]` for local binary inventory, installed-state detection and per-tool authentication caveats.
- Added Emerging Threats Block IPs and Tor Project current exit addresses to public IP correlation. Tor exits are tagged only as anonymity-network context (not malicious); the Emerging Threats aggregate is cross-correlated with its component upstreams and is not treated as an independent confidence vote.

- Added the IPinfo legacy public no-token IP metadata adapter for hostname, ASN/organization and country. It is opt-in through the passive IP-source set/default profile, only requests globally routable IPs, validates the returned IP, excludes precise geolocation fields, has a 20-new-IP per-scan budget and seven-day per-IP observation cache. The upstream anonymous quota is shared at 1,000/day per egress IP; IPinfo Lite is not used because it requires a token.
- Added Team Cymru public IP-to-ASN mapping via unauthenticated WHOIS TCP/43. Bulk requests group IPv4 and IPv6 separately, accept only globally routable inventory IPs, cap at 250 addresses/run, bound response size/time, cache positive and negative mappings for four hours, and create evidence-backed ASN/prefix graph edges. This is routing metadata, not geolocation.
- Added Team Cymru public IP-to-ASN mapping via unauthenticated WHOIS TCP/43. Bulk requests group IPv4 and IPv6 separately, accept only globally routable inventory IPs, cap at 250 addresses/run, bound response size/time, cache positive and negative mappings for four hours, and create evidence-backed ASN/prefix graph edges. This is routing metadata, not geolocation.

- Added active TLS certificate SHA-1/SHA-256 fingerprints to `web` observations. Added public abuse.ch SSLBL SHA-1 certificate CSV adapter (no key/account; publisher refresh 5 min, AEGIS cache 10 min) and evidence-graph correlation from domain -> certificate fingerprint -> SSLBL feed. Correlation reuses stored TLS evidence and performs no additional target requests; no finding is auto-created. Deprecated SSLBL IP text/CSV feeds are intentionally not integrated.
