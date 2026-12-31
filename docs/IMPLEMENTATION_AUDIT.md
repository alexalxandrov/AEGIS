# AEGIS — current implementation audit

**Audit date:** 2026-12-30  
**Repository:** alexalxandrov/AEGIS  
**Main revision:** d553066a2f27f4739d8ed6f259a31452ef3b9f89  
**Architecture constraints:** SQLite/local-first/no Docker; local/optional Ollama; loopback-first API; active probes require VERIFIED scope and exclusion checks.

## Executive result

The repository is no longer CLI-only. It contains a Python application backend, a FastAPI API, a React/Vite frontend, SQLite-backed domain storage and task queue, collectors/tentacles, graph/history, finding/risk logic, AI analysis, monitoring schedules, notifications, remediation verification, statistical baselines and operator diagnostics.

The December 2026 repair series is complete (Issue #5: 22/22, 8/8). Five original engineering streams were integrated into main through PR #43 and replacement PRs #48–#51; additional PRs #52–#55 added remediation, baseline, doctor/backup/restore and shared claim validation. The product roadmap is still **0/18 accepted stages** because full operational and security gates remain open.

## Architecture and code map

### Backend
- Entry points: CLI through the aegis package, starter.py and AI.py.
- API: aegis/api/app.py (FastAPI).
- Persistence: aegis/db.py, migrations, data/aegis.db (local instance) and SQLite-backed state.
- Execution: aegis/jobs.py durable scan queue, leases, retries and scheduling; aegis/runner.py source orchestration; aegis/engine.py common processing.
- Sources: aegis/sources.py registry/health and aegis/tentacles/* adapters.
- Domain logic: aegis/scope.py, exclusions.py, store.py, collectors.py, evidence/source_evidence.py, graph.py, diff.py, finding_identity.py, finding_rules.py.
- Risk/AI: aegis/risk_engine.py, ai_analyst.py, ai_advanced.py, agent.py, llm.py, claim_validation.py.
- Monitoring/operations: notifications.py, reports.py, baseline.py, backup.py, doctor.py.

### Frontend
- React/Vite/TypeScript app under web/src.
- Main workflows include Overview, Assets, Findings, Graph, Scans, Monitoring, Sources, AI, Reports and Settings.
- Recent UI additions include worker-health, remediation workflow/history and statistical baseline overview.
- Full route-by-route usability, accessibility and E2E acceptance has not been completed.

### Tests and CI
- tests/ contains unit, regression, API, SQLite migration, scope, collector, worker, graph, finding, AI, baseline, backup/restore and frontend-adjacent contract coverage.
- GitHub Actions checks Python tests, compilation and frontend production build.
- CI proves the tests in its controlled environment, not operator-host installation, real external API reachability, Ollama model quality, external notification delivery or prolonged unattended operation.

## Security and data boundaries confirmed in the project contract

- SQLite is the required default database; Docker/PostgreSQL/Redis are not required dependencies.
- Active probes require an explicit active mode, VERIFIED asset and just-in-time exclusion/scope re-check.
- OUT_OF_SCOPE is excluded from collection; newly discovered assets are not automatically promoted to VERIFIED.
- Passive HTTP/crawler behavior is metadata-only/HEAD-only; no page body, cookies, forms, auth material or raw HTML is collected.
- LLMs receive bounded/read-only tools and untrusted evidence. Shared claim validation rejects unsupported claim records and organization-foreign citation IDs.
- Remediation is advisory and verification-only; AEGIS does not perform changes on customer infrastructure.
- Offline doctor is read-only by default; network and Ollama checks are explicit opt-ins.
- Backup/restore never overwrites an existing destination and restores only to a new path after SQLite integrity and foreign-key checks.

These are code/documentation boundaries, not a completed independent security certification. Threat modeling, SSRF/DNS rebinding/subprocess reviews and legal/source-license review remain open.

## Important current implementation limits

1. **Data/source contracts:** source registry exists, but a full adapter matrix for provenance, ToS/licence, cache, TTL, rate-limit, retry, health and dataset refresh is incomplete.
2. **Attribution:** scope gates are strong, but existence-vs-attribution confidence, shared hosting/CDN stop lists and bounded pivot semantics still need systematic completion.
3. **Graph:** temporal assets and edges are present; universal source-authoritative relation reconciliation and as-of observations/findings are not complete.
4. **Findings:** stable identity and audit history exist; lifecycle/expiry semantics are not generalized to every finding/source.
5. **Risk:** finding and organization scoring share one evaluator; comprehensive source-backed CVSS/EPSS/KEV/criticality factors and calibration remain incomplete.
6. **AI:** per-claim citations are enforced for all three AI response paths; semantic entailment, per-claim asset association/evidence-type sufficiency and live operator model testing remain open.
7. **Scheduler:** task leases/retry/reclaim are implemented; source-level retry for adapters that convert errors to partial source results remains distinct and incomplete.
8. **Monitoring:** schedules exist for supported asset types; availability time series, latency percentiles and generalized schedule/source health need work.
9. **Remediation:** evidence-bound passive verification works only where the source exposes an authoritative completeness contract.
10. **Baseline:** robust median/MAD snapshots exist, but calibration requires real 7–14 day owner-controlled scan history.
11. **Notifications:** durable outbox and transports exist; secret-safe operator UI, real deliveries and week-long soak are not verified.
12. **Release/operations:** doctor and backup/restore CLI exist; operator-host restore drill, RPO/RTO, retention, structured metrics, resource/load testing and complete release gates remain.

## Repository hygiene observations

The current tree still contains repository-local development artifacts (for example, a bundled Darwin Node runtime under .tools, SQLite data files, NOMAD data and temporary scan/tool outputs). They may be intentional test fixtures or active project data; do not delete or rewrite them without checking ownership, Git history and the agent/data-retention policy. A dedicated hygiene PR should first inventory tracked size, ignore rules and whether each binary/database is required.

## Operator commands

From a clean environment, follow RUN.md. Current added operational commands:

~~~bash
python -m aegis doctor
python -m aegis doctor --json
python -m aegis doctor --network --ollama

python -m aegis backup --output ./backups/aegis-backup.sqlite3
python -m aegis restore ./backups/aegis-backup.sqlite3 --to ./data/aegis-restored.sqlite3
~~~

Restore is deliberately to a new path. Review the restored database and an explicit rollback/switch plan before any operator chooses to use it.

## Acceptance recommendation

Do not declare AEGIS release-ready from green CI alone. Keep Roadmap stages PARTIAL until their full acceptance criteria and required evidence have been recorded. The next high-value work is:
- finish source-adapter reliability and source-contract inventory;
- complete attribution/pivot and temporal reconciliation semantics;
- finish monitoring availability metrics and notification administration;
- add E2E/accessibility and a full threat model/security review;
- run clean install, real database backup/restore drill, live Ollama, real notification delivery and unattended soak on the operator's authorized environment.

