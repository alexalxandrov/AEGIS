# AEGIS security threat model — initial implementation review

**Date:** 2026-12-31  
**Review scope:** current repository implementation and targeted regression changes in PR branch `feature/http-target-security-boundaries`.  
**Status:** initial engineering threat model; **not** an independent penetration test, legal review or release security sign-off.

## 1. System and trust boundaries

AEGIS is a local-first Python/FastAPI + React/Vite application using SQLite and optional local Ollama. The API defaults to loopback (`127.0.0.1`) through `config.BIND_HOST`; the operator can override the bind host through `AEGIS_HOST` or CLI `--host`. The application does not provide a general user/account authentication layer in this implementation. Therefore a non-loopback bind is a sensitive deployment decision and must be placed behind a trusted private network/tunnel and host firewall with an authentication boundary external to AEGIS. Do not expose the unauthenticated API directly to the public Internet.

Main trust boundaries:

1. **Browser ↔ local API:** browser input, API requests, CSRF/CORS assumptions, unauthenticated local API access.
2. **API/Runner ↔ SQLite:** organization isolation, user-controlled strings, evidence/asset state, migrations, backups and local filesystem permissions.
3. **Runner ↔ external assets:** passive lookups and active metadata probes; all active actions require VERIFIED scope and a just-in-time exclusion check.
4. **Runner ↔ public data sources:** upstream availability, malformed responses, rate limits, terms/licences, cache/snapshot integrity.
5. **Evidence ↔ AI:** DNS/HTTP/CT/source metadata and user-provided text are untrusted; they must not become instructions.
6. **AEGIS ↔ local tools:** subprocess arguments, binary selection, timeout, output size and process privileges.
7. **Operator ↔ deployment/secrets:** local files, environment variables, Ollama endpoint, notification credentials and backup files.

## 2. Assets to protect

- SQLite database: organizations, seeds, assets, scope decisions, observations, findings, remediation/audit events and source health.
- Evidence provenance and confidence values; no fabricated ownership or verified state.
- VERIFIED scope and exclusions; accidental scope escalation is a high-impact failure.
- Local credentials/tokens, webhook/SMTP/Telegram configuration and Ollama endpoint configuration.
- Backup files and exported reports.
- Availability of the local scheduler, workers, API and evidence store.

## 3. Existing controls confirmed in code

### Network scope and collection
- Active collection is gated by explicit active mode, VERIFIED asset and exclusions immediately before execution in Engine/Runner paths.
- OUT_OF_SCOPE is excluded from the main Engine/Runner inventories and selected passive enrichment paths; CANDIDATE/THIRD_PARTY are not automatically promoted.
- TCP/service/certificate monitoring validates the service asset and its parent IP scope.
- CNAME/certificate relationships do not grant active scope to unrelated destinations.
- Source health checks for active sources inspect local capability/binaries only; they do not probe customer targets.

### HTTP and TLS metadata
- Existing HTTP probes use HEAD, disable redirect following, and retain an allowlist of headers; page bodies are not read.
- Crawler page checks use HEAD, respect robots.txt and same-origin URL rules; robots/sitemap metadata are retrieved as discovery metadata.
- TLS verification is attempted first. A verification-disabled inspection fallback is explicitly recorded as invalid, not trusted.
- The new strict URL normalizer rejects unsupported schemes, userinfo, malformed hosts/ports, whitespace/control characters and strips query/fragment values.
- The updated httpx probes set `trust_env=False` and `follow_redirects=False`, avoiding implicit environment proxy routing and automatic redirect following.

### Subprocess
- The network scanner uses an argv list with `subprocess.run`, not a shell command string; applies a bounded timeout and checks return code/output parsing.
- Optional tools are explicitly enumerated; their installation and licensing remain operator responsibilities.

### AI/evidence
- AI tools are read-only and do not dispatch collection or change scope.
- Claim-level citations are checked against organisation-scoped records; unsupported or legacy answer-level-only claims fail closed.
- Retrieved source/evidence content is untrusted input, not executable policy.

### Persistence
- SQLite migrations are additive and create pre-migration backups according to the existing backup policy.
- Backup/restore helpers verify SQLite integrity and foreign keys and never overwrite an existing destination.
- Source health history, remediation events and baseline snapshots are append-only where their triggers are installed.

## 4. Current risks and required follow-up

| Risk | Current assessment | Required action |
|---|---|---|
| Unauthenticated remote API bind | High if bound to a non-loopback interface; default is loopback but operator override exists | Keep loopback default. For remote use, require private network/tunnel + host firewall + external authentication; add a prominent startup warning/guard and deployment test. |
| SSRF / DNS rebinding | Partial. Scope gates are strong for known assets; URL normalization is syntax validation only and does not pin DNS answers or reject private/link-local resolutions by itself | Add one central egress resolver/pinner and address policy; bind the connection to vetted IPs while preserving Host/SNI. Apply to every HTTP/TLS/redirect/crawler path; test rebinding and IPv4/IPv6. |
| Redirect pivots | Automatic redirects are disabled in updated probes; crawler follows only normalized same-origin discovered URLs | Keep redirects disabled by default. Any future redirect must be re-authorized, origin-checked and re-resolved before each connection. |
| Proxy environment | Updated httpx probes disable env proxy inheritance. Other modules/transports must be audited independently | Audit all HTTP libraries, urllib clients, DNS resolvers and plugin transports; do not assume one client setting governs all modules. |
| Scope bypass via new collector | Engine/Runner safeguards exist, but future adapters can accidentally call a helper outside the gated path | Require per-adapter scope regression tests and central authorization immediately before socket/subprocess creation. |
| Subprocess argument abuse | Current network scanner uses argv arrays and bounded timeout | Continue validation of target format and output size; review every additional subprocess adapter, binary path and environment variable. Never set `shell=True`. |
| SQLite file disclosure/corruption | Local DB/backup files are data-sensitive; application code cannot enforce host filesystem ACLs | Document owner-only directory/file permissions, backup retention, encryption-at-rest decision and secure deletion limitations. Run a restore drill. |
| Secrets in logs/exports | Some error text may originate from third-party libraries or upstream responses | Add structured redaction tests for authorization/cookies/tokens/webhook URLs and hostile source messages; review every log/export route. |
| AI semantic overclaim | Citation IDs are validated but semantic entailment and evidence-type sufficiency are not | Keep unsupported claims excluded/insufficient; add semantic/asset binding validation and adversarial corpus before release. |
| Source terms/licences | Registry stores notes, not independently verified legal review | Record upstream source, licence/ToS URL, review date, retention constraints and commercial-use limitations per adapter. Do not infer legal approval from an existing note. |
| Browser/API auth and CSRF | API is local and currently lacks a complete user identity/auth boundary | Review browser origin/CSRF protections, CORS, local multi-user assumptions and hostile local website access. No remote bind without compensating controls. |

## 5. New URL-boundary regression scope

The initial hardening in PR branch `feature/http-target-security-boundaries` covers:
- canonical HTTP/HTTPS URL parsing;
- reject `file:`, `ftp:`, `javascript:`, userinfo and malformed ports/hosts;
- strip query/fragment before sending or storing metadata;
- host-only probe rejects path-bearing input;
- httpx trust_env and redirect following are disabled;
- crawler rejects unsupported schemes and credentials before creating an HTTP client.

This does **not** close SSRF/DNS rebinding. URL syntax normalization is not authorization and does not pin DNS.

## 6. Release gate still open

This review has not run:
- an independent penetration test;
- tests against a real operator database/host or remote network path;
- DNS rebinding against a controlled resolver/network namespace;
- secrets redaction review across every export and log;
- source-by-source legal/licence confirmation;
- live Ollama or notification tests.

Keep Roadmap stage 16 **PARTIAL / UNVERIFIED**. A green CI run proves regression tests in the CI environment; it does not constitute a security certification or release approval.


## 7. Direct DNS control attribution challenge

The current branch adds an opt-in DNS TXT challenge for a specific domain asset. It requires VERIFIED scope and a non-excluded domain before issuance and repeats those checks immediately before verification. The raw nonce is returned once; only a SHA-256 digest is stored. Verification requires the exact nonce to be observed consistently by at least two configured resolvers with no failed/partial resolver result. Audit history is append-only and excludes the raw token.

This is direct technical evidence of control over the DNS name at the time of verification. It is not proof of legal ownership, corporate identity, ownership of the registrable domain, or attribution of associated IPs/subdomains. Evidence class is separate from DNS A/AAAA and CT, and its attribution contribution expires no later than one hour (or the shorter TXT TTL). Reverification is rate-limited; mismatch or resolver disagreement remains inconclusive.

The challenge flow is still subject to the broader unresolved risks in this threat model: DNS resolver trust/poisoning, provider account compromise, unauthenticated local API access, database file access and semantic/organizational interpretation of technical control.
