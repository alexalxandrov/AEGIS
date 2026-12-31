# Service availability telemetry

AEGIS records measured samples for scoped service/certificate checks. A sample is written only after the Runner has passed the VERIFIED-scope and parent-IP checks and actually invoked the TCP/TLS probe.

Each append-only sample contains:
- organization, service asset and optional certificate asset;
- scan run ID when the check is executed by a durable worker run;
- check timestamp and sample kind;
- TCP reachability and probe duration;
- TLS state: not_checked, valid, invalid or error;
- error class only (not the raw upstream exception message).

The Monitoring API and UI expose:
- observed reachable / total samples for the selected time window;
- p50 and p95 probe duration;
- TLS invalid/error sample counts;
- per-service sample count and last measured time;
- truncation metadata when the most recent sample set is capped.

## Interpretation

The reachable percentage is a ratio of recorded probes, **not a time-weighted uptime/SLA**. A service is not assumed reachable between samples. Missing samples can mean no schedule, no due run, worker downtime, disabled monitoring, or a scope denial; none of those are reported as an outage. Scope-denied and ambiguous endpoints do not create a sample. Source/collector failures are recorded separately as scan errors.

Probe latency measures the bounded connection/TLS probe duration, not application response time or end-user latency. TLS invalid means certificate verification failed; TLS error means a handshake/inspection error; not_checked means the check did not perform TLS validation.

Only services with explicitly VERIFIED service and parent-IP scope are probed. No availability checks are run against CANDIDATE, THIRD_PARTY or OUT_OF_SCOPE targets.
