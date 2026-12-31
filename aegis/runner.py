"""Simplified runner module used in the unit tests.

The original AEGIS project contains a fairly involved orchestration module that talks
to many external services.  For the purpose of the unit tests bundled with this
kata we only need a very small subset of its functionality:

* ``run_org`` – probe all assets of a given organization and record
  observations.  It supports optional callbacks for CT, DNS, IP, DOM, email and
  web probes, and respects the ``requires_key`` flag of the source registry.
* ``probe_org`` – a helper used by the test‑suite to exercise a more
  *active‑probe* style workflow.
* ``cached_dns`` and ``cached_email`` – simple in‑memory TTL caches used by
  the tests.

The implementation below is intentionally lightweight but aims to match the
behaviour expected by the tests.  It operates purely on an SQLite database
without performing any real network traffic – all external calls are
patched/mocked in the tests.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import sqlite3
from threading import get_ident
from typing import Callable, Dict, List, Tuple
import json
import time


import aegis.store as store
import aegis.sources as sources
from aegis.tentacles import dns, ct, email, web, active_dns
from aegis.tentacles import email as email_tentacle
from aegis import config, scope
from aegis.dns_evidence import classify_dns_rrset_result
from aegis.tentacles import web as web_tentacle
from aegis import wordlist
from aegis import collectors
# Additional stubs for the expanded feature set
from aegis.tentacles import ti, passive_dns, webscan, cve
import shutil
import urllib.request
import urllib.parse

# Simple logger configuration for debugging – not used by the tests directly.
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
logging.basicConfig(level=logging.DEBUG if config.DEBUG else logging.INFO, format=LOG_FORMAT)
logger = logging.getLogger("aegis.runner")

# ---------------------------------------------------------------------------
# In‑memory caches for DNS and email tentacles.
# ``_dns_cache`` stores ``(result, timestamp)`` tuples to support TTL.
# ``_email_cache`` remains a simple key/value map.
# ---------------------------------------------------------------------------
_dns_cache: Dict[Tuple[str, str, Tuple[str, ...]], Tuple[dict, float]] = {}
_dns_cache_metadata: Dict[Tuple[Tuple[str, str, Tuple[str, ...]], int], dict] = {}
_email_cache: Dict[str, List[dict]] = {}

# Global resolver instance that provides a TTL.  We pull the value from the
# configuration file – ``CACHE_TTL`` defaults to 300 seconds.
_dns_resolver = type("_Resolver", (), {"ttl": getattr(config, "CACHE_TTL", 300)})()


def _insert_asset(
    conn: sqlite3.Connection,
    org_id: int,
    kind: str,
    value: str,
    scope: str | None = None,
) -> Tuple[int, bool]:
    """Insert an asset if it does not already exist.

    Returns a tuple ``(asset_id, is_new)`` where ``is_new`` is ``True`` when the
    asset was freshly created.
    """
    cursor = conn.cursor()
    raw_value = (value or "").strip()
    if kind == "package":
        normalized_value = raw_value
    elif kind in {"cve_hint", "cve", "asn"}:
        normalized_value = raw_value.upper()
    else:
        normalized_value = raw_value.lower().rstrip(".")
    if kind == "asn":
        # ASNs are case-insensitive identifiers but use canonical AS12345 form.
        existing = conn.execute(
            "SELECT id,value FROM asset WHERE org_id=? AND kind=? AND LOWER(value)=LOWER(?)",
            (org_id, kind, normalized_value),
        ).fetchone()
        if existing:
            if existing["value"] != normalized_value:
                conflict = conn.execute(
                    "SELECT 1 FROM asset WHERE org_id=? AND kind=? AND value=? AND id<>?",
                    (org_id, kind, normalized_value, existing["id"]),
                ).fetchone()
                if not conflict:
                    conn.execute(
                        "UPDATE asset SET value=? WHERE id=?",
                        (normalized_value, existing["id"]),
                    )
                    conn.commit()
            return int(existing["id"]), False
    cursor.execute(
        "INSERT OR IGNORE INTO asset(org_id, kind, value, scope) VALUES(?,?,?,?)",
        (org_id, kind, normalized_value, (scope or "CANDIDATE").upper()),
    )
    is_new = cursor.rowcount == 1
    conn.commit()
    cursor.execute("SELECT id FROM asset WHERE org_id=? AND kind=? AND value=?", (org_id, kind, normalized_value))
    row = cursor.fetchone()
    asset_id = row["id"] if row else None
    return asset_id, is_new


def _observe_with_id(
    conn: sqlite3.Connection, asset_id: int, name: str, key: str,
    value: str, allow_empty: bool = True, *, ttl: float | None = None,
) -> tuple[bool, int | None]:
    """Record a value and return its stable evidence ID for graph relations."""
    changed, observation_id = store.observe_with_id(
        conn, asset_id, name, key, value, allow_empty=allow_empty, ttl=ttl
    )
    conn.commit()
    return changed, observation_id


def _observe(
    conn: sqlite3.Connection, asset_id: int, name: str, key: str,
    value: str, allow_empty: bool = True, *, ttl: float | None = None,
) -> bool:
    """Backward-compatible boolean observation API."""
    changed, _observation_id = _observe_with_id(
        conn, asset_id, name, key, value, allow_empty=allow_empty, ttl=ttl
    )
    return changed


def cached_dns(name: str, rtype: str, resolvers: Tuple[str, ...]) -> dict:
    """Cache DNS queries with a configurable TTL.

    The implementation checks the internal ``_dns_cache`` mapping for an
    existing entry and verifies that it hasn't expired based on the configured
    TTL.  If the entry is missing or stale, it forwards the call to
    :func:`aegis.tentacles.dns.resolve` and stores the result together with the
    current timestamp.

    The function returns the *original* dictionary object returned by the
    resolver.  This guarantees that subsequent calls with identical arguments
    receive the same object, satisfying the unit test that compares object
    identity.
    """
    resolvers = tuple(resolvers or getattr(config, "DNS_RESOLVERS", ()))
    key = (name, rtype, resolvers)
    now = time.time()
    entry = _dns_cache.get(key)
    if entry:
        result, ts = entry
        # Default TTL from config or 300 seconds if unavailable
        ttl = getattr(_dns_resolver, "ttl", 300)
        if now - ts < ttl:
            _dns_cache_metadata[(key, get_ident())] = {
                "cache_hit": True,
                "cache_age_seconds": max(0.0, now - ts),
                "observed_at": ts,
            }
            return result
    # Cache miss or expired. Negative DNS answers are cacheable, but
    # transient resolver failures are not: retaining a timeout for the full
    # TTL would hide a recovered resolver from subsequent scans.
    result = dns.resolve(name, rtype, resolvers)
    errors = result.get("errors", {}) if isinstance(result, dict) else {}
    hard_failure = any(
        str(error).lower() not in {"no_answer", "nxdomain"}
        for error in (errors or {}).values()
    )
    _dns_cache_metadata[(key, get_ident())] = {
        "cache_hit": False,
        "cache_age_seconds": 0.0,
        "observed_at": now,
    }
    if not hard_failure:
        _dns_cache[key] = (result, now)
    else:
        _dns_cache.pop(key, None)
    return result


def _dns_cache_info(name: str, rtype: str, resolvers: Tuple[str, ...]) -> dict:
    """Return provenance for the immediately preceding cached DNS lookup."""
    normalized_resolvers = tuple(resolvers or getattr(config, "DNS_RESOLVERS", ()))
    key = (name, rtype, normalized_resolvers)
    return dict(
        _dns_cache_metadata.get((key, get_ident()))
        or {"cache_hit": True, "cache_age_seconds": None, "observed_at": None}
    )


_CVE_HINT_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)


def _normalize_intel_hostname(value: object) -> str | None:
    """Normalize a DNS hostname returned by public passive-intelligence sources."""
    raw = str(value or "").strip().lower().rstrip(".")
    if not raw or len(raw) > 253 or any(ch in raw for ch in ("@", "/", "\\", ":")):
        return None
    if raw.startswith("*.") or "*" in raw:
        return None
    try:
        ipaddress.ip_address(raw)
        return None
    except ValueError:
        pass
    try:
        normalized = raw.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = normalized.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if (
            not label or len(label) > 63
            or not label[0].isalnum() or not label[-1].isalnum()
            or any(not (char.isalnum() or char == "-") for char in label)
        ):
            return None
    return normalized
def _expand_ip_intelligence_graph(
    conn: sqlite3.Connection,
    org_id: int,
    ip_asset_id: int,
    source_key: str,
    payload: object,
    stats: dict,
) -> None:
    """Turn passive IP intelligence into graph nodes linked to its evidence."""
    if not isinstance(payload, dict):
        return
    observation = conn.execute(
        """SELECT id FROM observation
           WHERE asset_id=? AND source='intel' AND key=?
           ORDER BY id DESC LIMIT 1""",
        (ip_asset_id, source_key),
    ).fetchone()
    if not observation:
        return
    evidence_id = int(observation["id"])

    if source_key == "local_ip2asn":
        if payload.get("unmapped"):
            return
        try:
            asn_number = int(payload.get("asn"))
        except (TypeError, ValueError):
            return
        if not 1 <= asn_number <= 4294967295:
            return
        asn_id, created = _insert_asset(
            conn, org_id, "asn", f"AS{asn_number}", scope="THIRD_PARTY"
        )
        if created:
            stats["assets_new"] += 1
        store.edge(
            conn, ip_asset_id, asn_id, "local_ip2asn_origin_asn",
            confidence=0.9, obs_ids=[evidence_id],
        )


def cached_email(email: str) -> List[dict]:
    """Cache email domain checks.

    The cache key is the lower‑cased email address.  The result list is stored
    verbatim – tests compare object identity.
    """
    key = email.lower()
    if key in _email_cache:
        return _email_cache[key]
    result = email_tentacle.check(email)
    _email_cache[key] = result
    return result


def _source_enabled(enabled_sources: set[str] | None, name: str) -> bool:
    """None keeps legacy all-source behavior; a set is an exact selection."""
    return enabled_sources is None or name in enabled_sources


def _inventory_asset_rows(
    conn: sqlite3.Connection,
    org_id: int,
    kind: str,
    asset_ids: list[int] | None,
):
    """Return inventory rows for a kind, respecting an optional asset-scoped run."""
    if asset_ids is None:
        return conn.execute(
            """SELECT id,value FROM asset
               WHERE org_id=? AND kind=?
                 AND UPPER(COALESCE(scope,'CANDIDATE')) <> 'OUT_OF_SCOPE'
               ORDER BY id""",
            (org_id, kind),
        ).fetchall()
    selected = sorted({
        int(value) for value in asset_ids
        if isinstance(value, int) and not isinstance(value, bool) and value > 0
    })
    if not selected:
        return []
    placeholders = ",".join("?" for _ in selected)
    return conn.execute(
        f"""SELECT id,value FROM asset
            WHERE org_id=? AND kind=?
              AND UPPER(COALESCE(scope,'CANDIDATE')) <> 'OUT_OF_SCOPE'
              AND id IN ({placeholders})
            ORDER BY id""",
        [org_id, kind, *selected],
    ).fetchall()



def _service_tls_state(result: dict) -> tuple[str, str | None]:
    tls = result.get("tls")
    if tls is None:
        return "not_checked", result.get("error")
    if tls.get("valid") is True:
        return "valid", None
    if tls.get("verification_error"):
        return "invalid", "SSLCertVerificationError"
    if tls.get("error") or tls.get("inspection_error"):
        return "error", str(tls.get("error") or tls.get("inspection_error"))[:80]
    return "invalid", "TLSValidationFailed"


def _run_service_monitoring(
    conn, org_id: int, asset_ids: list[int] | None, *, run_id: int | None = None,
) -> dict:
    """Run real TCP/TLS checks for explicitly selected, VERIFIED service endpoints."""
    import json
    from .tentacles.tls import probe_service

    stats = {
        "services_checked": 0, "certificates_checked": 0, "obs_new": 0,
        "assets_new": 0, "source_errors": [],
        "source_asset_ids": {
            "service_probe_endpoint": [],
            "service_probe_certificate": [],
        },
    }
    if not asset_ids:
        return stats
    selected = sorted({int(value) for value in asset_ids})
    placeholders = ",".join("?" for _ in selected)
    targets = conn.execute(
        f"""SELECT id,kind,value FROM asset
            WHERE org_id=? AND id IN ({placeholders})
              AND kind IN ('service','certificate')""",
        [org_id, *selected],
    ).fetchall()
    for target in targets:
        target_id, target_kind = int(target["id"]), str(target["kind"])
        if target_kind == "service":
            service_id = target_id
            expected_fingerprint = None
        else:
            parents = conn.execute(
                """SELECT s.id,s.value FROM edge e
                   JOIN asset s ON s.id=e.src
                   WHERE e.dst=? AND e.rel='presents_tls_certificate'
                     AND s.org_id=? AND s.kind='service'""",
                (target_id, org_id),
            ).fetchall()
            if len(parents) != 1:
                stats["source_errors"].append({
                    "source": "service_probe", "error": "AmbiguousCertificateEndpoint",
                    "message": "certificate must have exactly one presenting service endpoint",
                    "asset_id": target_id,
                })
                continue
            service_id = int(parents[0]["id"])
            expected_fingerprint = str(target["value"]).lower()

        try:
            scope.require_active(
                conn, service_id, ai_decision="service_monitoring",
                action="service_endpoint_probe",
            )
            service = conn.execute(
                "SELECT value FROM asset WHERE id=? AND org_id=? AND kind='service'",
                (service_id, org_id),
            ).fetchone()
            parents = conn.execute(
                """SELECT p.id,p.value FROM edge e JOIN asset p ON p.id=e.src
                   WHERE e.dst=? AND e.rel='exposes_service'
                     AND p.org_id=? AND p.kind='ip'""",
                (service_id, org_id),
            ).fetchall()
            if service is None or len(parents) != 1:
                raise ValueError("service must have exactly one parent IP endpoint")
            parent = parents[0]
            scope.require_active(
                conn, int(parent["id"]), ai_decision="service_monitoring",
                action="service_parent_ip_probe",
            )
            endpoint_ids = stats["source_asset_ids"]["service_probe_endpoint"]
            if service_id not in endpoint_ids:
                endpoint_ids.append(service_id)
            if target_kind == "certificate":
                certificate_ids = stats["source_asset_ids"]["service_probe_certificate"]
                if target_id not in certificate_ids:
                    certificate_ids.append(target_id)
            parsed = urllib.parse.urlsplit(str(service["value"]))
            if parsed.scheme != "tcp" or not parsed.hostname or parsed.port is None:
                raise ValueError("service identity must be tcp://host:port")
            host, port = parsed.hostname, int(parsed.port)
            if ipaddress.ip_address(host) != ipaddress.ip_address(str(parent["value"])):
                raise ValueError("service identity host does not match its parent IP")
            sni_rows = conn.execute(
                """SELECT d.value FROM edge e JOIN asset d ON d.id=e.src
                   WHERE e.dst=? AND e.rel='resolves_to' AND d.kind='domain'
                     AND d.org_id=? AND d.scope='VERIFIED'
                   ORDER BY d.id""",
                (int(parent["id"]), org_id),
            ).fetchall()
            server_name = str(sni_rows[0]["value"]) if len(sni_rows) == 1 else None
            probe_started = time.monotonic()
            result = probe_service(
                host, port, server_name=server_name, force_tls=target_kind == "certificate",
            )
            probe_duration_ms = max(0.0, (time.monotonic() - probe_started) * 1000.0)
            tls_state, tls_error_class = _service_tls_state(result)
            error_class = (
                str(result.get("error") or tls_error_class or "")[:80] or None
            )
            conn.execute(
                """INSERT INTO service_availability_sample(
                       org_id,service_asset_id,certificate_asset_id,run_id,
                       sample_kind,checked,reachable,probe_duration_ms,tls_state,
                       error_class
                   ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    int(org_id), int(service_id),
                    int(target_id) if target_kind == "certificate" else None,
                    int(run_id) if run_id is not None else None,
                    target_kind, time.time(), int(bool(result.get("reachable"))),
                    probe_duration_ms, tls_state, error_class,
                ),
            )
            if target_kind == "certificate":
                observed = ((result.get("tls") or {}).get("sha256_fingerprint") or "").lower()
                result["certificate_match"] = bool(observed and observed == expected_fingerprint)
                result["expected_sha256"] = expected_fingerprint
                result["observed_sha256"] = observed or None
                result["service_asset_id"] = service_id
                if _observe(conn, target_id, "service_monitor", "certificate_check", result, allow_empty=True):
                    stats["obs_new"] = stats.get("obs_new", 0) + 1
                stats["certificates_checked"] += 1
            else:
                if _observe(conn, service_id, "service_monitor", "probe", result, allow_empty=True):
                    stats["obs_new"] = stats.get("obs_new", 0) + 1
                stats["services_checked"] += 1
                fingerprint = ((result.get("tls") or {}).get("sha256_fingerprint") or "").lower()
                if fingerprint and re.fullmatch(r"[a-f0-9]{64}", fingerprint):
                    cert_id, created = _insert_asset(
                        conn, org_id, "certificate", fingerprint, scope="CANDIDATE"
                    )
                    if created:
                        stats["assets_new"] = stats.get("assets_new", 0) + 1
                    observation = conn.execute(
                        """SELECT id FROM observation WHERE asset_id=?
                           AND source='service_monitor' AND key='probe'
                           ORDER BY id DESC LIMIT 1""",
                        (service_id,),
                    ).fetchone()
                    store.edge(
                        conn, service_id, cert_id, "presents_tls_certificate",
                        confidence=1.0,
                        obs_ids=[int(observation["id"])] if observation else [],
                    )
        except (scope.ScopeDenied, ValueError, OSError, TimeoutError) as exc:
            stats["source_errors"].append({
                "source": "service_probe", "error": type(exc).__name__,
                "message": str(exc)[:240], "asset_id": target_id,
            })
    return stats

def _run_source_checks(
    conn: sqlite3.Connection,
    asset_id: int,
    value: str,
    ct_fn: Callable | None,
    dns_fn: Callable | None,
    ip_fn: Callable | None,
    dom_fn: Callable | None,
    email_fn: Callable | None,
    web_fn: Callable | None,
    crawler_fn: Callable | None,
    brute: bool,
    wb: bool,
    log: Callable | None,
    allow_active: bool = False,
    enabled_sources: set[str] | None = None,
    real_sources: bool = False,
):
    """Internal helper that performs source checks for a single asset.

    It returns a stats dict with ``obs_new`` and ``assets_new`` counts.
    """
    stats: Dict[str, Any] = {
        "obs_new": 0, "assets_new": 0, "source_errors": [],
        "source_asset_ids": {},
        "source_asset_results": {},
    }

    def record_source_scope(source_name: str) -> None:
        ids = stats["source_asset_ids"].setdefault(source_name, [])
        if int(asset_id) not in ids:
            ids.append(int(asset_id))

    def source_failed(source_name: str, error: Exception, message: str) -> None:
        stats["source_errors"].append({
            "source": source_name,
            "error": type(error).__name__,
            "message": str(error)[:240],
        })
        logger.exception(message)

    def record_collector_errors(result, fallback_source: str) -> None:
        for item in getattr(result, "source_errors", []) or []:
            if not isinstance(item, dict):
                continue
            stats["source_errors"].append({
                "source": str(item.get("source") or fallback_source),
                "error": str(item.get("error") or "SourceError"),
                "message": str(item.get("message") or "collector reported a source error")[:240],
            })
    # Retrieve the organization ID for the current asset; this is required when
    # inserting new assets such as IPs discovered during the probe.  The asset
    # table contains the ``org_id`` column, but the ``_run_source_checks`` helper
    # only receives ``asset_id``.
    cursor = conn.cursor()
    cursor.execute("SELECT org_id FROM asset WHERE id=?", (asset_id,))
    org_row = cursor.fetchone()
    org_id = org_row["org_id"] if org_row else None
    asset = conn.execute("SELECT * FROM asset WHERE id=?", (asset_id,)).fetchone()
    # -- Certificate Transparency (passive) ---------------------------------
    if ct_fn and _source_enabled(enabled_sources, "crt.sh"):
        try:
            ct_res = ct_fn(conn, asset)
            record_collector_errors(ct_res, "crt.sh")
            ct_res = ct_res or []
            ct_payloads: Dict[str, Any] = {}
            ct_edge_targets: Dict[str, set[int]] = {}
            for item in ct_res:
                key = str(item.get("key") or "ct")
                discovered = item.get("asset_value")
                if discovered:
                    host_payload = ct_payloads.setdefault(key, {})
                    host_payload[str(discovered).lower().rstrip(".")] = item.get("value")
                    discovered_id, is_new = _insert_asset(
                        conn, org_id, "domain", discovered, scope="CANDIDATE"
                    )
                    if is_new:
                        stats["assets_new"] += 1
                    ct_edge_targets.setdefault(key, set()).add(int(discovered_id))
                else:
                    if key not in ct_payloads:
                        ct_payloads[key] = item.get("value")
                    elif isinstance(ct_payloads[key], list):
                        ct_payloads[key].append(item.get("value"))
                    else:
                        ct_payloads[key] = [ct_payloads[key], item.get("value")]

            # One deterministic snapshot per source/key. Multiple certificate
            # rows must not alternate under the same observation key.
            for key, payload in ct_payloads.items():
                if isinstance(payload, dict):
                    payload = {host: payload[host] for host in sorted(payload)}
                elif isinstance(payload, list):
                    payload = sorted(
                        payload,
                        key=lambda value: json.dumps(
                            value, sort_keys=True, ensure_ascii=False, default=str
                        ),
                    )
                changed, evidence_id = _observe_with_id(
                    conn, asset_id, "ct", key, payload, allow_empty=True
                )
                if changed:
                    stats["obs_new"] += 1
                if evidence_id is not None:
                    for discovered_id in sorted(ct_edge_targets.get(key, set())):
                        store.edge(
                            conn, asset_id, discovered_id, "certificate_name",
                            obs_ids=[evidence_id],
                        )
        except Exception as e:
            source_failed("crt.sh", e, f"CT collection failed for {value}")

    # -- Email policy checks (passive TXT lookups) -------------------------
    if _source_enabled(enabled_sources, "email_policy") and email_fn is None:
        email_fn = email_tentacle.check
    if email_fn and _source_enabled(enabled_sources, "email_policy"):
        record_source_scope("email_policy")
        try:
            email_res = email_fn(value)
            if not isinstance(email_res, dict):
                raise ValueError("email policy collector must return an object")
            email_ttls = email_res.get("_ttls")
            if not isinstance(email_ttls, dict):
                email_ttls = {}
            email_evaluations = email_res.get("_evaluations")
            if isinstance(email_evaluations, dict):
                policy_results = {
                    policy: detail
                    for policy, detail in email_evaluations.items()
                    if policy in {"spf", "dmarc"} and isinstance(detail, dict)
                }
                stats["source_asset_results"].setdefault(
                    "domain_email_policy", {}
                )[str(int(asset_id))] = policy_results
                for policy in ("spf", "dmarc"):
                    detail = policy_results.get(policy)
                    if isinstance(detail, dict):
                        # Split policy datasets allow an exact, narrowly scoped
                        # lifecycle decision without treating bounded DKIM
                        # selector enumeration as a complete email-policy scan.
                        scope_key = f"email_policy_{policy}"
                        dataset_key = f"domain_email_{policy}"
                        record_source_scope(scope_key)
                        stats["source_asset_results"].setdefault(
                            dataset_key, {}
                        )[str(int(asset_id))] = detail
            # Collector-only proof metadata is consumed by the source-evaluation
            # pipeline, never stored as a separate email observation.
            for k, v in email_res.items():
                if k in {"_ttls", "_evaluations"}:
                    continue
                if _observe(
                    conn, asset_id, "email", k, v,
                    ttl=email_ttls.get(k),
                ):
                    stats["obs_new"] += 1
        except Exception as e:  # pragma: no cover - defensive
            source_failed("email_policy", e, f"Email check failed for {value}")
    # -- Operator-selected bounded port scan -------------------------------
    if allow_active and _source_enabled(enabled_sources, "network_scan"):
        record_source_scope("network_scan_domain")
        try:
            from .tentacles import network_scan
            port_results = network_scan.run_network_scan(value)
            if _observe(conn, asset_id, "network_scan", "ports", port_results, allow_empty=True):
                stats["obs_new"] += 1
        except Exception as e:
            source_failed("network_scan", e, f"Network scan failed for {value}")

    # -- Operator-selected active web probe ---------------------------------
    if allow_active and _source_enabled(enabled_sources, "http_tls") and web_fn:
        record_source_scope("http_tls")
        try:
            web_res = web_fn(conn, asset)
            if isinstance(web_res, dict):
                web_items = web_res.items()
            else:
                web_items = ((item.get("key", "result"), item.get("value")) for item in web_res or [])
            for k, v in web_items:
                if _observe(conn, asset_id, "web", k, v):
                    stats["obs_new"] += 1
        except Exception as e:
            source_failed("http_tls", e, f"Web probe failed for {value}")
    # -- Brute‑force DNS lookup ---------------------------------------------
    # Crawler (active; operator-selected, metadata-only HEAD requests)
    if allow_active and _source_enabled(enabled_sources, "crawler"):
        record_source_scope("crawler")
        try:
            if crawler_fn is not None:
                crawler_result = crawler_fn(conn, asset)
            else:
                from .tentacles.crawler import CrawlerTentacle
                crawler_result = CrawlerTentacle(None).run(value)
            if not isinstance(crawler_result, dict):
                raise TypeError("Crawler must return a metadata dictionary")
            if crawler_result.get("crawler_error"):
                raise RuntimeError(str(crawler_result["crawler_error"]))
            page_count = int(crawler_result.get("crawler_pages_count", 0) or 0)
            for index in range(1, page_count + 1):
                page_url = str(crawler_result.get(f"crawler_page_{index}_url", ""))
                if not page_url:
                    continue
                page_payload = {
                    "url": page_url,
                    "method": "HEAD",
                    "status": int(crawler_result.get(f"crawler_page_{index}_status", 0) or 0),
                    "metadata": crawler_result.get(f"crawler_page_{index}_metadata") or {},
                }
                if _observe(conn, asset_id, "crawler", f"head:{page_url}", page_payload):
                    stats["obs_new"] += 1
            for key, value_data in crawler_result.items():
                if key.startswith("crawler_page_"):
                    continue
                if _observe(conn, asset_id, "crawler", key, value_data):
                    stats["obs_new"] += 1
        except Exception as e:
            source_failed("crawler", e, f"Metadata-only crawler failed for {value}")
    # DNS A lookup is passive inventory enrichment, not a port/service probe.
    # A/AAAA are evaluated independently, and cached answers never refresh
    # evidence freshness or authorize absence-based finding closure.
    if _source_enabled(enabled_sources, "dns"):
        try:
            resolvers = tuple(getattr(config, "DNS_RESOLVERS", ()))
            dns_result = cached_dns(value, "A", resolvers)
            record_source_scope("dns_A_authority")
            dns_cache_info = _dns_cache_info(value, "A", resolvers)
            dns_evaluation = classify_dns_rrset_result(
                dns_result, cache_info=dns_cache_info
            )
            dns_is_fresh = dns_cache_info.get("cache_hit") is False
            dns_a_values = []
            for candidate in dns_result.get("values", []):
                try:
                    address = ipaddress.ip_address(str(candidate).strip())
                except ValueError:
                    continue
                if address.version == 4:
                    dns_a_values.append(str(address))
            stats["source_asset_results"].setdefault(
                "domain_dns_A_rrset", {}
            )[str(int(asset_id))] = {
                **dns_evaluation,
                "values": sorted(set(dns_a_values)),
                "observed_at": dns_cache_info.get("observed_at"),
                "cache_age_seconds": dns_cache_info.get("cache_age_seconds"),
                "ttl": dns_result.get("ttl"),
                "resolver_retry_attempts": dns_result.get("retry_attempts", {}),
            }
            for ip in sorted(set(dns_a_values)):
                ip_asset_id, is_new = _insert_asset(
                    conn, org_id, "ip", ip, scope="THIRD_PARTY"
                )
                if is_new:
                    stats["assets_new"] += 1
                evidence_id = None
                if dns_is_fresh:
                    changed, evidence_id = _observe_with_id(
                        conn, asset_id, "dns_A", ip, ip,
                        allow_empty=True, ttl=dns_result.get("ttl"),
                    )
                    if changed:
                        stats["obs_new"] += 1
                store.edge(
                    conn, asset_id, ip_asset_id, "resolves_to",
                    obs_ids=[evidence_id] if evidence_id is not None else [],
                )
        except Exception as exc:
            source_failed("dns", exc, f"Passive DNS A resolution failed for {value}")

    if _source_enabled(enabled_sources, "dns"):
        try:
            resolvers = tuple(getattr(config, "DNS_RESOLVERS", ()))
            dns_result = cached_dns(value, "AAAA", resolvers)
            record_source_scope("dns_AAAA_authority")
            dns_cache_info = _dns_cache_info(value, "AAAA", resolvers)
            dns_evaluation = classify_dns_rrset_result(
                dns_result, cache_info=dns_cache_info
            )
            dns_is_fresh = dns_cache_info.get("cache_hit") is False
            dns_aaaa_values = []
            for candidate in dns_result.get("values", []):
                try:
                    address = ipaddress.ip_address(str(candidate).strip())
                except ValueError:
                    continue
                if address.version == 6:
                    dns_aaaa_values.append(str(address))
            stats["source_asset_results"].setdefault(
                "domain_dns_AAAA_rrset", {}
            )[str(int(asset_id))] = {
                **dns_evaluation,
                "values": sorted(set(dns_aaaa_values)),
                "observed_at": dns_cache_info.get("observed_at"),
                "cache_age_seconds": dns_cache_info.get("cache_age_seconds"),
                "ttl": dns_result.get("ttl"),
                "resolver_retry_attempts": dns_result.get("retry_attempts", {}),
            }
            for ip in sorted(set(dns_aaaa_values)):
                ip_asset_id, is_new = _insert_asset(
                    conn, org_id, "ip", ip, scope="THIRD_PARTY"
                )
                if is_new:
                    stats["assets_new"] += 1
                evidence_id = None
                if dns_is_fresh:
                    changed, evidence_id = _observe_with_id(
                        conn, asset_id, "dns_AAAA", ip, ip,
                        allow_empty=True, ttl=dns_result.get("ttl"),
                    )
                    if changed:
                        stats["obs_new"] += 1
                store.edge(
                    conn, asset_id, ip_asset_id, "resolves_to",
                    obs_ids=[evidence_id] if evidence_id is not None else [],
                )
        except Exception as exc:
            source_failed("dns", exc, f"Passive DNS AAAA resolution failed for {value}")

    # Optional passive DNS record collection. A/AAAA values become IP assets;
    # all other record types remain observations on the queried domain.
    if dns_fn and _source_enabled(enabled_sources, "dns"):
        try:
            dns_res = dns_fn(conn, asset)
            record_collector_errors(dns_res, "dns")
            dns_res = dns_res or []
            for item in dns_res:
                key = str(item.get("key") or "dns")
                value_data = item.get("value")
                if key.lower() in {"a", "dns_a", "aaaa", "dns_aaaa"}:
                    values = value_data if isinstance(value_data, list) else [value_data]
                    record_key = "dns_AAAA" if "aaaa" in key.lower() else "dns_A"
                    for ip in values:
                        if not ip:
                            continue
                        try:
                            parsed_ip = ipaddress.ip_address(str(ip).strip())
                        except ValueError:
                            continue
                        if (record_key == "dns_AAAA") != (parsed_ip.version == 6):
                            continue
                        normalized_ip = str(parsed_ip)
                        ip_asset_id, is_new = _insert_asset(
                            conn, org_id, "ip", normalized_ip, scope="THIRD_PARTY"
                        )
                        if is_new:
                            stats["assets_new"] += 1
                        changed, evidence_id = _observe_with_id(
                            conn, asset_id, record_key, normalized_ip,
                            normalized_ip, allow_empty=True, ttl=item.get("ttl"),
                        )
                        if changed:
                            stats["obs_new"] += 1
                        store.edge(
                            conn, asset_id, ip_asset_id, "resolves_to",
                            obs_ids=[evidence_id] if evidence_id is not None else [],
                        )
                elif value_data not in (None, [], {}, ""):
                    if _observe(
                        conn, asset_id, "dns", key, value_data, ttl=item.get("ttl")
                    ):
                        stats["obs_new"] += 1
        except Exception as e:
            source_failed("dns", e, f"Passive DNS record collection failed for {value}")

    if brute and allow_active and (_source_enabled(enabled_sources, "dns_brute") or _source_enabled(enabled_sources, "dns")):
        if _source_enabled(enabled_sources, "dns_brute"):
            record_source_scope("dns_brute")
        else:
            record_source_scope("dns_brute_via_dns")
        try:
            for word in wordlist.WORDS:
                sub = f"{word}.{value}"
                try:
                    result = dns.resolve(sub, "A")
                    if result.get("values"):
                        discovered_id, is_new = _insert_asset(
                            conn, org_id, "domain", sub, scope="CANDIDATE"
                        )
                        if is_new:
                            stats["assets_new"] += 1
                        changed, evidence_id = _observe_with_id(
                            conn, discovered_id, "dns_brute", "A",
                            result["values"], allow_empty=True,
                        )
                        if changed:
                            stats["obs_new"] += 1
                        store.edge(
                            conn, asset_id, discovered_id, "has_subdomain",
                            obs_ids=[evidence_id] if evidence_id is not None else [],
                        )
                except Exception:
                    continue
        except Exception as e:
            source_failed("dns_brute", e, f"Brute DNS failed for {value}")

        # ------------------------------------------------------------------
        # Generic probe – simply record that a probe was attempted.  The
        # original implementation performed active checks such as HTTP
        # health‑checks or port scans.  For the unit‑test environment we
        # provide a lightweight placeholder that records an observation.
        # ------------------------------------------------------------------
        # Generic probe observation removed to avoid duplicate counts
    # ------------------------------------------------------------------
    # Post‑processing using the expanded tentacles.  These calls are
    # intentionally lightweight stubs that simply log the request.  The
    # observations are recorded so that the unit tests can inspect the
    # ``_observe`` calls if needed.
    # ------------------------------------------------------------------
    try:
        # Threat‑intelligence lookup – domain level
        ti_data = ti.query_domain(value) if real_sources and _source_enabled(enabled_sources, "threat_intel") else None
        if ti_data:
            if _observe(conn, asset_id, "ti_domain", "data", ti_data):
                stats["obs_new"] += 1
    except Exception:
        source_failed("threat_intel", RuntimeError("threat intelligence lookup failed"), f"TI domain lookup failed for {value}")

    try:
        # Passive DNS – resolve domain to IPs
        ips = passive_dns.lookup(value) if real_sources and _source_enabled(enabled_sources, "passive_dns") else []
        if ips:
            for ip in ips:
                if _observe(conn, asset_id, "dns_passive", "ip", ip):
                    stats["obs_new"] += 1
    except Exception:
        source_failed("passive_dns", RuntimeError("passive DNS lookup failed"), f"Passive DNS lookup failed for {value}")

    if allow_active and _source_enabled(enabled_sources, "http_tls") and web_fn is None:
        record_source_scope("http_tls")
        # Use the project's evidence-oriented HTTP/TLS probes. They record only
        # response metadata and certificate facts; response bodies are not stored.
        try:
            https = web_tentacle.probe_https(value)
            http = https.get("http")
            tls = https.get("tls")
            if http is not None and _observe(conn, asset_id, "web", "http_443", http):
                stats["obs_new"] += 1
            if tls is not None and _observe(conn, asset_id, "web", "tls", tls):
                stats["obs_new"] += 1
            http80 = web_tentacle.probe_http(value)
            if http80 is not None and _observe(conn, asset_id, "web", "http_80", http80):
                stats["obs_new"] += 1
        except Exception as e:
            source_failed("http_tls", e, f"HTTP/TLS probe failed for {value}")

    return stats


def run_org(
    conn: sqlite3.Connection,
    org_name: str,
    ct_fn: Callable | None = None,
    dns_fn: Callable | None = None,
    ip_fn: Callable | None = None,
    dom_fn: Callable | None = None,
    email_fn: Callable | None = None,
    web_fn: Callable | None = None,
    crawler_fn: Callable | None = None,
    brute: bool = False,
    wb: bool = False,
    limit: int | None = None,
    log: Callable | None = None,
    allow_active: bool = False,
    real_sources: bool = False,
    enabled_sources: set[str] | None = None,
    asset_ids: list[int] | None = None,
    run_id: int | None = None,
):
    """Collect data for assets belonging to *org_name*. Active probes are opt-in.

    The function supports optional callbacks for CT, DNS, IP, DOM, email and web
    probes.  It iterates over the organization's assets, performs source
    registry checks for each domain asset, and returns a summary dictionary
    containing ``obs_new`` and ``assets_new`` counts.
    """
    cur = conn.cursor()
    cur.execute("SELECT id FROM organization WHERE name=?", (org_name,))
    org_row = cur.fetchone()
    if not org_row:
        return {"obs_new": 0, "assets_new": 0, "source_errors": []}
    org_id = org_row["id"]
    if real_sources:
        if _source_enabled(enabled_sources, "crt.sh") and ct_fn is None:
            ct_fn = lambda _conn, asset: collectors.certificate_names(asset["value"])
        if _source_enabled(enabled_sources, "dns") and dns_fn is None:
            dns_fn = lambda _conn, asset: collectors.dns_records(asset["value"])
    # Seeds are the operator's inventory entry point. Materialize them before
    # collection, without promoting unverified seeds into active scope.
    for seed_row in cur.execute(
        "SELECT kind,value,verified FROM seed WHERE org_id=?", (org_id,)
    ).fetchall():
        seed_scope = "VERIFIED" if seed_row["verified"] else "CANDIDATE"
        _insert_asset(conn, org_id, seed_row["kind"], seed_row["value"], seed_scope)
    # Passive enrichment iterates over the complete persisted inventory.
    # The legacy limit parameter is reserved for operator-selected active work.
    if asset_ids is None:
        assets = cur.execute(
            "SELECT id, kind, value, scope FROM asset WHERE org_id=? AND UPPER(COALESCE(scope,'CANDIDATE')) <> 'OUT_OF_SCOPE' ORDER BY id",
            (org_id,),
        ).fetchall()
    else:
        selected_asset_ids = sorted({
            int(value) for value in asset_ids
            if isinstance(value, int) and not isinstance(value, bool) and value > 0
        })
        if not selected_asset_ids:
            assets = []
        else:
            placeholders = ",".join("?" for _ in selected_asset_ids)
            assets = cur.execute(
                f"SELECT id,kind,value,scope FROM asset WHERE org_id=? AND UPPER(COALESCE(scope,'CANDIDATE')) <> 'OUT_OF_SCOPE' AND id IN ({placeholders}) ORDER BY id",
                [org_id, *selected_asset_ids],
            ).fetchall()
    total_stats: Dict[str, Any] = {"obs_new": 0, "assets_new": 0, "source_errors": []}
    source_asset_ids: dict[str, list[int]] = {}
    source_asset_results: dict[str, dict[str, dict]] = {}
    evaluated_domain_asset_ids: list[int] = []
    for asset_row in assets:
        asset_id, kind, value, asset_scope = asset_row["id"], asset_row["kind"], asset_row["value"], asset_row["scope"]
        if str(asset_scope or "CANDIDATE").upper() == scope.OUT_OF_SCOPE:
            total_stats["out_of_scope_skipped"] = total_stats.get("out_of_scope_skipped", 0) + 1
            continue
        if kind == "ip":
            continue
        if kind != "domain":
            continue
        evaluated_domain_asset_ids.append(int(asset_id))
        active_allowed = False
        if allow_active:
            try:
                scope.require_active(
                    conn, asset_id, ai_decision="neural_runner", action="domain_active_probes"
                )
                active_allowed = True
            except scope.ScopeDenied as exc:
                total_stats["active_scope_denied"] = total_stats.get("active_scope_denied", 0) + 1
                selected_active = (
                    set(enabled_sources) if enabled_sources is not None
                    else {"network_scan", "http_tls", "crawler", "dns_brute"}
                )
                for source_name in sorted(
                    selected_active & {"network_scan", "http_tls", "crawler", "dns_brute"}
                ):
                    total_stats["source_errors"].append({
                        "source": source_name,
                        "error": "ScopeDenied",
                        "message": str(exc)[:240],
                        "asset": value,
                    })

        stats = _run_source_checks(
            conn,
            asset_id,
            value,
            ct_fn,
            dns_fn,
            ip_fn,
            dom_fn,
            email_fn,
            web_fn,
            crawler_fn,
            brute,
            wb,
            log,
            allow_active=active_allowed,
            enabled_sources=enabled_sources,
            real_sources=real_sources,
        )
        total_stats["obs_new"] += stats["obs_new"]
        total_stats["assets_new"] += stats["assets_new"]
        total_stats["source_errors"].extend(stats.get("source_errors", []))
        for source_scope, source_ids in (stats.get("source_asset_ids") or {}).items():
            if not isinstance(source_ids, (list, tuple, set)):
                continue
            current_ids = source_asset_ids.setdefault(source_scope, [])
            current_ids.extend(
                int(value) for value in source_ids
                if isinstance(value, int) and not isinstance(value, bool)
                and value > 0 and int(value) not in current_ids
            )

        for dataset_key, results in (stats.get("source_asset_results") or {}).items():
            if not isinstance(results, dict):
                continue
            source_asset_results.setdefault(str(dataset_key), {}).update({
                str(asset_key): result
                for asset_key, result in results.items()
                if str(asset_key).isdecimal() and isinstance(result, dict)
            })

        # Active network scans retain an explicit per-run work budget and, for
    # scheduled runs, are restricted to the exact selected IP asset IDs.
    if allow_active and _source_enabled(enabled_sources, "network_scan"):
        ip_rows = _inventory_asset_rows(conn, org_id, "ip", asset_ids)
        active_ip_rows = (
            ip_rows[:max(0, int(limit))] if limit is not None else ip_rows
        )
        network_scan_asset_ids = []
        for ip_row in active_ip_rows:
            try:
                scope.require_active(
                    conn,
                    int(ip_row["id"]),
                    ai_decision="neural_runner",
                    action="network_scan",
                )
            except scope.ScopeDenied as exc:
                total_stats["active_scope_denied"] = total_stats.get("active_scope_denied", 0) + 1
                total_stats["source_errors"].append({
                    "source": "network_scan",
                    "error": "ScopeDenied",
                    "message": str(exc)[:240],
                    "asset": str(ip_row["value"]),
                })
                continue
            network_scan_asset_ids.append(int(ip_row["id"]))
            try:
                from .tentacles import network_scan
                port_results = network_scan.run_network_scan(ip_row["value"])
                if not isinstance(port_results, list) or any(
                    not isinstance(item, dict) for item in port_results
                ):
                    raise ValueError("Network scanner returned an incomplete port snapshot")
                desired_service_values: set[str] = set()
                for port_item in port_results:
                    host = str(port_item.get("host") or ip_row["value"])
                    protocol = str(port_item.get("protocol") or "tcp").lower()
                    try:
                        parsed_host = ipaddress.ip_address(host)
                        port = int(port_item.get("port"))
                    except (TypeError, ValueError) as exc:
                        raise ValueError("Network scanner returned an invalid host or port") from exc
                    if parsed_host != ipaddress.ip_address(str(ip_row["value"])):
                        raise ValueError("Network scanner returned a result for a different IP")
                    if protocol != "tcp":
                        raise ValueError("Network scanner returned an unsupported protocol")
                    if not 1 <= port <= 65535:
                        raise ValueError("Network scanner returned an invalid TCP port")
                    service_host = f"[{parsed_host}]" if parsed_host.version == 6 else str(parsed_host)
                    desired_service_values.add(f"tcp://{service_host}:{port}")

                # Persist only a fully validated result; a malformed parser
                # output must not become evidence for removing graph edges.
                changed, evidence_id = _observe_with_id(
                    conn, int(ip_row["id"]), "network_scan", "ports",
                    port_results, allow_empty=True,
                )
                if changed:
                    total_stats["obs_new"] += 1
                if evidence_id is None:
                    raise RuntimeError("Successful network scan has no persisted evidence ID")
                snapshot = conn.execute(
                    "SELECT last_confirmed FROM observation WHERE id=?",
                    (evidence_id,),
                ).fetchone()
                if snapshot is None:
                    raise RuntimeError("Network scan evidence disappeared before reconciliation")

                desired_service_ids: set[int] = set()
                for service_value in sorted(desired_service_values):
                    service_id, created = _insert_asset(
                        conn, org_id, "service", service_value, scope.CANDIDATE
                    )
                    if created:
                        total_stats["assets_new"] += 1
                    desired_service_ids.add(int(service_id))

                # This relation is authoritative only for a successfully
                # completed scan of this exact VERIFIED IP. An exception or
                # malformed result exits before reconciliation, preserving
                # the previous graph state.
                changes = store.reconcile_edges(
                    conn, int(ip_row["id"]), "exposes_service",
                    desired_service_ids, obs_ids=[evidence_id],
                    observed_at=float(snapshot["last_confirmed"]),
                )
                total_stats["service_edges_added"] = (
                    total_stats.get("service_edges_added", 0) + len(changes["added"])
                )
                total_stats["service_edges_removed"] = (
                    total_stats.get("service_edges_removed", 0) + len(changes["removed"])
                )
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "network_scan",
                    "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Network scan failed for IP %s", ip_row["value"])
        total_stats["network_scan_checked"] = len(active_ip_rows)
        if network_scan_asset_ids:
            source_asset_ids["network_scan_ip"] = sorted(set(network_scan_asset_ids))

    # Local IP-to-ASN matching is an indexed SQLite lookup. No IP is
    # transmitted to a public service and no per-scan provider quota applies.
    if real_sources and _source_enabled(enabled_sources, "local_ip2asn"):
        local_ip_rows = _inventory_asset_rows(conn, org_id, "ip", asset_ids)
        if not local_ip_rows:
            total_stats.setdefault("source_skipped", []).append("local_ip2asn")
        else:
            source_asset_ids["local_ip2asn"] = sorted(int(row["id"]) for row in local_ip_rows)
            try:
                result = collectors.local_ip_asn_mappings(
                    [row["value"] for row in local_ip_rows]
                )
                for error in getattr(result, "source_errors", []) or []:
                    if isinstance(error, dict):
                        total_stats["source_errors"].append({
                            "source": str(error.get("source") or "local_ip2asn"),
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "Local IP-to-ASN lookup failed")[:240],
                        })
                ip_id_by_value = {str(row["value"]): int(row["id"]) for row in local_ip_rows}
                for item in result:
                    ip_value = str(item.get("asset_value") or "")
                    ip_id = ip_id_by_value.get(ip_value)
                    value_payload = item.get("value")
                    if ip_id is None or not isinstance(value_payload, dict):
                        continue
                    if _observe(
                        conn, ip_id, "intel", "local_ip2asn",
                        value_payload, allow_empty=True,
                    ):
                        total_stats["obs_new"] += 1
                    _expand_ip_intelligence_graph(
                        conn, org_id, ip_id, "local_ip2asn", value_payload, total_stats
                    )
                total_stats["local_ip2asn_checked"] = len(local_ip_rows)
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "local_ip2asn", "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Local IP-to-ASN lookup failed")

    # Local RIR allocation data provides registry/country/status evidence
    # for every public inventory IP without per-address network requests.
    if real_sources and _source_enabled(enabled_sources, "local_rir_stats"):
        rir_ip_rows = _inventory_asset_rows(conn, org_id, "ip", asset_ids)
        if not rir_ip_rows:
            total_stats.setdefault("source_skipped", []).append("local_rir_stats")
        else:
            source_asset_ids["local_rir_stats"] = sorted(int(row["id"]) for row in rir_ip_rows)
            try:
                rir_result = collectors.local_rir_stats_mappings(
                    [row["value"] for row in rir_ip_rows]
                )
                for error in getattr(rir_result, "source_errors", []) or []:
                    if isinstance(error, dict):
                        total_stats["source_errors"].append({
                            "source": str(error.get("source") or "local_rir_stats"),
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "Local RIR lookup failed")[:240],
                        })
                ip_id_by_value = {str(row["value"]): int(row["id"]) for row in rir_ip_rows}
                for item in rir_result:
                    ip_value = str(item.get("asset_value") or "")
                    ip_id = ip_id_by_value.get(ip_value)
                    payload = item.get("value")
                    if ip_id is None or not isinstance(payload, dict):
                        continue
                    if _observe(
                        conn, ip_id, "rir_stats", "allocation", payload,
                        allow_empty=True,
                    ):
                        total_stats["obs_new"] += 1
                total_stats["local_rir_stats_checked"] = len(rir_ip_rows)
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "local_rir_stats", "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Local RIR allocation lookup failed")

    # Local DB-IP City Lite enrichment adds approximate country/region/city
    # and coordinates without sending inventory IPs to a geolocation API.
    if real_sources and _source_enabled(enabled_sources, "local_geoip"):
        geo_ip_rows = _inventory_asset_rows(conn, org_id, "ip", asset_ids)
        if not geo_ip_rows:
            total_stats.setdefault("source_skipped", []).append("local_geoip")
        else:
            source_asset_ids["local_geoip"] = sorted(int(row["id"]) for row in geo_ip_rows)
            try:
                geo_result = collectors.local_geoip_mappings(
                    [row["value"] for row in geo_ip_rows]
                )
                for error in getattr(geo_result, "source_errors", []) or []:
                    if isinstance(error, dict):
                        total_stats["source_errors"].append({
                            "source": str(error.get("source") or "local_geoip"),
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "Local GeoIP lookup failed")[:240],
                        })
                ip_id_by_value = {str(row["value"]): int(row["id"]) for row in geo_ip_rows}
                for item in geo_result:
                    ip_value = str(item.get("asset_value") or "")
                    ip_id = ip_id_by_value.get(ip_value)
                    payload = item.get("value")
                    if ip_id is None or not isinstance(payload, dict):
                        continue
                    if _observe(
                        conn, ip_id, "geoip", "geolocation", payload,
                        allow_empty=True,
                    ):
                        total_stats["obs_new"] += 1
                total_stats["local_geoip_checked"] = len(geo_ip_rows)
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "local_geoip", "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Local GeoIP lookup failed")

    # Optional NVD enrichment is a separate passive source. It consumes only
    # CPE hints already stored by the public IP-intelligence collector; it
    # never scans hosts or promotes a CVE match to a confirmed finding.
    if real_sources and _source_enabled(enabled_sources, "nvd"):
        cpe_rows = _inventory_asset_rows(
            conn, org_id, "cpe_hint", asset_ids
        )
        if not cpe_rows:
            total_stats.setdefault("source_skipped", []).append("nvd")
        else:
            total_stats["nvd_checked"] = 0
            total_stats["nvd_cached"] = 0
            for cpe_row in cpe_rows:
                cached = conn.execute(
                    """SELECT id,last_confirmed FROM observation
                       WHERE asset_id=? AND source='nvd' AND key='cves'
                       ORDER BY id DESC LIMIT 1""",
                    (cpe_row["id"],),
                ).fetchone()
                now = time.time()
                if (
                    cached is not None
                    and cached["last_confirmed"] is not None
                    and now - float(cached["last_confirmed"]) < 86400
                ):
                    total_stats["nvd_cached"] += 1
                    continue

                source_asset_ids.setdefault("nvd", []).append(int(cpe_row["id"]))
                try:
                    result = collectors.cpe_vulnerabilities(cpe_row["value"])
                    for error in getattr(result, "source_errors", []) or []:
                        if not isinstance(error, dict):
                            continue
                        total_stats["source_errors"].append({
                            "source": str(error.get("source") or "nvd"),
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "NVD lookup failed")[:240],
                            "asset": cpe_row["value"],
                        })

                    for item in result:
                        key = str(item.get("key") or "cves")
                        if _observe(
                            conn, cpe_row["id"], "nvd", key, item.get("value"),
                            allow_empty=True,
                        ):
                            total_stats["obs_new"] += 1

                        if key != "cves":
                            continue
                        observation = conn.execute(
                            """SELECT id FROM observation
                               WHERE asset_id=? AND source='nvd' AND key='cves'
                               ORDER BY id DESC LIMIT 1""",
                            (cpe_row["id"],),
                        ).fetchone()
                        if not observation:
                            continue
                        evidence_id = int(observation["id"])
                        payload = item.get("value")
                        if not isinstance(payload, dict):
                            continue
                        for vulnerability in (payload.get("items") or []):
                            if not isinstance(vulnerability, dict):
                                continue
                            cve_id_value = str(vulnerability.get("id") or "").strip().upper()
                            if not _CVE_HINT_RE.fullmatch(cve_id_value):
                                continue
                            cve_asset_id, created = _insert_asset(
                                conn, org_id, "cve_hint", cve_id_value,
                                scope="THIRD_PARTY",
                            )
                            if created:
                                total_stats["assets_new"] += 1
                            store.edge(
                                conn, cpe_row["id"], cve_asset_id, "nvd_cve_match",
                                confidence=0.7, obs_ids=[evidence_id],
                            )
                    total_stats["nvd_checked"] += 1
                except Exception as e:
                    total_stats["source_errors"].append({
                        "source": "nvd",
                        "error": type(e).__name__,
                        "message": str(e)[:240],
                        "asset": cpe_row["value"],
                    })
                    logger.exception("NVD CPE enrichment failed for %s", cpe_row["value"])

    # Public CVE intelligence is attached only to pre-existing CVE hints.
    # EPSS is a prioritization probability, not proof of exploitability.
    if real_sources and _source_enabled(enabled_sources, "vuln_intel"):
        cve_rows = []
        for kind in ("cve_hint", "cve"):
            cve_rows.extend(_inventory_asset_rows(conn, org_id, kind, asset_ids))
        cve_rows.sort(key=lambda row: int(row["id"]))
        due_rows = []
        for cve_row in cve_rows:
            cached = conn.execute(
                """SELECT last_confirmed FROM observation
                   WHERE asset_id=? AND source='vuln_intel' AND key='enrichment'
                   ORDER BY id DESC LIMIT 1""",
                (cve_row["id"],),
            ).fetchone()
            if cached is None or cached["last_confirmed"] is None or time.time() - float(cached["last_confirmed"]) >= 86400:
                due_rows.append(cve_row)
            else:
                total_stats["vuln_intel_cached"] = total_stats.get("vuln_intel_cached", 0) + 1
        if not cve_rows:
            total_stats.setdefault("source_skipped", []).append("vuln_intel")
        elif due_rows:
            source_asset_ids["vuln_intel"] = sorted(int(row["id"]) for row in due_rows)
            try:
                result = collectors.vulnerability_enrichment([row["value"] for row in due_rows])
                for error in getattr(result, "source_errors", []) or []:
                    if isinstance(error, dict):
                        total_stats["source_errors"].append({
                            "source": str(error.get("source") or "vuln_intel"),
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "vulnerability lookup failed")[:240],
                            "asset": error.get("cve"),
                        })
                id_by_cve = {str(row["value"]).upper(): int(row["id"]) for row in due_rows}
                for item in result:
                    cve_value = str(item.get("asset_value") or "").upper()
                    target_id = id_by_cve.get(cve_value)
                    if target_id is None:
                        continue
                    if _observe(conn, target_id, "vuln_intel", "enrichment", item.get("value"), allow_empty=True):
                        total_stats["obs_new"] += 1
                    total_stats["vuln_intel_checked"] = total_stats.get("vuln_intel_checked", 0) + 1
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "vuln_intel", "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Public CVE enrichment failed")

    # Local OSV snapshot checks run only when package inventory is present.
    # Values must be package URLs (pkg:...) or recognized package identifiers.
    if real_sources and _source_enabled(enabled_sources, "osv_packages"):
        package_rows = _inventory_asset_rows(
            conn, org_id, "package", asset_ids
        )
        due_packages = []
        for package_row in package_rows:
            cached = conn.execute(
                """SELECT last_confirmed FROM observation
                   WHERE asset_id=? AND source='osv' AND key='package_vulnerabilities'
                   ORDER BY id DESC LIMIT 1""",
                (package_row["id"],),
            ).fetchone()
            if (
                cached is None or cached["last_confirmed"] is None
                or time.time() - float(cached["last_confirmed"]) >= 86400
            ):
                due_packages.append(package_row)
            else:
                total_stats["osv_cached"] = total_stats.get("osv_cached", 0) + 1
        if not package_rows:
            total_stats.setdefault("source_skipped", []).append("osv_packages")
        elif due_packages:
            source_asset_ids["osv_packages"] = sorted(int(row["id"]) for row in due_packages)
            try:
                result = collectors.osv_package_vulnerabilities(
                    [row["value"] for row in due_packages]
                )
                for error in getattr(result, "source_errors", []) or []:
                    if isinstance(error, dict):
                        total_stats["source_errors"].append({
                            "source": str(error.get("source") or "osv"),
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "OSV lookup failed")[:240],
                        })
                package_id_by_value = {str(row["value"]): int(row["id"]) for row in due_packages}
                for item in result:
                    package_value = str(item.get("asset_value") or "")
                    package_id = package_id_by_value.get(package_value)
                    payload = item.get("value")
                    if package_id is None or not isinstance(payload, dict):
                        continue
                    if _observe(
                        conn, package_id, "osv", "package_vulnerabilities",
                        payload, allow_empty=True,
                    ):
                        total_stats["obs_new"] += 1
                    evidence = conn.execute(
                        """SELECT id FROM observation
                           WHERE asset_id=? AND source='osv' AND key='package_vulnerabilities'
                           ORDER BY id DESC LIMIT 1""",
                        (package_id,),
                    ).fetchone()
                    evidence_ids = [int(evidence["id"])] if evidence else []
                    for vulnerability in (payload.get("vulnerabilities") or []):
                        if not isinstance(vulnerability, dict):
                            continue
                        aliases = [
                            str(alias).upper()
                            for alias in (vulnerability.get("aliases") or [])
                            if _CVE_HINT_RE.fullmatch(str(alias).upper())
                        ]
                        for cve_id_value in aliases:
                            cve_asset_id, created = _insert_asset(
                                conn, org_id, "cve_hint", cve_id_value,
                                scope="THIRD_PARTY",
                            )
                            if created:
                                total_stats["assets_new"] += 1
                            store.edge(
                                conn, package_id, cve_asset_id,
                                "osv_package_vulnerability", confidence=0.8,
                                obs_ids=evidence_ids,
                            )
                total_stats["osv_checked"] = len(due_packages)
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "osv", "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Local OSV package vulnerability check failed")

    # No-key IP reputation feeds are matched locally against the inventory.
    # Listed addresses are never contacted and matches remain intelligence hints.
    if real_sources and _source_enabled(enabled_sources, "public_feeds"):
        ip_rows = _inventory_asset_rows(conn, org_id, "ip", asset_ids)
        if not ip_rows:
            total_stats.setdefault("source_skipped", []).append("public_feeds")
        else:
            source_asset_ids["public_feeds"] = sorted(int(row["id"]) for row in ip_rows)
            feed_id, feed_created = _insert_asset(
                conn, org_id, "intel_feed", "public-ip-reputation", scope="THIRD_PARTY"
            )
            if feed_created:
                total_stats["assets_new"] += 1
            try:
                result = collectors.public_feed_matches(
                    [row["value"] for row in ip_rows],
                    cache_dir=config.DATA_DIR / "public_feeds",
                )
                for error in getattr(result, "source_errors", []) or []:
                    if isinstance(error, dict):
                        total_stats["source_errors"].append({
                            "source": str(error.get("source") or "public_feeds"),
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "public feed failed")[:240],
                        })
                for item in result:
                    report = item.get("value")
                    if not isinstance(report, dict):
                        continue
                    # Cache age/status changes on every poll; store only stable
                    # feed metadata plus matches so unchanged runs are idempotent.
                    stable_report = {
                        "matches": report.get("matches") or [],
                        "feeds": [
                            {
                                "source": feed.get("source"),
                                "name": feed.get("name"),
                                "entries": feed.get("entries"),
                                "attribution": feed.get("attribution"),
                            }
                            for feed in (report.get("feeds") or [])
                            if isinstance(feed, dict)
                        ],
                    }
                    if _observe(conn, feed_id, "public_feeds", "feed_report", stable_report, allow_empty=True):
                        total_stats["obs_new"] += 1
                    ip_id_by_value = {str(row["value"]): int(row["id"]) for row in ip_rows}
                    for match in (report.get("matches") or []):
                        if not isinstance(match, dict):
                            continue
                        target_id = ip_id_by_value.get(str(match.get("ip") or ""))
                        source_key = str(match.get("source") or "unknown")[:80]
                        if target_id is None:
                            continue
                        if _observe(conn, target_id, "public_feeds", source_key, match, allow_empty=True):
                            total_stats["obs_new"] += 1
                        evidence = conn.execute(
                            """SELECT id FROM observation WHERE asset_id=?
                               AND source='public_feeds' AND key=?
                               ORDER BY id DESC LIMIT 1""",
                            (target_id, source_key),
                        ).fetchone()
                        store.edge(
                            conn, target_id, feed_id, "listed_in_public_feed",
                            confidence=0.7,
                            obs_ids=[int(evidence["id"])] if evidence else [],
                        )
                    total_stats["public_feed_matches"] = len(report.get("matches") or [])
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "public_feeds", "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Public IOC feed correlation failed")

    # Public government advisories: CISA KEV + CISA alerts + NSA public
    # advisory catalogue. This is global source intelligence, not a target scan.
    if real_sources and _source_enabled(enabled_sources, "gov_advisories"):
        feed_id, feed_created = _insert_asset(
            conn, org_id, "intel_feed", "government-advisories", scope="THIRD_PARTY"
        )
        if feed_created:
            total_stats["assets_new"] += 1
        previous = conn.execute(
            """SELECT id,last_confirmed FROM observation
               WHERE asset_id=? AND source='gov_advisories' AND key='public_advisories'
               ORDER BY id DESC LIMIT 1""",
            (feed_id,),
        ).fetchone()
        now = time.time()
        if previous is None or previous["last_confirmed"] is None or now - float(previous["last_confirmed"]) >= 12 * 3600:
            try:
                result = collectors.public_government_advisories()
                for error in getattr(result, "source_errors", []) or []:
                    total_stats["source_errors"].append({
                        "source": str(error.get("source") or "gov_advisories"),
                        "error": str(error.get("error") or "SourceError"),
                        "message": str(error.get("message") or "public advisory source failed")[:240],
                    })
                for item in result:
                    key = str(item.get("key") or "public_advisories")
                    payload = item.get("value")
                    if not isinstance(payload, dict):
                        continue
                    if _observe(conn, feed_id, "gov_advisories", key, payload, allow_empty=True):
                        total_stats["obs_new"] += 1
                    evidence = conn.execute(
                        """SELECT id FROM observation WHERE asset_id=?
                           AND source='gov_advisories' AND key=?
                           ORDER BY id DESC LIMIT 1""",
                        (feed_id, key),
                    ).fetchone()
                    evidence_ids = [int(evidence["id"])] if evidence else []
                    for record in (payload.get("kev") or []):
                        if not isinstance(record, dict):
                            continue
                        cve_value = str(record.get("cve") or "").upper()
                        if not _CVE_HINT_RE.fullmatch(cve_value):
                            continue
                        cve_asset_id, created = _insert_asset(
                            conn, org_id, "cve_hint", cve_value, scope="THIRD_PARTY"
                        )
                        if created:
                            total_stats["assets_new"] += 1
                        store.edge(
                            conn, feed_id, cve_asset_id, "cisa_kev_listed",
                            confidence=0.95, obs_ids=evidence_ids,
                        )
                    for record in (payload.get("advisories") or []):
                        if not isinstance(record, dict):
                            continue
                        advisory_url = str(record.get("url") or "").strip()
                        parsed_url = urllib.parse.urlparse(advisory_url)
                        if parsed_url.scheme != "https" or not parsed_url.hostname:
                            continue
                        advisory_id, created = _insert_asset(
                            conn, org_id, "advisory", advisory_url, scope="THIRD_PARTY"
                        )
                        if created:
                            total_stats["assets_new"] += 1
                        store.edge(
                            conn, feed_id, advisory_id, "publishes_advisory",
                            confidence=0.9, obs_ids=evidence_ids,
                        )
                    for record in (payload.get("cia_documents") or []):
                        if not isinstance(record, dict):
                            continue
                        document_url = str(record.get("url") or "").strip()
                        parsed_url = urllib.parse.urlparse(document_url)
                        if parsed_url.scheme != "https" or parsed_url.hostname != "www.cia.gov":
                            continue
                        document_id, created = _insert_asset(
                            conn, org_id, "public_document", document_url, scope="THIRD_PARTY"
                        )
                        if created:
                            total_stats["assets_new"] += 1
                        store.edge(
                            conn, feed_id, document_id, "cia_foia_document",
                            confidence=0.9, obs_ids=evidence_ids,
                        )
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "gov_advisories",
                    "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Public government advisory collection failed")

    # Reverse DNS is passive metadata enrichment. Only globally routable
    # IPs are sent to public resolvers; private, loopback, link-local,
    # documentation and other special-purpose ranges are excluded.
    if real_sources and _source_enabled(enabled_sources, "dns"):
        if asset_ids is None:
            ptr_rows = conn.execute(
                """SELECT id,value FROM asset
                   WHERE org_id=? AND kind='ip'
                     AND UPPER(COALESCE(scope,'CANDIDATE')) <> 'OUT_OF_SCOPE'
                   ORDER BY id""",
                (org_id,),
            ).fetchall()
        elif selected_asset_ids:
            placeholders = ",".join("?" for _ in selected_asset_ids)
            ptr_rows = conn.execute(
                f"""SELECT DISTINCT ip.id,ip.value FROM asset ip
                    WHERE ip.org_id=? AND ip.kind='ip'
                      AND UPPER(COALESCE(ip.scope,'CANDIDATE')) <> 'OUT_OF_SCOPE'
                      AND (
                          ip.id IN ({placeholders})
                          OR ip.id IN (
                              SELECT e.dst FROM edge e
                              WHERE e.src IN ({placeholders}) AND e.rel='resolves_to'
                          )
                      )
                    ORDER BY ip.id""",
                [org_id, *selected_asset_ids, *selected_asset_ids],
            ).fetchall()
        else:
            ptr_rows = []
        ptr_checked_asset_ids = []
        for ip_row in ptr_rows:
            try:
                address = ipaddress.ip_address(str(ip_row["value"]))
            except ValueError:
                continue
            if not address.is_global:
                continue
            ptr_checked_asset_ids.append(int(ip_row["id"]))
            try:
                response = cached_dns(
                    address.reverse_pointer,
                    "PTR",
                    tuple(getattr(config, "DNS_RESOLVERS", ())),
                )
                resolver_errors = response.get("errors", {}) if isinstance(response, dict) else {}
                for resolver_name, error in (resolver_errors or {}).items():
                    error_name = str(error).lower()
                    if error_name in {"no_answer", "nxdomain"}:
                        continue
                    total_stats["source_errors"].append({
                        "source": "dns",
                        "error": error_name,
                        "message": f"PTR {address} via {resolver_name}: {error_name}",
                        "asset": str(address),
                    })

                hostnames = sorted({
                    hostname
                    for value in (response.get("values", []) if isinstance(response, dict) else [])
                    if (hostname := _normalize_intel_hostname(value))
                })
                if not hostnames:
                    continue
                if _observe(conn, ip_row["id"], "dns", "dns_PTR", hostnames):
                    total_stats["obs_new"] += 1
                observation = conn.execute(
                    """SELECT id FROM observation
                       WHERE asset_id=? AND source='dns' AND key='dns_PTR'
                       ORDER BY id DESC LIMIT 1""",
                    (ip_row["id"],),
                ).fetchone()
                evidence_ids = [int(observation["id"])] if observation else []
                for hostname in hostnames:
                    hostname_id, created = _insert_asset(
                        conn, org_id, "domain", hostname, scope="THIRD_PARTY"
                    )
                    if created:
                        total_stats["assets_new"] += 1
                    store.edge(
                        conn, ip_row["id"], hostname_id, "reverse_resolves_to",
                        confidence=0.75, obs_ids=evidence_ids,
                    )
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "dns",
                    "error": type(exc).__name__,
                    "message": str(exc)[:240],
                    "asset": str(address),
                })
                logger.exception("Reverse DNS failed for %s", address)
        if ptr_checked_asset_ids:
            source_asset_ids["dns_ptr"] = sorted(set(ptr_checked_asset_ids))

    # SSLBL is a passive correlation step over TLS certificate evidence
    # collected by an earlier/current operator-selected http_tls probe. It
    # never opens a connection to target hosts; the only network fetch is the
    # public certificate SHA-1 blacklist (cached for ten minutes).
    if real_sources and _source_enabled(enabled_sources, "sslbl_cert"):
        scoped_domain_rows = _inventory_asset_rows(
            conn, org_id, "domain", asset_ids
        )
        scoped_domain_ids = sorted(int(row["id"]) for row in scoped_domain_rows)
        if scoped_domain_ids:
            placeholders = ",".join("?" for _ in scoped_domain_ids)
            tls_rows = conn.execute(
                f"""SELECT a.id AS asset_id,a.value AS asset_value,
                           o.id AS observation_id,o.value
                    FROM observation o
                    JOIN asset a ON a.id=o.asset_id
                    WHERE a.org_id=? AND a.kind='domain'
                      AND a.id IN ({placeholders})
                      AND o.source='web' AND o.key='tls'
                    ORDER BY o.id DESC""",
                [org_id, *scoped_domain_ids],
            ).fetchall()
        else:
            tls_rows = []
        latest_by_asset = {}
        for row in tls_rows:
            asset_key = int(row["asset_id"])
            if asset_key in latest_by_asset:
                continue
            try:
                tls_payload = json.loads(row["value"] or "{}")
            except (TypeError, json.JSONDecodeError):
                continue
            fingerprint = str(
                tls_payload.get("sha1_fingerprint") or ""
            ).strip().lower()
            if re.fullmatch(r"[a-f0-9]{40}", fingerprint):
                latest_by_asset[asset_key] = {
                    "asset_id": asset_key,
                    "asset_value": str(row["asset_value"]),
                    "observation_id": int(row["observation_id"]),
                    "fingerprint": fingerprint,
                }

        if not latest_by_asset:
            total_stats["sslbl_cert_skipped"] = "no stored TLS certificate fingerprints"
        else:
            source_asset_ids["sslbl_cert"] = sorted(latest_by_asset)
            feed_id, feed_created = _insert_asset(
                conn, org_id, "intel_feed", "sslbl-certificate-sha1",
                scope="THIRD_PARTY",
            )
            if feed_created:
                total_stats["assets_new"] += 1
            try:
                cached_feed = conn.execute(
                    """SELECT value,last_confirmed FROM observation
                       WHERE asset_id=? AND source="sslbl_cert" AND key="feed_report"
                       ORDER BY id DESC LIMIT 1""",
                    (feed_id,),
                ).fetchone()
                report = None
                if (
                    cached_feed is not None
                    and cached_feed["last_confirmed"] is not None
                    and time.time() - float(cached_feed["last_confirmed"]) < 10 * 60
                ):
                    try:
                        cached_payload = json.loads(cached_feed["value"] or "{}")
                        if isinstance(cached_payload, dict) and isinstance(cached_payload.get("matches"), list):
                            report = cached_payload
                            total_stats["sslbl_cert_cached"] = total_stats.get("sslbl_cert_cached", 0) + 1
                    except (TypeError, json.JSONDecodeError):
                        report = None

                if report is None:
                    matches = collectors.sslbl_certificate_matches(
                        [item["fingerprint"] for item in latest_by_asset.values()],
                        cache_dir=config.DATA_DIR / "public_feeds",
                    )
                    for error in getattr(matches, "source_errors", []) or []:
                        if isinstance(error, dict):
                            total_stats["source_errors"].append({
                                "source": str(error.get("source") or "sslbl_cert"),
                                "error": str(error.get("error") or "SourceError"),
                                "message": str(error.get("message") or "SSLBL certificate feed failed")[:240],
                            })
                    report = {}
                    for item in matches:
                        value = item.get("value")
                        if isinstance(value, dict):
                            report = value
                            break
                    if not report:
                        report = {"matches": [], "feed": None}
                    feed_status = report.get("feed") or {}
                    stable_report = {
                        "matches": report.get("matches") or [],
                        "feed": {
                            "source": feed_status.get("source") or "sslbl_certificate_sha1",
                            "name": feed_status.get("name") or "abuse.ch SSLBL certificate blacklist",
                            "entries": feed_status.get("entries"),
                            "attribution": feed_status.get("attribution") or "abuse.ch SSLBL",
                        },
                    }
                    if _observe(
                        conn, feed_id, "sslbl_cert", "feed_report",
                        stable_report, allow_empty=True,
                    ):
                        total_stats["obs_new"] += 1

                
                match_by_fingerprint = {
                    str(match.get("sha1_fingerprint") or "").lower(): match
                    for match in (report.get("matches") or [])
                    if isinstance(match, dict)
                    and re.fullmatch(
                        r"[a-f0-9]{40}",
                        str(match.get("sha1_fingerprint") or "").lower(),
                    )
                }
                total_stats["sslbl_cert_checked"] = len(latest_by_asset)
                total_stats["sslbl_cert_matches"] = len(match_by_fingerprint)
                for evidence in latest_by_asset.values():
                    match = match_by_fingerprint.get(evidence["fingerprint"])
                    if not match:
                        continue
                    certificate_id, created = _insert_asset(
                        conn, org_id, "certificate_sha1", evidence["fingerprint"],
                        scope="THIRD_PARTY",
                    )
                    if created:
                        total_stats["assets_new"] += 1
                    store.edge(
                        conn, evidence["asset_id"], certificate_id,
                        "presents_tls_certificate", confidence=0.95,
                        obs_ids=[evidence["observation_id"]],
                    )
                    if _observe(
                        conn, certificate_id, "sslbl_cert", "blacklist_entry",
                        match, allow_empty=True,
                    ):
                        total_stats["obs_new"] += 1
                    match_observation = conn.execute(
                        """SELECT id FROM observation WHERE asset_id=?
                           AND source='sslbl_cert' AND key='blacklist_entry'
                           ORDER BY id DESC LIMIT 1""",
                        (certificate_id,),
                    ).fetchone()
                    match_evidence_ids = (
                        [int(match_observation["id"])] if match_observation else []
                    )
                    store.edge(
                        conn, certificate_id, feed_id,
                        "listed_in_sslbl_certificate_blacklist",
                        confidence=0.95, obs_ids=match_evidence_ids,
                    )
                    store.edge(
                        conn, evidence["asset_id"], feed_id,
                        "presents_sslbl_listed_certificate",
                        confidence=0.95,
                        obs_ids=[evidence["observation_id"]] + match_evidence_ids,
                    )
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "sslbl_cert", "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("SSLBL certificate correlation failed")

    if allow_active and _source_enabled(enabled_sources, "service_probe"):
        service_stats = _run_service_monitoring(
            conn, int(org_id), asset_ids, run_id=run_id
        )
        total_stats["obs_new"] += service_stats.get("obs_new", 0)
        total_stats["assets_new"] += service_stats.get("assets_new", 0)
        total_stats["services_checked"] = service_stats["services_checked"]
        total_stats["certificates_checked"] = service_stats["certificates_checked"]
        total_stats["source_errors"].extend(service_stats.get("source_errors", []))

    # Exact passive domain scopes actually traversed by this runner invocation.
    # The downstream ledger records execution only; it deliberately does not
    # certify dataset completeness or authoritative absence for these adapters.
    if _source_enabled(enabled_sources, "dns") and evaluated_domain_asset_ids:
        source_asset_ids["dns"] = sorted(set(evaluated_domain_asset_ids))
        source_asset_ids["dns_A_authority"] = sorted(set(evaluated_domain_asset_ids))
    if _source_enabled(enabled_sources, "crt.sh") and evaluated_domain_asset_ids:
        source_asset_ids["crt.sh"] = sorted(set(evaluated_domain_asset_ids))
    total_stats["source_asset_ids"] = source_asset_ids
    total_stats["source_asset_results"] = source_asset_results
    return total_stats


def probe_org(
    conn: sqlite3.Connection,
    org_name: str,
    ct_fn: Callable | None = None,
    dns_fn: Callable | None = None,
    ip_fn: Callable | None = None,
    dom_fn: Callable | None = None,
    email_fn: Callable | None = None,
    web_fn: Callable | None = None,
    crawler_fn: Callable | None = None,
    brute: bool = False,
    wb: bool = False,
    limit: int | None = None,
    log: Callable | None = None,
    real_sources: bool = False,
    enabled_sources: set[str] | None = None,
    asset_ids: list[int] | None = None,
    run_id: int | None = None,
):
    """Run passive collectors across inventory and active collectors only for VERIFIED assets.

    Scope is checked at each target immediately before active work. Candidate,
    third-party and excluded assets remain available for passive enrichment.
    """
    return run_org(
        conn,
        org_name,
        ct_fn=ct_fn,
        dns_fn=dns_fn,
        ip_fn=ip_fn,
        dom_fn=dom_fn,
        email_fn=email_fn,
        web_fn=web_fn,
        crawler_fn=crawler_fn,
        brute=brute,
        wb=wb,
        limit=limit,
        log=log,
        allow_active=True,
        real_sources=real_sources,
        enabled_sources=enabled_sources,
        asset_ids=asset_ids,
        run_id=run_id,
    )
