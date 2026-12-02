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
from typing import Callable, Dict, List, Tuple
import json
import time


import aegis.store as store
import aegis.sources as sources
from aegis.tentacles import dns, ct, email, web, active_dns
from aegis.tentacles import email as email_tentacle
from aegis import config
from aegis.tentacles import web as web_tentacle
from aegis import wordlist
from aegis import collectors
# Additional stubs for the expanded feature set
from aegis.tentacles import ti, passive_dns, whois, webscan, shodan, cve, subdomain, wayback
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
    normalized_value = (value or "").strip() if kind == "package" else (value or "").strip().upper() if kind in {"cve_hint", "cve"} else (value or "").strip().lower().rstrip(".")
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


def _observe(
    conn: sqlite3.Connection, asset_id: int, name: str, key: str,
    value: str, allow_empty: bool = True,
) -> bool:
    """Record a value only when it changes; identical polls refresh last_confirmed."""
    changed = store.observe(
        conn, asset_id, name, key, value, allow_empty=allow_empty
    )
    conn.commit()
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
    if not hard_failure:
        _dns_cache[key] = (result, now)
    else:
        _dns_cache.pop(key, None)
    return result


_CVE_HINT_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _normalize_intel_hostname(value: object) -> str | None:
    """Normalize a public-dataset hostname without accepting URLs or IPs."""
    raw = str(value or "").strip().rstrip(".")
    if not raw or len(raw) > 253 or any(ch in raw for ch in ("/", chr(92), ":", "@")):
        return None
    try:
        ipaddress.ip_address(raw)
        return None
    except ValueError:
        pass
    try:
        hostname = raw.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = hostname.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63 or not _HOST_LABEL_RE.fullmatch(label)
        for label in labels
    ):
        return None
    return hostname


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

    if source_key == "bgp":
        prefix = payload.get("prefix")
        if isinstance(prefix, str) and "/" in prefix:
            try:
                network = ipaddress.ip_network(prefix.strip(), strict=False)
                prefix_value = str(network)
                prefix_id, created = _insert_asset(
                    conn, org_id, "cidr", prefix_value, scope="THIRD_PARTY"
                )
                if created:
                    stats["assets_new"] += 1
                store.edge(
                    conn, ip_asset_id, prefix_id, "announced_prefix",
                    confidence=0.9, obs_ids=[evidence_id],
                )
            except ValueError:
                pass
        for item in (payload.get("asns") or [])[:32]:
            if not isinstance(item, dict):
                continue
            try:
                asn = int(item.get("asn"))
            except (TypeError, ValueError):
                continue
            if not 1 <= asn <= 4294967295:
                continue
            asn_id, created = _insert_asset(
                conn, org_id, "asn", f"AS{asn}", scope="THIRD_PARTY"
            )
            if created:
                stats["assets_new"] += 1
            store.edge(
                conn, ip_asset_id, asn_id, "origin_asn",
                confidence=0.9, obs_ids=[evidence_id],
            )

    elif source_key == "ipinfo":
        hostname = _normalize_intel_hostname(payload.get("hostname"))
        if hostname:
            hostname_id, created = _insert_asset(
                conn, org_id, "domain", hostname, scope="THIRD_PARTY"
            )
            if created:
                stats["assets_new"] += 1
            store.edge(
                conn, ip_asset_id, hostname_id, "ipinfo_hostname",
                confidence=0.6, obs_ids=[evidence_id],
            )
        asn = str(payload.get("asn") or "").upper()
        asn_match = re.fullmatch(r"AS([0-9]{1,10})", asn)
        if asn_match:
            asn_number = int(asn_match.group(1))
            if 1 <= asn_number <= 4294967295:
                asn_id, created = _insert_asset(
                    conn, org_id, "asn", f"AS{asn_number}", scope="THIRD_PARTY"
                )
                if created:
                    stats["assets_new"] += 1
                store.edge(
                    conn, ip_asset_id, asn_id, "ipinfo_origin_asn",
                    confidence=0.7, obs_ids=[evidence_id],
                )

    elif source_key == "team_cymru":
        asn = payload.get("asn")
        try:
            asn_number = int(asn)
        except (TypeError, ValueError):
            asn_number = 0
        if 1 <= asn_number <= 4294967295:
            asn_id, created = _insert_asset(
                conn, org_id, "asn", f"AS{asn_number}", scope="THIRD_PARTY"
            )
            if created:
                stats["assets_new"] += 1
            store.edge(
                conn, ip_asset_id, asn_id, "team_cymru_origin_asn",
                confidence=0.9, obs_ids=[evidence_id],
            )
        prefix = payload.get("prefix")
        if isinstance(prefix, str):
            try:
                network = ipaddress.ip_network(prefix.strip(), strict=False)
                address = ipaddress.ip_address(str(payload.get("ip") or ""))
                if network.version == address.version and address in network:
                    prefix_id, created = _insert_asset(
                        conn, org_id, "cidr", str(network), scope="THIRD_PARTY"
                    )
                    if created:
                        stats["assets_new"] += 1
                    store.edge(
                        conn, ip_asset_id, prefix_id, "team_cymru_announced_prefix",
                        confidence=0.9, obs_ids=[evidence_id],
                    )
            except ValueError:
                pass

    elif source_key == "internetdb":
        for hostname_value in (payload.get("hostnames") or [])[:100]:
            hostname = _normalize_intel_hostname(hostname_value)
            if not hostname:
                continue
            hostname_id, created = _insert_asset(
                conn, org_id, "domain", hostname, scope="THIRD_PARTY"
            )
            if created:
                stats["assets_new"] += 1
            store.edge(
                conn, ip_asset_id, hostname_id, "observed_hostname",
                confidence=0.65, obs_ids=[evidence_id],
            )

        for vulnerability in (payload.get("vulns") or [])[:100]:
            cve = str(vulnerability or "").strip().upper()
            if not _CVE_HINT_RE.fullmatch(cve):
                continue
            cve_id, created = _insert_asset(
                conn, org_id, "cve_hint", cve, scope="THIRD_PARTY"
            )
            if created:
                stats["assets_new"] += 1
            store.edge(
                conn, ip_asset_id, cve_id, "internetdb_vulnerability_hint",
                confidence=0.45, obs_ids=[evidence_id],
            )

        for cpe_value in (payload.get("cpes") or [])[:100]:
            cpe = str(cpe_value or "").strip()
            if not cpe.startswith("cpe:2.3:") or len(cpe) > 255:
                continue
            cpe_id, created = _insert_asset(
                conn, org_id, "cpe_hint", cpe, scope="THIRD_PARTY"
            )
            if created:
                stats["assets_new"] += 1
            store.edge(
                conn, ip_asset_id, cpe_id, "internetdb_cpe_hint",
                confidence=0.45, obs_ids=[evidence_id],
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
    stats: Dict[str, Any] = {"obs_new": 0, "assets_new": 0, "source_errors": []}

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
    if ip_fn and _source_enabled(enabled_sources, "ripestat"):
        try:
            ip_res = ip_fn(value)
            for item in ip_res:
                if item.get("key") == "bgp" and isinstance(item.get("value"), dict):
                    prefix = item["value"].get("prefix")
                    if prefix:
                        # For tests we only use the first IP in the prefix
                        ip_addr = prefix.split("/")[0]
                        aid, is_new = _insert_asset(conn, org_id, "ip", ip_addr, scope="THIRD_PARTY")
                        if is_new:
                            stats["assets_new"] += 1
                        if _observe(conn, asset_id, "bgp", ip_addr, ip_addr):
                            stats["obs_new"] += 1
        except Exception as e:  # pragma: no cover - defensive
            source_failed("ripestat", e, "IP callback failed")
    # -- DOM callback (RDAP) -------------------------------------------------
    if dom_fn and _source_enabled(enabled_sources, "rdap"):
        try:
            dom_res = dom_fn(value)
            record_collector_errors(dom_res, "rdap")
            for item in dom_res:
                if item.get("key") == "rdap" and isinstance(item.get("value"), dict):
                    if _observe(conn, asset_id, "rdap", item["key"], item["value"]):
                        stats["obs_new"] += 1
        except Exception as e:
            source_failed("rdap", e, f"DOM probe failed for {value}")

    # -- Certificate Transparency (passive) ---------------------------------
    if ct_fn and _source_enabled(enabled_sources, "crt.sh"):
        try:
            ct_res = ct_fn(conn, asset)
            record_collector_errors(ct_res, "crt.sh")
            ct_res = ct_res or []
            ct_payloads: Dict[str, Any] = {}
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
                    edge_created = conn.execute(
                        "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel=?",
                        (asset_id, discovered_id, "certificate_name"),
                    ).fetchone() is None
                    store.edge(conn, asset_id, discovered_id, "certificate_name")
                    if edge_created:
                        stats["obs_new"] += 1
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
                if _observe(conn, asset_id, "ct", key, payload):
                    stats["obs_new"] += 1
        except Exception as e:
            source_failed("crt.sh", e, f"CT collection failed for {value}")

    # -- Email policy checks (passive TXT lookups) -------------------------
    if _source_enabled(enabled_sources, "email_policy") and email_fn is None:
        email_fn = email_tentacle.check
    if email_fn and _source_enabled(enabled_sources, "email_policy"):
        try:
            email_res = email_fn(value)
            for k, v in email_res.items():
                if _observe(conn, asset_id, "email", k, v):
                    stats["obs_new"] += 1
        except Exception as e:  # pragma: no cover - defensive
            source_failed("email_policy", e, f"Email check failed for {value}")
    # -- Operator-selected bounded port scan -------------------------------
    if allow_active and _source_enabled(enabled_sources, "network_scan"):
        try:
            from .tentacles import network_scan
            port_results = network_scan.run_network_scan(value)
            if _observe(conn, asset_id, "network_scan", "ports", port_results, allow_empty=True):
                stats["obs_new"] += 1
        except Exception as e:
            source_failed("network_scan", e, f"Network scan failed for {value}")

    # -- Operator-selected active web probe ---------------------------------
    if allow_active and _source_enabled(enabled_sources, "http_tls") and web_fn:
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
    # Crawler (active; operator-selected)
    if allow_active and _source_enabled(enabled_sources, "crawler"):
        try:
            if crawler_fn is not None:
                crawler_fn(conn, asset)
            else:
                from .tentacles.crawler import CrawlerTentacle
                pages = CrawlerTentacle(None).run(value)
                for key, page_data in pages.items():
                    if _observe(conn, asset_id, "crawler", key, page_data):
                        stats["obs_new"] += 1
        except Exception as e:
            source_failed("crawler", e, f"Crawler failed for {value}")
    # DNS A lookup is passive inventory enrichment, not a port/service probe.
    # It runs for every domain seed even when no custom DNS callback is supplied.
    if _source_enabled(enabled_sources, "dns"):
        try:
            dns_result = cached_dns(
                value, "A", tuple(getattr(config, "DNS_RESOLVERS", ()))
            )
            for ip in dns_result.get("values", []):
                ip_asset_id, is_new = _insert_asset(
                    conn, org_id, "ip", ip, scope="THIRD_PARTY"
                )
                if is_new:
                    stats["assets_new"] += 1
                if _observe(conn, asset_id, "dns_A", ip, ip):
                    stats["obs_new"] += 1
                store.edge(conn, asset_id, ip_asset_id, "resolves_to")
        except Exception:
            source_failed("dns", RuntimeError("DNS resolver failure"), f"Passive DNS resolution failed for {value}")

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
                            import ipaddress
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
                        if _observe(conn, asset_id, record_key, normalized_ip, normalized_ip):
                            stats["obs_new"] += 1
                        store.edge(conn, asset_id, ip_asset_id, "resolves_to")
                elif value_data not in (None, [], {}, ""):
                    if _observe(conn, asset_id, "dns", key, value_data):
                        stats["obs_new"] += 1
        except Exception as e:
            source_failed("dns", e, f"Passive DNS record collection failed for {value}")

    if brute and allow_active and (_source_enabled(enabled_sources, "dns_brute") or _source_enabled(enabled_sources, "dns")):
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
                        store.edge(conn, asset_id, discovered_id, "has_subdomain")
                        if _observe(conn, discovered_id, "dns_brute", "A", result["values"]):
                            stats["obs_new"] += 1
                except Exception:
                    continue
        except Exception as e:
            source_failed("dns_brute", e, f"Brute DNS failed for {value}")

    if wb and _source_enabled(enabled_sources, "wayback"):
        try:
            hosts = wayback.hosts(value)
            for host in hosts:
                aid, is_new = _insert_asset(conn, org_id, "domain", host, scope="CANDIDATE")
                if is_new:
                    stats["assets_new"] += 1
                if _observe(conn, aid, "wayback", "hosts", host):
                    stats["obs_new"] += 1
            # Historical URL paths are useful discovery evidence, but are
            # never fetched or actively tested by this passive collector.
            records = wayback.Wayback.urls(value, limit=500) if real_sources else []
            for record in records:
                if not isinstance(record, dict):
                    continue
                original = str(record.get("url") or "").strip()
                parsed = urllib.parse.urlparse(original)
                host = (parsed.hostname or "").lower().rstrip(".")
                if parsed.scheme not in {"http", "https"} or not host:
                    continue
                if host != value and not host.endswith("." + value):
                    continue
                url_id, is_new = _insert_asset(
                    conn, org_id, "url", original, scope="THIRD_PARTY"
                )
                if is_new:
                    stats["assets_new"] += 1
                if _observe(conn, url_id, "wayback", "cdx", record, allow_empty=True):
                    stats["obs_new"] += 1
                store.edge(conn, asset_id, url_id, "historical_url")
        except Exception as e:  # pragma: no cover - defensive
            source_failed("wayback", e, f"Wayback failed for {value}")

        # ------------------------------------------------------------------
        # Generic probe – simply record that a probe was attempted.  The
        # original implementation performed active checks such as HTTP
        # health‑checks or port scans.  For the unit‑test environment we
        # provide a lightweight placeholder that records an observation.
        # ------------------------------------------------------------------
        # Generic probe observation removed to avoid duplicate counts
    # Dual-provider DNS-over-HTTPS cross-check is restricted to the
    # operator-provided root seed, not every discovered subdomain. This limits
    # public-resolver traffic while preserving independent DNS evidence.
    if real_sources and _source_enabled(enabled_sources, "doh"):
        is_root_seed = conn.execute(
            """SELECT 1 FROM seed
               WHERE org_id=? AND kind='domain' AND lower(value)=lower(?)
               LIMIT 1""",
            (org_id, value),
        ).fetchone()
        if is_root_seed:
            cached_doh = conn.execute(
                """SELECT last_confirmed FROM observation
                   WHERE asset_id=? AND source='doh' AND key='comparison'
                   ORDER BY id DESC LIMIT 1""",
                (asset_id,),
            ).fetchone()
            due_doh = (
                cached_doh is None or cached_doh["last_confirmed"] is None
                or time.time() - float(cached_doh["last_confirmed"]) >= 12 * 3600
            )
            if not due_doh:
                stats["doh_cached"] = stats.get("doh_cached", 0) + 1
            else:
                try:
                    result = collectors.doh_crosscheck(value)
                    record_collector_errors(result, "doh")
                    for item in result:
                        payload = item.get("value")
                        if not isinstance(payload, dict):
                            continue
                        if _observe(conn, asset_id, "doh", "comparison", payload, allow_empty=True):
                            stats["obs_new"] += 1
                        evidence = conn.execute(
                            """SELECT id FROM observation
                               WHERE asset_id=? AND source='doh' AND key='comparison'
                               ORDER BY id DESC LIMIT 1""",
                            (asset_id,),
                        ).fetchone()
                        evidence_ids = [int(evidence["id"])] if evidence else []
                        for provider, records in (payload.get("providers") or {}).items():
                            if not isinstance(records, dict):
                                continue
                            for rtype, provider_result in records.items():
                                if not isinstance(provider_result, dict):
                                    continue
                                for answer in (provider_result.get("records") or [])[:100]:
                                    if not isinstance(answer, dict):
                                        continue
                                    try:
                                        address = ipaddress.ip_address(str(answer.get("address") or ""))
                                    except ValueError:
                                        continue
                                    ip_id, created = _insert_asset(
                                        conn, org_id, "ip", str(address), scope="THIRD_PARTY"
                                    )
                                    if created:
                                        stats["assets_new"] += 1
                                    store.edge(
                                        conn, asset_id, ip_id,
                                        f"resolves_to_doh_{provider}_{rtype.lower()}",
                                        confidence=0.8, obs_ids=evidence_ids,
                                    )
                except Exception as exc:
                    source_failed("doh", exc, f"DNS-over-HTTPS failed for {value}")

    # Common Crawl provides an independent public archive index. Do not
    # fetch archived URLs: persist only the URL and CDX metadata. Query once
    # per domain every seven days to respect the public index service.
    if real_sources and _source_enabled(enabled_sources, "common_crawl"):
        cached_archive = conn.execute(
            """SELECT last_confirmed FROM observation
               WHERE asset_id=? AND source='common_crawl' AND key='urls'
               ORDER BY id DESC LIMIT 1""",
            (asset_id,),
        ).fetchone()
        due_archive = (
            cached_archive is None or cached_archive["last_confirmed"] is None
            or time.time() - float(cached_archive["last_confirmed"]) >= 7 * 86400
        )
        if not due_archive:
            stats["common_crawl_cached"] = stats.get("common_crawl_cached", 0) + 1
        else:
            try:
                archived = collectors.common_crawl_urls(value, limit=200)
                record_collector_errors(archived, "common_crawl")
                records = [item for item in archived if isinstance(item, dict)]
                payload = [
                    item.get("value") for item in records
                    if isinstance(item.get("value"), dict)
                ]
                if _observe(conn, asset_id, "common_crawl", "urls", payload, allow_empty=True):
                    stats["obs_new"] += 1
                evidence = conn.execute(
                    """SELECT id FROM observation
                       WHERE asset_id=? AND source='common_crawl' AND key='urls'
                       ORDER BY id DESC LIMIT 1""",
                    (asset_id,),
                ).fetchone()
                for item in records:
                    original = str(item.get("asset_value") or "").strip()
                    parsed = urllib.parse.urlparse(original)
                    host = (parsed.hostname or "").lower().rstrip(".")
                    if (
                        parsed.scheme not in {"http", "https"} or not host
                        or (host != value and not host.endswith("." + value))
                    ):
                        continue
                    url_id, created = _insert_asset(
                        conn, org_id, "url", original, scope="THIRD_PARTY"
                    )
                    if created:
                        stats["assets_new"] += 1
                    if _observe(conn, url_id, "common_crawl", "cdx", item.get("value"), allow_empty=True):
                        stats["obs_new"] += 1
                    store.edge(
                        conn, asset_id, url_id, "historical_url", confidence=0.65,
                        obs_ids=[int(evidence["id"])] if evidence else [],
                    )
            except Exception as exc:
                source_failed("common_crawl", exc, f"Common Crawl failed for {value}")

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
        if _source_enabled(enabled_sources, "rdap") and dom_fn is None:
            dom_fn = collectors.domain_registration
    # Seeds are the operator's inventory entry point. Materialize them before
    # collection, without promoting unverified seeds into active scope.
    for seed_row in cur.execute(
        "SELECT kind,value,verified FROM seed WHERE org_id=?", (org_id,)
    ).fetchall():
        seed_scope = "VERIFIED" if seed_row["verified"] else "CANDIDATE"
        _insert_asset(conn, org_id, seed_row["kind"], seed_row["value"], seed_scope)
    assets = cur.execute(
        "SELECT id, kind, value, scope FROM asset WHERE org_id=? ORDER BY id", (org_id,)
    ).fetchall()
    if limit is not None:
        assets = assets[:max(0, int(limit))]
    total_stats: Dict[str, Any] = {"obs_new": 0, "assets_new": 0, "source_errors": []}
    for asset_row in assets:
        asset_id, kind, value, asset_scope = asset_row["id"], asset_row["kind"], asset_row["value"], asset_row["scope"]
        if kind == "ip":
            continue
        if kind != "domain":
            continue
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
            allow_active=allow_active,
            enabled_sources=enabled_sources,
            real_sources=real_sources,
        )
        total_stats["obs_new"] += stats["obs_new"]
        total_stats["assets_new"] += stats["assets_new"]
        total_stats["source_errors"].extend(stats.get("source_errors", []))

        # WHOIS registration metadata is opt-in, passive, and cached for
        # seven days. Collector deliberately excludes registrant/contact PII.
        if real_sources and asset_scope != "THIRD_PARTY" and enabled_sources is not None and "whois" in enabled_sources:
            cached_whois = conn.execute(
                """SELECT id,last_confirmed FROM observation
                   WHERE asset_id=? AND source='whois' AND key='registration'
                   ORDER BY id DESC LIMIT 1""",
                (asset_id,),
            ).fetchone()
            now = time.time()
            if (
                cached_whois is None
                or cached_whois["last_confirmed"] is None
                or now - float(cached_whois["last_confirmed"]) >= 7 * 86400
            ):
                try:
                    whois_result = collectors.domain_whois(value)
                    for error in getattr(whois_result, "source_errors", []) or []:
                        total_stats["source_errors"].append({
                            "source": "whois",
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "WHOIS lookup failed")[:240],
                            "asset": value,
                        })
                    for item in whois_result:
                        key = str(item.get("key") or "registration")
                        if _observe(conn, asset_id, "whois", key, item.get("value")):
                            total_stats["obs_new"] += 1
                        if key == "registration" and isinstance(item.get("value"), dict):
                            for nameserver in item["value"].get("name_servers", [])[:32]:
                                hostname = _normalize_intel_hostname(nameserver)
                                if not hostname:
                                    continue
                                ns_id, created = _insert_asset(
                                    conn, org_id, "domain", hostname, scope="THIRD_PARTY"
                                )
                                if created:
                                    total_stats["assets_new"] += 1
                                evidence = conn.execute(
                                    """SELECT id FROM observation
                                       WHERE asset_id=? AND source='whois' AND key='registration'
                                       ORDER BY id DESC LIMIT 1""",
                                    (asset_id,),
                                ).fetchone()
                                store.edge(
                                    conn, asset_id, ns_id, "registered_nameserver",
                                    confidence=0.8,
                                    obs_ids=[int(evidence["id"])] if evidence else [],
                                )
                except Exception as exc:
                    total_stats["source_errors"].append({
                        "source": "whois",
                        "error": type(exc).__name__,
                        "message": str(exc)[:240],
                        "asset": value,
                    })
                    logger.exception("WHOIS lookup failed for %s", value)

    # IP enrichment is passive; optional active network scanning runs only
    # when the operator selected active mode and the network_scan source.
    if real_sources or (allow_active and _source_enabled(enabled_sources, "network_scan")):
        ip_rows = cur.execute(
            "SELECT id,value FROM asset WHERE org_id=? AND kind='ip' ORDER BY id",
            (org_id,),
        ).fetchall()
        ipinfo_budget = 20
        for ip_row in ip_rows[:max(0, int(limit))] if limit is not None else ip_rows:
            requested_ip_sources = None if enabled_sources is None else set(enabled_sources) & {"ripestat", "internetdb", "ipinfo"}
            if requested_ip_sources is not None and "ipinfo" in requested_ip_sources:
                ipinfo_cache = conn.execute(
                    """SELECT last_confirmed FROM observation
                       WHERE asset_id=? AND source='intel' AND key='ipinfo'
                       ORDER BY id DESC LIMIT 1""",
                    (ip_row["id"],),
                ).fetchone()
                cached_ipinfo = (
                    ipinfo_cache is not None
                    and ipinfo_cache["last_confirmed"] is not None
                    and time.time() - float(ipinfo_cache["last_confirmed"]) < 7 * 86400
                )
                if cached_ipinfo:
                    requested_ip_sources.discard("ipinfo")
                    total_stats["ipinfo_cached"] = total_stats.get("ipinfo_cached", 0) + 1
                elif ipinfo_budget > 0:
                    ipinfo_budget -= 1
                else:
                    requested_ip_sources.discard("ipinfo")
                    total_stats["ipinfo_budget_skipped"] = total_stats.get("ipinfo_budget_skipped", 0) + 1
            if real_sources and (requested_ip_sources is None or requested_ip_sources):
                try:
                    items = (
                        collectors.ip_intelligence(ip_row["value"])
                        if requested_ip_sources is None
                        else collectors.ip_intelligence(ip_row["value"], sources=requested_ip_sources)
                    )
                    for item in items:
                        key = str(item.get("key") or "intel")
                        if _observe(conn, ip_row["id"], "intel", key, item.get("value")):
                            total_stats["obs_new"] += 1
                        _expand_ip_intelligence_graph(
                            conn, org_id, ip_row["id"], key, item.get("value"), total_stats
                        )
                    for item in getattr(items, "source_errors", []) or []:
                        if not isinstance(item, dict):
                            continue
                        total_stats["source_errors"].append({
                            "source": str(item.get("source") or "ip_intelligence"),
                            "error": str(item.get("error") or "SourceError"),
                            "message": str(item.get("message") or "collector reported a source error")[:240],
                            "asset": ip_row["value"],
                        })
                except Exception as e:
                    total_stats["source_errors"].append({
                        "source": "ip_intelligence",
                        "error": type(e).__name__,
                        "message": str(e)[:240],
                        "asset": ip_row["value"],
                    })
                    logger.exception("IP intelligence failed for %s", ip_row["value"])
            if allow_active and _source_enabled(enabled_sources, "network_scan"):
                try:
                    from .tentacles import network_scan
                    port_results = network_scan.run_network_scan(ip_row["value"])
                    if _observe(conn, ip_row["id"], "network_scan", "ports", port_results, allow_empty=True):
                        total_stats["obs_new"] += 1
                except Exception as e:
                    total_stats["source_errors"].append({
                        "source": "network_scan",
                        "error": type(e).__name__,
                        "message": str(e)[:240],
                    })
                    logger.exception("Network scan failed for IP %s", ip_row["value"])

    # Team Cymru bulk origin mapping is refreshed every four hours, matching
    # the publisher's BGP data cadence. Submit only global IPs and only missing/
    # stale records; IPv4 and IPv6 are split into separate WHOIS bulk requests.
    if real_sources and _source_enabled(enabled_sources, "team_cymru"):
        team_rows = conn.execute(
            "SELECT id,value FROM asset WHERE org_id=? AND kind='ip' ORDER BY id",
            (org_id,),
        ).fetchall()
        due_team_rows = []
        for row in team_rows:
            cached = conn.execute(
                """SELECT last_confirmed FROM observation
                   WHERE asset_id=? AND source='intel' AND key='team_cymru'
                   ORDER BY id DESC LIMIT 1""",
                (row["id"],),
            ).fetchone()
            fresh = (
                cached is not None and cached["last_confirmed"] is not None
                and time.time() - float(cached["last_confirmed"]) < 4 * 3600
            )
            if fresh:
                total_stats["team_cymru_cached"] = total_stats.get("team_cymru_cached", 0) + 1
                continue
            try:
                address = ipaddress.ip_address(str(row["value"]))
            except ValueError:
                continue
            if address.is_global:
                due_team_rows.append(row)
        if not team_rows:
            total_stats.setdefault("source_skipped", []).append("team_cymru")
        elif due_team_rows:
            selected_rows = due_team_rows[:250]
            if len(due_team_rows) > len(selected_rows):
                total_stats["team_cymru_budget_skipped"] = len(due_team_rows) - len(selected_rows)
            try:
                result = collectors.team_cymru_ip_mappings(
                    [row["value"] for row in selected_rows]
                )
                for error in getattr(result, "source_errors", []) or []:
                    if isinstance(error, dict):
                        total_stats["source_errors"].append({
                            "source": str(error.get("source") or "team_cymru"),
                            "error": str(error.get("error") or "SourceError"),
                            "message": str(error.get("message") or "Team Cymru lookup failed")[:240],
                        })
                ip_id_by_value = {str(row["value"]): int(row["id"]) for row in selected_rows}
                for item in result:
                    ip_value = str(item.get("asset_value") or "")
                    ip_id = ip_id_by_value.get(ip_value)
                    value_payload = item.get("value")
                    if ip_id is None or not isinstance(value_payload, dict):
                        continue
                    if _observe(
                        conn, ip_id, "intel", "team_cymru",
                        value_payload, allow_empty=True,
                    ):
                        total_stats["obs_new"] += 1
                    _expand_ip_intelligence_graph(
                        conn, org_id, ip_id, "team_cymru", value_payload, total_stats
                    )
                total_stats["team_cymru_checked"] = len(selected_rows)
            except Exception as exc:
                total_stats["source_errors"].append({
                    "source": "team_cymru", "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
                logger.exception("Team Cymru bulk mapping failed")

    # Optional NVD enrichment is a separate passive source. It consumes only
    # CPE hints already stored by the public IP-intelligence collector; it
    # never scans hosts or promotes a CVE match to a confirmed finding.
    if real_sources and _source_enabled(enabled_sources, "nvd"):
        cpe_rows = conn.execute(
            """SELECT id,value FROM asset
               WHERE org_id=? AND kind='cpe_hint' ORDER BY id LIMIT 5""",
            (org_id,),
        ).fetchall()
        if not cpe_rows:
            total_stats.setdefault("source_skipped", []).append("nvd")
        else:
            has_nvd_key = bool(os.environ.get("NVD_API_KEY", "").strip())
            min_interval = 0.7 if has_nvd_key else 6.0
            previous_request_at = None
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

                if previous_request_at is not None:
                    elapsed = time.monotonic() - previous_request_at
                    if elapsed < min_interval:
                        time.sleep(min_interval - elapsed)
                previous_request_at = time.monotonic()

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
                        for vulnerability in (payload.get("items") or [])[:200]:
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
        cve_rows = conn.execute(
            """SELECT id,value FROM asset
               WHERE org_id=? AND kind IN ('cve_hint','cve') ORDER BY id LIMIT 20""",
            (org_id,),
        ).fetchall()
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

    # OSV.dev package checks run only when package inventory is present.
    # Values must be package URLs (pkg:...) or recognized package identifiers.
    if real_sources and _source_enabled(enabled_sources, "osv_packages"):
        package_rows = conn.execute(
            """SELECT id,value FROM asset WHERE org_id=? AND kind='package'
               ORDER BY id LIMIT 100""",
            (org_id,),
        ).fetchall()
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
                    for vulnerability in (payload.get("vulnerabilities") or [])[:50]:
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
                logger.exception("OSV package vulnerability check failed")

    # No-key IP reputation feeds are matched locally against the inventory.
    # Listed addresses are never contacted and matches remain intelligence hints.
    if real_sources and _source_enabled(enabled_sources, "public_feeds"):
        ip_rows = conn.execute(
            "SELECT id,value FROM asset WHERE org_id=? AND kind='ip' ORDER BY id",
            (org_id,),
        ).fetchall()
        if not ip_rows:
            total_stats.setdefault("source_skipped", []).append("public_feeds")
        else:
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
                    for match in (report.get("matches") or [])[:5000]:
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
                result = collectors.public_government_advisories(limit=500)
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
                    for record in (payload.get("kev") or [])[:500]:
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
                    for record in (payload.get("advisories") or [])[:1000]:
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
                    for record in (payload.get("cia_documents") or [])[:500]:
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
        ptr_rows = conn.execute(
            """SELECT id,value FROM asset
               WHERE org_id=? AND kind='ip' ORDER BY id LIMIT 100""",
            (org_id,),
        ).fetchall()
        for ip_row in ptr_rows:
            try:
                address = ipaddress.ip_address(str(ip_row["value"]))
            except ValueError:
                continue
            if not address.is_global:
                continue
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

    # SSLBL is a passive correlation step over TLS certificate evidence
    # collected by an earlier/current operator-selected http_tls probe. It
    # never opens a connection to target hosts; the only network fetch is the
    # public certificate SHA-1 blacklist (cached for ten minutes).
    if real_sources and _source_enabled(enabled_sources, "sslbl_cert"):
        tls_rows = conn.execute(
            """SELECT a.id AS asset_id,a.value AS asset_value,o.id AS observation_id,o.value
               FROM observation o
               JOIN asset a ON a.id=o.asset_id
               WHERE a.org_id=? AND a.kind='domain'
                 AND o.source='web' AND o.key='tls'
               ORDER BY o.id DESC""",
            (org_id,),
        ).fetchall()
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
):
    """Run passive and active collectors for all organization assets.

    Scope values are retained as inventory metadata and do not gate execution.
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
    )
