"""Passive public-source collectors with explicit per-source failure reporting.

Collectors never turn transport/API failures into plausible empty results.
Partial successful data is returned together with source_errors so callers can
persist useful observations without marking failed sources healthy.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from .tentacles import ct, ct_mirror, dns as dns_tentacle
from . import config
from .tentacles import cve as cve_tentacle
from .tentacles import gov_advisories as gov_advisories_tentacle
from .tentacles import vulnerability_intel as vulnerability_intel_tentacle
from .tentacles import open_feeds as open_feeds_tentacle
from .tentacles import local_ip_asn as local_ip_asn_tentacle
from .tentacles import sslbl as sslbl_tentacle
from .tentacles import local_osv_db as local_osv_tentacle
from .tentacles import rir_stats as rir_stats_tentacle
from .tentacles import local_geoip as local_geoip_tentacle

log = logging.getLogger("aegis.collectors")

_NO_DATA_DNS_ERRORS = {"no_answer", "nxdomain"}


class CollectorItems(list):
    """List-compatible collector output with non-fatal per-source failures."""

    def __init__(self, values=(), source_errors=()):
        super().__init__(values)
        self.source_errors = list(source_errors or [])


def _source_error(source: str, exc: Exception | str) -> dict[str, str]:
    if isinstance(exc, Exception):
        return {
            "source": source,
            "error": type(exc).__name__,
            "message": str(exc)[:240],
        }
    return {"source": source, "error": "SourceError", "message": str(exc)[:240]}


def certificate_names(domain: str) -> CollectorItems:
    """Discover names from a fully indexed CT mirror, with cached crt.sh fallback."""
    errors: list[dict[str, str]] = []
    merged: dict[str, dict[str, Any]] = {}
    mirror_complete = False
    try:
        local = ct_mirror.names_for_domain(domain)
        mirror_complete = bool(local.get("complete"))
        for hostname, entry in (local.get("names") or {}).items():
            merged.setdefault(hostname, {"certs": []})["certs"].extend(
                entry.get("certs") or []
            )
    except Exception as exc:
        errors.append(_source_error("ct_mirror", exc))

    # Once selected CT logs are completely mirrored to their last signed tree
    # heads, the local index is authoritative for those logs and no crt.sh
    # query is needed. While a mirror is catching up, retain the cached fallback.
    if not mirror_complete:
        try:
            rows = ct.cached_rows(domain)
            if not isinstance(rows, list):
                raise ValueError("crt.sh response must be a JSON array")
            discovered = ct.names_from_rows(rows, domain)
            for hostname, entry in discovered.items():
                merged.setdefault(hostname, {"certs": []})["certs"].extend(
                    entry.get("certs") or []
                )
        except Exception as exc:
            errors.append(_source_error("crt.sh", exc))
            log.warning("CT lookup failed for %s: %s", domain, type(exc).__name__)

    result = []
    for hostname in sorted(merged):
        unique = {}
        for cert in merged[hostname]["certs"]:
            if isinstance(cert, dict):
                key = str(cert.get("id") or cert.get("entry_sha256") or json.dumps(cert, sort_keys=True))
                unique[key] = cert
        result.append({
            "key": "ct_certificates",
            "value": list(unique.values()),
            "asset_value": hostname,
        })
    return CollectorItems(result, errors)


def dns_records(domain: str) -> CollectorItems:
    """Collect DNS records; distinguish NODATA/NXDOMAIN from resolver failures."""
    result: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for record_type in dns_tentacle.TYPES:
        if record_type == "PTR":
            continue
        try:
            response = dns_tentacle.resolve(domain, record_type, config.DNS_RESOLVERS)
            if not isinstance(response, dict):
                raise ValueError("DNS resolver returned a non-object response")
            values = response.get("values", [])
            answer_ttl = response.get("ttl")
            if values:
                result.append({
                    "key": "dns_" + record_type.lower(),
                    "value": values,
                    "ttl": answer_ttl,
                })
                if record_type in {"A", "AAAA"}:
                    for address in values:
                        result.append({
                            "key": "dns_" + record_type.lower(),
                            "value": address,
                            "asset_value": address,
                            "ttl": answer_ttl,
                        })
            for resolver_name, error in (response.get("errors") or {}).items():
                error_name = str(error).lower()
                if error_name not in _NO_DATA_DNS_ERRORS:
                    errors.append(_source_error(
                        "dns",
                        f"{record_type} via {resolver_name}: {error_name}",
                    ))
        except Exception as exc:
            errors.append(_source_error("dns", f"{record_type}: {type(exc).__name__}: {exc}"))
            log.debug("DNS %s lookup failed for %s: %s", record_type, domain, type(exc).__name__)
    return CollectorItems(result, errors)


def cpe_vulnerabilities(cpe: str) -> CollectorItems:
    """Enrich one observed CPE using the local NVD 2.0 snapshot.

    Returned CVEs are NVD applicability matches, not proof that the
    corresponding host is exploitable; callers persist them as hints.
    """
    try:
        result = cve_tentacle.lookup_cpe(cpe)
        if not isinstance(result, dict):
            raise ValueError("NVD lookup returned a non-object result")
        return CollectorItems([{"key": "cves", "value": result}])
    except Exception as exc:
        log.warning("NVD CPE lookup failed for %s: %s", cpe[:100], type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("nvd", exc)])


def local_ip_asn_mappings(ip_values) -> CollectorItems:
    """Resolve all public inventory IPs against the local IPtoASN snapshot."""
    try:
        payload = local_ip_asn_tentacle.lookup_many(ip_values)
        items = [
            {"key": "local_ip2asn", "asset_value": row["ip"], "value": row}
            for row in (payload.get("items") or [])
            if isinstance(row, dict) and row.get("ip")
        ]
        for ip_value in (payload.get("unmapped") or []):
            items.append({
                "key": "local_ip2asn",
                "asset_value": str(ip_value),
                "value": {
                    "ip": str(ip_value), "unmapped": True,
                    "source": "local_ip2asn",
                    "service": "Local IPtoASN snapshot",
                },
            })
        return CollectorItems(items, payload.get("source_errors") or [])
    except Exception as exc:
        return CollectorItems(source_errors=[_source_error("local_ip2asn", exc)])



def local_rir_stats_mappings(ip_values) -> CollectorItems:
    """Resolve inventory IPs to official NRO/RIR allocation records locally."""
    try:
        payload = rir_stats_tentacle.lookup_many(ip_values)
        items = [
            {"key": "allocation", "asset_value": row["ip"], "value": row}
            for row in (payload.get("items") or [])
            if isinstance(row, dict) and row.get("ip")
        ]
        return CollectorItems(items, payload.get("source_errors") or [])
    except Exception as exc:
        return CollectorItems(source_errors=[_source_error("local_rir_stats", exc)])



def local_geoip_mappings(ip_values) -> CollectorItems:
    """Resolve public inventory IPs against the local DB-IP City Lite snapshot."""
    try:
        payload = local_geoip_tentacle.lookup_many(ip_values)
        items = [
            {"key": "geolocation", "asset_value": row["ip"], "value": row}
            for row in (payload.get("items") or [])
            if isinstance(row, dict) and row.get("ip")
        ]
        return CollectorItems(items, payload.get("source_errors") or [])
    except Exception as exc:
        return CollectorItems(source_errors=[_source_error("local_geoip", exc)])


def vulnerability_enrichment(cve_ids) -> CollectorItems:
    """Read CVE and EPSS enrichment from the local NVD/EPSS SQLite snapshot."""
    try:
        payload = vulnerability_intel_tentacle.lookup_many(list(cve_ids or []))
        items = [
            {"key": "enrichment", "asset_value": str(row.get("cve") or ""),
             "value": row}
            for row in (payload.get("items") or [])
            if isinstance(row, dict) and row.get("cve")
        ]
        return CollectorItems(items, payload.get("source_errors") or [])
    except Exception as exc:
        return CollectorItems(source_errors=[_source_error("vuln_intel", exc)])


def osv_package_vulnerabilities(packages) -> CollectorItems:
    """Match the complete package inventory against the local full OSV mirror."""
    try:
        from .tentacles import osv as osv_tentacle
        requested_by_key: dict[tuple[str, str, str], list[str]] = {}
        for raw in list(packages or []):
            try:
                normalized = osv_tentacle.normalize_package(raw)
                key = (
                    normalized["ecosystem"],
                    normalized["name"].casefold(),
                    normalized["version"],
                )
                requested_by_key.setdefault(key, []).append(str(raw))
            except Exception:
                continue
        payload = local_osv_tentacle.lookup_many(list(packages or []))
        items = []
        for row in (payload.get("items") or []):
            if not isinstance(row, dict):
                continue
            asset_value = str(row.get("asset_value") or "")
            if not asset_value:
                package = row.get("package") or {}
                if isinstance(package, dict):
                    key = (
                        str(package.get("ecosystem") or ""),
                        str(package.get("name") or "").casefold(),
                        str(package.get("version") or ""),
                    )
                    candidates = requested_by_key.get(key) or []
                    if candidates:
                        asset_value = candidates.pop(0)
            if not asset_value:
                continue
            items.append({
                "key": "package_vulnerabilities",
                "asset_value": asset_value,
                "value": row,
            })
        return CollectorItems(items, payload.get("source_errors") or [])
    except Exception as exc:
        return CollectorItems(source_errors=[_source_error("local_osv", exc)])


def public_feed_matches(ip_values, *, cache_dir=None, timeout: float = 15.0) -> CollectorItems:
    """Correlate inventory IPs with locally cached public IOC feeds."""
    try:
        report = open_feeds_tentacle.collect_matches(
            ip_values, cache_dir=cache_dir, timeout=timeout
        )
        return CollectorItems([{"key": "feed_report", "value": report}],
                              report.get("source_errors") or [])
    except Exception as exc:
        return CollectorItems(source_errors=[_source_error("public_feeds", exc)])


def public_government_advisories() -> CollectorItems:
    """Collect complete CISA KEV, CISA alerts, NSA catalogue and CIA FOIA links."""
    try:
        report = gov_advisories_tentacle.collect_public_advisories()
        return CollectorItems(
            [{"key": "public_advisories", "value": report}],
            report.get("source_errors") or [],
        )
    except Exception as exc:
        return CollectorItems(source_errors=[_source_error("gov_advisories", exc)])


def sslbl_certificate_matches(fingerprints, *, cache_dir=None, timeout: float = 15.0) -> CollectorItems:
    """Correlate stored TLS certificate fingerprints with the cached SSLBL feed."""
    try:
        report = sslbl_tentacle.match_certificates(
            fingerprints, cache_dir=cache_dir, timeout=timeout
        )
        return CollectorItems([{"key": "certificate_matches", "value": report}],
                              report.get("source_errors") or [])
    except Exception as exc:
        return CollectorItems(source_errors=[_source_error("sslbl_cert", exc)])


__all__ = [
    "CollectorItems", "certificate_names", "dns_records",
    "cpe_vulnerabilities", "public_government_advisories",
    "vulnerability_enrichment", "public_feed_matches", "osv_package_vulnerabilities", "sslbl_certificate_matches", "local_ip_asn_mappings", "local_rir_stats_mappings", "local_geoip_mappings",
]
