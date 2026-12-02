"""Passive public-source collectors with explicit per-source failure reporting.

Collectors never turn transport/API failures into plausible empty results.
Partial successful data is returned together with source_errors so callers can
persist useful observations without marking failed sources healthy.
"""
from __future__ import annotations

import logging
from typing import Any

from .tentacles import ct, dns as dns_tentacle
from . import config
from .tentacles.intel import registrable
from .tentacles import cve as cve_tentacle
from .tentacles import gov_advisories as gov_advisories_tentacle
from .tentacles import vulnerability_intel as vulnerability_intel_tentacle
from .tentacles import open_feeds as open_feeds_tentacle
from .tentacles import local_ip_asn as local_ip_asn_tentacle
from .tentacles import sslbl as sslbl_tentacle
from .tentacles import osv as osv_tentacle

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
    """Fetch CT entries for a domain, normalizing and bounding returned names."""
    try:
        rows = ct.cached_rows(domain)
        if not isinstance(rows, list):
            raise ValueError("crt.sh response must be a JSON array")
        names = ct.names_from_rows(rows, domain)
    except Exception as exc:
        log.warning("CT lookup failed for %s: %s", domain, type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("crt.sh", exc)])

    result = []
    for hostname in sorted(names):
        certs = names[hostname].get("certs", [])
        result.append({
            "key": "ct_certificates",
            "value": certs[:50],
            "asset_value": hostname,
        })
    return CollectorItems(result)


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
            if values:
                result.append({"key": "dns_" + record_type.lower(), "value": values})
                if record_type in {"A", "AAAA"}:
                    for address in values:
                        result.append({
                            "key": "dns_" + record_type.lower(),
                            "value": address,
                            "asset_value": address,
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


__all__ = [
    "CollectorItems", "certificate_names", "dns_records",
    "cpe_vulnerabilities", "public_government_advisories",
    "vulnerability_enrichment", "public_feed_matches", "osv_package_vulnerabilities", "sslbl_certificate_matches", "local_ip_asn_mappings",
]
