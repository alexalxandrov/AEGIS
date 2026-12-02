"""Real passive collectors used by CLI and background scan orchestration.

All functions query public data sources or DNS metadata. They never open
connections to a target service, and do not perform port, HTTP, TLS or crawling
probes. Active collectors remain in the scope-gated probe path.
"""
from __future__ import annotations

import logging
from urllib.parse import urlencode
from typing import Any

from .tentacles import ct, dns as dns_tentacle
from .tentacles.intel import Intel

log = logging.getLogger("aegis.collectors")


def certificate_names(domain: str) -> list[dict[str, Any]]:
    """Fetch CT entries for a domain, normalizing and bounding returned names."""
    query = urlencode({"q": "%." + domain, "output": "json"})
    url = "https://crt.sh/?" + query
    try:
        rows = ct.fetch_json(url)
        names = ct.names_from_rows(rows, domain)
    except Exception as exc:
        log.warning("CT lookup failed for %s: %s", domain, type(exc).__name__)
        return []

    result = []
    for hostname in sorted(names):
        certs = names[hostname].get("certs", [])
        # Keep evidence bounded; a CT query can return a large number of rows.
        result.append({
            "key": "ct_certificates",
            "value": certs[:50],
            "asset_value": hostname,
        })
    return result


def dns_records(domain: str) -> list[dict[str, Any]]:
    """Collect non-A DNS records; A records are handled as IP assets separately."""
    result = []
    for record_type in dns_tentacle.TYPES:
        if record_type in {"A", "PTR"}:
            continue
        try:
            response = dns_tentacle.resolve(domain, record_type)
            values = response.get("values", [])
            if values:
                result.append({"key": "dns_" + record_type.lower(), "value": values})
        except Exception as exc:
            log.debug("DNS %s lookup failed for %s: %s", record_type, domain, type(exc).__name__)
    return result


def domain_registration(domain: str) -> list[dict[str, Any]]:
    """Fetch normalized RDAP registration metadata."""
    try:
        return Intel.domain_intel(domain)
    except Exception as exc:
        log.warning("RDAP lookup failed for %s: %s", domain, type(exc).__name__)
        return []


def ip_intelligence(ip: str) -> list[dict[str, Any]]:
    """Fetch passive RIPEstat and InternetDB metadata for an IP address."""
    try:
        return Intel.ip_intel(ip)
    except Exception as exc:
        log.warning("IP intelligence lookup failed for %s: %s", ip, type(exc).__name__)
        return []


__all__ = ["certificate_names", "dns_records", "domain_registration", "ip_intelligence"]
