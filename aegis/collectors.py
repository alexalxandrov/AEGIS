"""Real passive collectors used by CLI and background scan orchestration.

All functions query public data sources or DNS metadata. They never open
connections to a target service, and do not perform port, HTTP, TLS or crawling
probes. Active collectors are invoked only by an operator-selected active scan mode.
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
    """Collect DNS records and expose A/AAAA answers as graphable IP assets."""
    result: list[dict[str, Any]] = []
    for record_type in dns_tentacle.TYPES:
        if record_type == "PTR":
            continue
        try:
            response = dns_tentacle.resolve(domain, record_type)
            values = response.get("values", [])
            if not values:
                continue
            result.append({"key": "dns_" + record_type.lower(), "value": values})
            if record_type in {"A", "AAAA"}:
                for address in values:
                    result.append({
                        "key": "dns_" + record_type.lower(),
                        "value": address,
                        "asset_value": address,
                    })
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


def ip_intelligence(ip: str, sources: set[str] | None = None) -> list[dict[str, Any]]:
    """Fetch selected passive IP intelligence datasets.

    With no source filter, query both public datasets for backwards compatibility.
    When a filter is supplied, query only the explicitly selected sources.
    """
    requested = {"ripestat", "internetdb"} if sources is None else set(sources)
    out: list[dict[str, Any]] = []

    if "ripestat" in requested:
        try:
            data = ct.fetch_json(
                f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"
            ).get("data", {})
            asns = [
                {"asn": int(item["asn"]), "holder": item.get("holder", "")}
                for item in data.get("asns", [])
            ]
            out.append({"key": "bgp", "value": {"prefix": data.get("resource"), "asns": asns}})
        except Exception as exc:
            log.warning("RIPEstat lookup failed for %s: %s", ip, type(exc).__name__)

    if "internetdb" in requested:
        try:
            data = ct.fetch_json(f"https://internetdb.shodan.io/{ip}")
            value = {
                key: sorted(data.get(key, []))
                for key in ("ports", "cpes", "hostnames", "tags", "vulns")
            }
        except Exception as exc:
            value = {}
            log.warning("InternetDB lookup failed for %s: %s", ip, type(exc).__name__)
        out.append({"key": "internetdb", "value": value})
    return out

__all__ = ["certificate_names", "dns_records", "domain_registration", "ip_intelligence"]
