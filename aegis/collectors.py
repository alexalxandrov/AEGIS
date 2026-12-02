"""Passive public-source collectors with explicit per-source failure reporting.

Collectors never turn transport/API failures into plausible empty results.
Partial successful data is returned together with source_errors so callers can
persist useful observations without marking failed sources healthy.
"""
from __future__ import annotations

import ipaddress
import logging
from typing import Any
from urllib.parse import quote, urlencode

from .tentacles import ct, dns as dns_tentacle
from . import config
from .tentacles.intel import registrable
from .tentacles import cve as cve_tentacle
from .tentacles import whois as whois_tentacle
from .tentacles import gov_advisories as gov_advisories_tentacle
from .tentacles import vulnerability_intel as vulnerability_intel_tentacle
from .tentacles import open_feeds as open_feeds_tentacle
from .tentacles import common_crawl as common_crawl_tentacle
from .tentacles import doh as doh_tentacle
from .tentacles import ipinfo as ipinfo_tentacle
from .tentacles import team_cymru as team_cymru_tentacle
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
    query = urlencode({"q": "%." + domain, "output": "json"})
    url = "https://crt.sh/?" + query
    try:
        rows = ct.fetch_json(url)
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


def domain_registration(domain: str) -> CollectorItems:
    """Fetch normalized RDAP registration metadata without hiding transport errors."""
    try:
        lookup_name = registrable(domain)
        if not lookup_name:
            raise ValueError("domain is empty or invalid")
        payload = ct.fetch_json(
            "https://rdap.org/domain/" + quote(lookup_name, safe=".-")
        )
        if not isinstance(payload, dict):
            raise ValueError("RDAP response must be a JSON object")
        events = payload.get("events") or []
        nameservers = payload.get("nameservers") or []
        event_map = {
            event.get("eventAction"): event.get("eventDate")
            for event in events if isinstance(event, dict)
        }
        normalized = {
            "registered": event_map.get("registration"),
            "expires": event_map.get("expiration"),
            "status": sorted(str(value) for value in (payload.get("status") or [])),
            "ns": sorted(
                str(item.get("ldhName") or "").lower()
                for item in nameservers
                if isinstance(item, dict) and item.get("ldhName")
            ),
        }
        return CollectorItems([{"key": "rdap", "value": normalized}])
    except Exception as exc:
        log.warning("RDAP lookup failed for %s: %s", domain, type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("rdap", exc)])


def ip_intelligence(
    ip: str, sources: set[str] | None = None
) -> CollectorItems:
    """Fetch RIPEstat and InternetDB independently, retaining partial success."""
    address = str(ipaddress.ip_address(str(ip).strip()))
    requested = {"ripestat", "internetdb"} if sources is None else set(sources)
    out: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    if "ripestat" in requested:
        try:
            payload = ct.fetch_json(
                "https://stat.ripe.net/data/prefix-overview/data.json"
                f"?resource={quote(address, safe=':.')}"
            )
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
                raise ValueError("RIPEstat response is missing data object")
            data = payload["data"]
            asns = [
                {"asn": int(item["asn"]), "holder": str(item.get("holder") or "")}
                for item in (data.get("asns") or [])
                if isinstance(item, dict) and item.get("asn") is not None
            ]
            out.append({
                "key": "bgp",
                "value": {
                    "prefix": (data.get("block") or {}).get("resource") or data.get("resource"),
                    "asns": sorted(asns, key=lambda item: item["asn"]),
                },
            })
        except Exception as exc:
            log.warning("RIPEstat lookup failed for %s: %s", address, type(exc).__name__)
            errors.append(_source_error("ripestat", exc))

    if "ipinfo" in requested:
        try:
            payload = ipinfo_tentacle.lookup(address)
            out.append({"key": "ipinfo", "value": payload})
        except Exception as exc:
            log.warning("IPinfo lookup failed for %s: %s", address, type(exc).__name__)
            errors.append(_source_error("ipinfo", exc))

    if "internetdb" in requested:
        try:
            payload = ct.fetch_json(
                "https://internetdb.shodan.io/" + quote(address, safe=":")
            )
            if not isinstance(payload, dict):
                raise ValueError("InternetDB response must be a JSON object")
            value = {
                key: sorted(payload.get(key, []) or [])
                for key in ("ports", "cpes", "hostnames", "tags", "vulns")
            }
            out.append({"key": "internetdb", "value": value})
        except Exception as exc:
            # A 404 is a normal "no dataset entry" response for this lookup.
            response = getattr(exc, "response", None)
            status_code = getattr(exc, "status_code", None) or getattr(response, "status_code", None)
            if status_code == 404:
                out.append({
                    "key": "internetdb",
                    "value": {"ports": [], "cpes": [], "hostnames": [], "tags": [], "vulns": []},
                })
            else:
                log.warning("InternetDB lookup failed for %s: %s", address, type(exc).__name__)
                errors.append(_source_error("internetdb", exc))

    return CollectorItems(out, errors)


_WHOIS_FIELDS = (
    "domain_name", "registrar", "whois_server", "referral_url",
    "creation_date", "expiration_date", "updated_date",
    "name_servers", "status", "dnssec",
)


def _whois_value(value: object):
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            pass
    if isinstance(value, (list, tuple, set)):
        normalized = []
        for item in value:
            converted = _whois_value(item)
            if converted is not None and converted not in normalized:
                normalized.append(converted)
        return sorted(normalized, key=lambda item: str(item).lower())
    if isinstance(value, (str, int, float, bool)):
        return str(value).strip()[:2000] if isinstance(value, str) else value
    return str(value).strip()[:2000]


def public_government_advisories(limit: int = 300) -> CollectorItems:
    """Collect unauthenticated CISA KEV, CISA alerts and NSA public advisories."""
    try:
        payload = gov_advisories_tentacle.collect_public_advisories(limit=limit)
        result = CollectorItems([{"key": "public_advisories", "value": payload}])
        result.source_errors = list(payload.get("source_errors") or [])
        return result
    except Exception as exc:
        log.warning("Government advisory collection failed: %s", type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("gov_advisories", exc)])




def sslbl_certificate_matches(fingerprints, cache_dir=None) -> CollectorItems:
    """Match stored TLS SHA-1 certificate fingerprints against public SSLBL."""
    try:
        payload = sslbl_tentacle.match_certificates(
            fingerprints, cache_dir=cache_dir
        )
        return CollectorItems(
            [{"key": "certificate_matches", "value": payload}],
            payload.get("source_errors") or [],
        )
    except Exception as exc:
        log.warning("SSLBL certificate lookup failed: %s", type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("sslbl_cert", exc)])


def osv_package_vulnerabilities(packages) -> CollectorItems:
    """Match installed package name/version inventory against OSV.dev."""
    try:
        payload = osv_tentacle.query_many(packages, limit=100)
        items = [
            {"key": "package_vulnerabilities", "asset_value": row["package"].get("purl") or (
                row["package"]["ecosystem"] + ":" + row["package"]["name"] + "@" + row["package"]["version"]
            ), "value": row}
            for row in (payload.get("items") or [])
            if isinstance(row, dict) and isinstance(row.get("package"), dict)
        ]
        return CollectorItems(items, payload.get("source_errors") or [])
    except Exception as exc:
        log.warning("OSV package lookup failed: %s", type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("osv", exc)])


def doh_crosscheck(domain: str) -> CollectorItems:
    """Compare A/AAAA answers from public Cloudflare and Google DoH resolvers."""
    try:
        payload = doh_tentacle.lookup(domain)
        return CollectorItems([{"key": "comparison", "value": payload}], payload.get("source_errors") or [])
    except Exception as exc:
        log.warning("DoH cross-check failed for %s: %s", domain, type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("doh", exc)])


def common_crawl_urls(domain: str, limit: int = 200) -> CollectorItems:
    """Discover archived URLs from the latest public Common Crawl index."""
    try:
        records = common_crawl_tentacle.historical_urls(domain, limit=limit)
        items = [
            {"key": "cdx", "asset_value": row["url"], "value": row}
            for row in records if isinstance(row, dict) and row.get("url")
        ]
        return CollectorItems(items)
    except Exception as exc:
        log.warning("Common Crawl lookup failed for %s: %s", domain, type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("common_crawl", exc)])


def vulnerability_enrichment(cve_ids) -> CollectorItems:
    """Enrich known CVE hints with public CIRCL records and FIRST EPSS scores."""
    try:
        payload = vulnerability_intel_tentacle.lookup_many(cve_ids, limit=20)
        items = [
            {"key": "enrichment", "asset_value": row["cve"], "value": row}
            for row in (payload.get("items") or [])
            if isinstance(row, dict) and row.get("cve")
        ]
        return CollectorItems(items, payload.get("source_errors") or [])
    except Exception as exc:
        log.warning("Public vulnerability enrichment failed: %s", type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("vuln_intel", exc)])


def public_feed_matches(ip_values, cache_dir=None) -> CollectorItems:
    """Correlate inventory IPs with public no-key feeds; never contact listed IPs."""
    try:
        payload = open_feeds_tentacle.collect_matches(
            ip_values, cache_dir=cache_dir
        )
        return CollectorItems(
            [{"key": "feed_report", "value": payload}],
            payload.get("source_errors") or [],
        )
    except Exception as exc:
        log.warning("Public IOC feed collection failed: %s", type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("public_feeds", exc)])

def team_cymru_ip_mappings(ip_values) -> CollectorItems:
    """Map a bounded IP inventory to public origin ASN/prefix metadata."""
    try:
        payload = team_cymru_tentacle.lookup_many(ip_values, limit=250)
        items = [
            {"key": "team_cymru", "asset_value": row["ip"], "value": row}
            for row in (payload.get("items") or [])
            if isinstance(row, dict) and row.get("ip")
        ]
        for ip_value in (payload.get("unmapped") or []):
            items.append({
                "key": "team_cymru",
                "asset_value": str(ip_value),
                "value": {
                    "ip": str(ip_value),
                    "unmapped": True,
                    "source": "team_cymru_ip_asn",
                    "service": "Team Cymru IP-to-ASN Mapping",
                },
            })
        return CollectorItems(items, payload.get("source_errors") or [])
    except Exception as exc:
        log.warning("Team Cymru bulk IP-to-ASN lookup failed: %s", type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("team_cymru", exc)])


def domain_whois(domain: str) -> CollectorItems:
    """Fetch only registration metadata; omit registrant and contact PII."""
    try:
        entry = whois_tentacle.whois.whois(domain, timeout=10)
        normalized = {}
        for field in _WHOIS_FIELDS:
            value = (
                entry.get(field)
                if isinstance(entry, dict)
                else getattr(entry, field, None)
            )
            converted = _whois_value(value)
            if converted not in (None, "", [], {}):
                normalized[field] = converted
        if not normalized:
            raise ValueError("WHOIS response contained no supported registration fields")
        nameservers = normalized.get("name_servers")
        if nameservers:
            normalized["name_servers"] = sorted({
                str(item).lower().rstrip(".")
                for item in (nameservers if isinstance(nameservers, list) else [nameservers])
                if item
            })
        return CollectorItems([{"key": "registration", "value": normalized}])
    except Exception as exc:
        log.warning("WHOIS lookup failed for %s: %s", domain, type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("whois", exc)])


def cpe_vulnerabilities(cpe: str) -> CollectorItems:
    """Enrich one observed CPE using NVD CVE API 2.0.

    Returned CVEs are NVD applicability matches, not proof that the
    corresponding host is exploitable; callers persist them as hints.
    """
    try:
        result = cve_tentacle.lookup_cpe(cpe, results_per_page=200)
        if not isinstance(result, dict):
            raise ValueError("NVD lookup returned a non-object result")
        return CollectorItems([{"key": "cves", "value": result}])
    except Exception as exc:
        log.warning("NVD CPE lookup failed for %s: %s", cpe[:100], type(exc).__name__)
        return CollectorItems(source_errors=[_source_error("nvd", exc)])


__all__ = [
    "CollectorItems", "certificate_names", "dns_records",
    "domain_registration", "domain_whois", "ip_intelligence",
    "cpe_vulnerabilities", "public_government_advisories",
    "vulnerability_enrichment", "public_feed_matches", "common_crawl_urls", "doh_crosscheck", "osv_package_vulnerabilities", "sslbl_certificate_matches", "team_cymru_ip_mappings",
]
