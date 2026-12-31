"""Persistent registry and health checks for AEGIS passive data sources.

Health checks query only public metadata endpoints using fixed, non-target
fixtures. Active HTTP/TLS collectors are never probed by this module.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import sqlite3
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List

from . import config

__all__ = ["REGISTRY", "ensure_registry", "refresh", "list_sources", "check_source"]

REGISTRY: List[Dict[str, Any]] = [
    {
        "name": "Local Certificate Transparency log mirror", "category": "certificate-transparency",
        "mode": "local", "requires_key": 0,
        "url": "https://www.gstatic.com/ct/log_list/v3/log_list.json",
        "license_note": "Public RFC6962 CT logs; use per-log cursors, obey operator rate limits and Retry-After, and retain only required local certificate metadata",
        "capabilities": ["CT-log-list", "get-sth", "get-entries", "SAN-index", "CN-index", "incremental-mirror"],
        "meta": {"collector": "ct_mirror", "api_key_required": False, "incremental": True},
    },
    {
        "name": "Certificate inventory and TLS verification",
        "category": "certificate-intelligence", "mode": "active",
        "requires_key": 0, "url": "",
        "license_note": "CT metadata is passive; TLS verification connects only to public A/AAAA addresses of names inside explicit operator-supplied root domains on one selected TLS port. Related out-of-root SAN names are graph-only and are never probed.",
        "capabilities": ["X.509-subject", "issuer", "serial", "SHA-256", "SHA-1", "SAN-DNS", "SAN-IP", "validity", "hostname-verification", "system-CA-validation", "TLS-version", "cipher", "OCSP-AIA-metadata", "CRL-metadata", "CT-correlation", "DNS-IP-correlation", "reverse-DNS", "local-ASN-correlation", "local-GeoIP", "SSLBL-correlation", "certificate-change-history"],
        "meta": {"collector": "certificate_intel", "api_key_required": False, "tls_port_default": 443, "root_scope_required": True, "external_san_probing": False, "revocation_fetch": False},
    },
    {
        "name": "crt.sh", "category": "certificate-transparency", "mode": "local",
        "requires_key": 0, "url": "",
        "license_note": "Local compatibility cache for previously imported crt.sh rows only; live per-domain queries are disabled; new collection uses the official CT log mirror",
        "capabilities": ["historical-cache-read", "subdomain-discovery"],
        "meta": {"collector": "crt_cache", "network_per_asset": False},
    },
    {
        "name": "DNS", "category": "dns", "mode": "passive", "requires_key": 0,
        "url": "", "license_note": "DNS protocol; respect resolver policy and query rate",
        "capabilities": ["A", "AAAA", "NS", "MX", "TXT", "CAA", "DNSSEC"],
        "meta": {
            "fixture": "example.com",
            "retry_policy": {
                "max_attempts": 2,
                "retryable": ["timeout", "temporary_no_response", "no_nameservers"],
                "non_retryable": ["nxdomain", "no_answer", "invalid_response"],
                "max_delay_seconds": 0.5,
                "retry_after": "not_applicable",
            },
            "absence_authoritative": True,
            "absence_authoritative_datasets": [
                "domain_dns_A_rrset", "domain_dns_AAAA_rrset"
            ],
            "negative_proof_classes": ["nxdomain_consensus", "nodata_consensus"],
        },
    },
    {
        "name": "DNS change history", "category": "dns-intelligence",
        "mode": "passive", "requires_key": 0, "url": "",
        "license_note": "Queries only explicitly supplied root domains and already-known in-scope names from local inventory/CT; resolver policy and query pacing apply",
        "capabilities": ["DNS-record-history", "TTL", "A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "CAA", "SRV", "DS", "DNSKEY", "temporal-graph"],
        "meta": {
            "collector": "dns_history", "api_key_required": False,
            "network_per_asset": False, "append_only_history": True,
            "retry_policy": {
                "max_attempts": 2,
                "retryable": ["timeout", "temporary_no_response", "no_nameservers"],
                "non_retryable": ["nxdomain", "no_answer", "invalid_response"],
                "max_delay_seconds": 0.5,
                "retry_after": "not_applicable",
            },
        },
    },
    {
        "name": "RIPE RIS MRT archive", "category": "routing-intelligence",
        "mode": "local", "requires_key": 0,
        "url": "https://www.ris.ripe.net/docs/mrt/",
        "license_note": "Public RIPE RIS MRT archives; archive schedule and collector availability are controlled by RIPE; retain source URL and timestamps",
        "capabilities": ["BGP-RIB", "BGP-UPDATE", "prefix-filtered", "MRT-local-parser", "resumable-archive-index", "origin-ASN-history"],
        "meta": {"collector": "bgp_ris_archive", "api_key_required": False, "network_per_asset": False, "parser": "pybgpkit-parser"},
    },
    {
        "name": "Local DB-IP City Lite GeoIP snapshot", "category": "geolocation",
        "mode": "local", "requires_key": 0,
        "url": "https://db-ip.com/db/download/ip-to-city-lite",
        "license_note": "Monthly public DB-IP Lite CSV, Creative Commons Attribution 4.0; reduced coverage/accuracy; application must attribute DB-IP.com and link https://db-ip.com where results are displayed or used",
        "capabilities": ["IPv4", "IPv6", "continent", "country", "region", "city", "latitude", "longitude", "offline-lookup"],
        "meta": {"collector": "local_geoip", "api_key_required": False, "network_per_asset": False, "attribution": "IP Geolocation by DB-IP", "attribution_url": "https://db-ip.com", "license": "CC BY 4.0"},
    },
    {
        "name": "Local NRO/RIR allocation statistics", "category": "routing",
        "mode": "local", "requires_key": 0,
        "url": "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats",
        "license_note": "Daily consolidated public delegated-extended records from the five RIRs; attribution and upstream file validation apply",
        "capabilities": ["IPv4-allocation", "IPv6-allocation", "ASN-allocation", "registry", "country", "allocation-date", "offline-lookup"],
        "meta": {"collector": "local_rir_stats", "api_key_required": False, "network_per_asset": False},
    },
    {
        "name": "Local IPtoASN snapshot", "category": "routing",
        "mode": "local", "requires_key": 0, "url": "https://iptoasn.com/data/ip2asn-combined.tsv.gz",
        "license_note": "Public-domain PDDL 1.0 combined IPv4/IPv6 ASN range database; download once for local SQLite lookups",
        "capabilities": ["origin-asn", "ip-range", "country-code", "asn-description", "offline-lookup"],
        "meta": {"collector": "local_ip2asn", "api_key_required": False, "network_per_asset": False, "snapshot_url": "https://iptoasn.com/data/ip2asn-combined.tsv.gz"},
    },
    {
        "name": "Government advisories", "category": "threat-intelligence",
        "mode": "passive", "requires_key": 0,
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "license_note": "Public CISA KEV, CISA alerts and NSA advisory catalogue; respect source terms",
        "capabilities": ["CISA-KEV", "CISA-alerts", "NSA-public-advisories", "CIA-FOIA-public-documents"],
        "meta": {"collector": "gov_advisories", "api_key_required": False},
    },
    {
        "name": "SSLBL Certificate Blacklist", "category": "tls-threat-intelligence",
        "mode": "passive", "requires_key": 0,
        "url": "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
        "license_note": "Public abuse.ch SSLBL SHA-1 certificate feed; no API key/account; feed updated every five minutes, do not fetch more often",
        "capabilities": ["tls-certificate-sha1", "botnet-c2-certificate", "listing-reason"],
        "meta": {"collector": "sslbl_cert", "api_key_required": False, "cache_ttl_seconds": 600, "publisher_min_refresh_seconds": 300},
    },
    {
        "name": "Local NVD 2.0 snapshot", "category": "vulnerability-intelligence",
        "mode": "local", "requires_key": 0, "url": "",
        "license_note": "Offline SQLite mirror imported from official NVD 2.0 bulk feeds; update is an explicit operator action",
        "capabilities": ["CVE", "CPE-applicability", "CVSS-v2-v3-v4", "offline-lookup"],
        "meta": {"collector": "local_vuln_db", "api_key_required": False, "network_per_asset": False},
    },
    {
        "name": "Local FIRST EPSS snapshot", "category": "vulnerability-intelligence",
        "mode": "local", "requires_key": 0, "url": "",
        "license_note": "Offline SQLite snapshot from FIRST daily full CSV; attribution requested",
        "capabilities": ["EPSS-probability", "EPSS-percentile", "daily-score", "offline-lookup"],
        "meta": {"collector": "local_vuln_db", "api_key_required": False, "network_per_asset": False},
    },
    {
        "name": "Local OSV full database snapshot", "category": "vulnerability-intelligence",
        "mode": "local", "requires_key": 0, "url": "https://storage.googleapis.com/osv-vulnerabilities/all.zip",
        "license_note": "Complete public OSV database ZIP across ecosystems; imported into local SQLite; ecosystem records retain original upstream licences and attribution",
        "capabilities": ["package-version-matching", "GHSA", "CVE", "OSV", "offline-lookup", "all-ecosystems"],
        "meta": {"collector": "local_osv", "api_key_required": False, "network_per_package": False},
    },
    {
        "name": "Tor Exit Relay List", "category": "network-context",
        "mode": "passive", "requires_key": 0,
        "url": "https://check.torproject.org/exit-addresses",
        "license_note": "Public TorDNSEL exit relay metadata; Tor usage is not malicious activity",
        "capabilities": ["tor-exit-ip", "anonymity-network-context"],
        "meta": {"collector": "public_feeds", "api_key_required": False, "cache_ttl_seconds": 3600},
    },
    {
        "name": "Emerging Threats Block IPs", "category": "threat-intelligence",
        "mode": "passive", "requires_key": 0,
        "url": "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
        "license_note": "Public aggregated firewall IP/CIDR list; upstream sources and publisher terms apply",
        "capabilities": ["ip-reputation", "cidr-reputation", "aggregated-threat-feed"],
        "meta": {"collector": "public_feeds", "api_key_required": False, "cache_ttl_seconds": 43200},
    },
    {
        "name": "Public IP reputation feeds", "category": "threat-intelligence",
        "mode": "passive", "requires_key": 0,
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
        "license_note": "IPsum (Unlicense daily public-domain IP overlap feed), CINS Army public 15k list, Feodo Tracker, Spamhaus DROP, FireHOL Level 1, ThreatHive, Blocklist.de and DShield feeds; attribution, upstream terms and documented download intervals apply",
        "capabilities": ["botnet-c2-ip", "malicious-ip", "CIDR-reputation"],
        "meta": {"collector": "public_feeds", "api_key_required": False, "feeds": ["IPsum (Unlicense)", "CINS Army (public 15k list)", "Feodo Tracker", "Spamhaus DROP", "FireHOL Level 1", "ThreatHive", "Blocklist.de all/ssh/apache/mail", "SANS DShield Top IPs and attacking /24 networks"], "min_refresh_seconds": {"ipsum": 86400, "feodo": 900, "blocklist_de": 1800, "dshield_topips": 3600, "dshield_topnets": 3600}},
    },
    {
        "name": "Local OSS reconnaissance tools", "category": "local-tools",
        "mode": "local", "requires_key": 0, "url": "",
        "license_note": "Local open-source binaries only; AEGIS does not configure third-party search-provider APIs",
        "capabilities": ["port-scanning", "passive-enumeration", "web-crawling", "tls-audit", "content-discovery"],
        "meta": {"collector": "tool_catalog", "api_key_required": False},
    },
    {
        "name": "Email policy", "category": "email-security", "mode": "passive",
        "requires_key": 0, "url": "",
        "license_note": "DNS TXT/MX metadata queries; respect resolver policy",
        "capabilities": ["SPF", "DKIM", "DMARC", "MTA-STS"],
        "meta": {
            "fixture": "example.com",
            "dependency": "dnspython",
            "retry_policy": {
                "max_attempts": 2,
                "retryable": ["timeout", "temporary_no_response", "no_nameservers"],
                "non_retryable": ["nxdomain", "no_answer", "invalid_response"],
                "max_delay_seconds": 0.5,
                "retry_after": "not_applicable",
            },
            # Only exact SPF/DMARC TXT consensus datasets may prove that the
            # corresponding policy-missing finding is absent. The aggregate
            # email-policy/DKIM dataset is deliberately not authoritative.
            "absence_authoritative": True,
            "absence_authoritative_datasets": [
                "domain_email_spf", "domain_email_dmarc"
            ],
            "negative_proof_classes": [
                "spf_policy_present_consensus",
                "dmarc_policy_present_consensus",
            ],
        },
    },
    {
        "name": "HTTP/TLS probes", "category": "probe", "mode": "active", "requires_key": 0,
        "url": "", "license_note": "Operator-selected active metadata probes; no scope gate",
        "capabilities": ["http", "tls"], "meta": {"check": "operator-selected"},
    },
    {
        "name": "Network scan", "category": "probe", "mode": "active", "requires_key": 0,
        "url": "", "license_note": "Operator-selected bounded top-1000 TCP probe",
        "capabilities": ["tcp-ports", "service-detection"],
        "meta": {"dependencies": ["naabu", "nmap"], "check": "binary-availability"},
    },
    {
        "name": "DNS brute", "category": "subdomain-discovery", "mode": "active",
        "requires_key": 0, "url": "",
        "license_note": "Operator-selected DNS wordlist enumeration",
        "capabilities": ["dns-wordlist"], "meta": {"check": "operator-selected"},
    },
    {
        "name": "Crawler", "category": "web-discovery", "mode": "active",
        "requires_key": 0, "url": "",
        "license_note": "Operator-selected same-origin crawl; robots.txt is enforced",
        "capabilities": ["same-origin-links", "bounded-html-evidence"],
        "meta": {"check": "operator-selected"},
    },
]


def _create_registry_table(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS source_registry (
            name TEXT PRIMARY KEY, category TEXT, mode TEXT,
            available INTEGER NOT NULL DEFAULT 0, version TEXT,
            last_ok REAL, last_error TEXT, requires_key INTEGER NOT NULL DEFAULT 0,
            license_note TEXT, capabilities TEXT, meta_json TEXT
        )
    """)


def ensure_registry(
    conn: sqlite3.Connection,
    registry: Iterable[Dict[str, Any]] | None = None,
) -> List[Dict[str, Any]]:
    """Upsert metadata without resetting previously recorded health."""
    entries = list(REGISTRY if registry is None else registry)
    _create_registry_table(conn)
    if registry is None:
        active_names = [source["name"] for source in entries]
        if active_names:
            placeholders = ",".join("?" for _ in active_names)
            conn.execute(
                f"DELETE FROM source_health WHERE source NOT IN ({placeholders})",
                tuple(active_names),
            )
            conn.execute(
                f"DELETE FROM source_registry WHERE name NOT IN ({placeholders})",
                tuple(active_names),
            )
    for source in entries:
        meta = dict(source.get("meta") or {})
        if source.get("url"):
            meta.setdefault("health_url", source["url"])
        conn.execute(
            """
            INSERT INTO source_registry
                (name,category,mode,available,version,last_ok,last_error,
                 requires_key,license_note,capabilities,meta_json)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(name) DO UPDATE SET
                category=excluded.category, mode=excluded.mode,
                requires_key=excluded.requires_key,
                license_note=excluded.license_note,
                capabilities=excluded.capabilities, meta_json=excluded.meta_json
            """,
            (
                source["name"], source.get("category"), source.get("mode", "passive"),
                int(source.get("available", 0)), source.get("version", "1"),
                source.get("last_ok"), source.get("last_error"),
                int(source.get("requires_key", 0)), source.get("license_note"),
                json.dumps(source.get("capabilities", []), ensure_ascii=False),
                json.dumps(meta, ensure_ascii=False),
            ),
        )
    return entries


def _http_check(url: str, timeout: float) -> tuple[bool, str]:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": getattr(config, "USER_AGENT", "AEGIS/0.2 (local-security-inventory)"),
            "Accept": "application/json, text/plain, */*",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(getattr(response, "status", response.getcode()))
            if 200 <= status < 300:
                response.read(4096)
                return True, f"HTTP {status}"
            return False, f"HTTP {status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {str(exc)[:180]}"


def check_source(source: Dict[str, Any], timeout: float = 8.0) -> tuple[bool, str]:
    """Check a source with a fixed public fixture, never an operator target."""
    name = str(source.get("name") or "")
    if name == "Certificate inventory and TLS verification":
        try:
            from .tentacles import certificate_intel
            snapshot = certificate_intel.status()
            return bool(snapshot.get("certificate_current") or snapshot.get("ct_inventory_records")), (
                f"TLS endpoints={snapshot.get('certificate_current', 0)}, "
                f"CT inventory={snapshot.get('ct_inventory_records', 0)}, "
                f"verification failures={snapshot.get('invalid_current', 0)}"
            )
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "DNS change history":
        try:
            from .tentacles import dns_history
            snapshot = dns_history.status()
            return bool(snapshot.get("history_events")), (
                f"DNS current records={snapshot.get('current_records', 0)}, "
                f"history events={snapshot.get('history_events', 0)}, "
                f"queries={snapshot.get('queries', 0)}"
            )
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "RIPE RIS MRT archive":
        try:
            from .tentacles import bgp_ris
            snapshot = bgp_ris.status()
            return bool(snapshot.get("events")), (
                f"BGP route events={snapshot.get('events', 0)}, "
                f"current routes={snapshot.get('routes_current', 0)}, "
                f"archives={snapshot.get('archives', {})}"
            )
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "Local Certificate Transparency log mirror":
        try:
            from .tentacles import ct_mirror
            snapshot = ct_mirror.status()
            return bool(snapshot.get("ready")), (
                f"selected CT logs={snapshot.get('logs_selected', 0)}, "
                f"certificates={snapshot.get('certificates', 0)}, "
                f"names={snapshot.get('names', 0)}, "
                f"caught up={snapshot.get('complete_to_reported_tree_size', False)}"
            )
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "crt.sh":
        try:
            from .tentacles import ct
            cache = ct.cache_status("example.com")
            if cache["status"] == "fresh":
                return True, f"CT cache fresh ({cache['age_seconds']} seconds); no live probe sent"
            if cache["status"] == "stale":
                return False, f"CT cache stale ({cache['age_seconds']} seconds); live probe skipped"
            return False, "CT cache empty/expired; doctor skips live crt.sh requests to respect source policy"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "Government advisories":
        return True, "public feeds configured; scan-time collection uses a 12-hour observation cache"
    if name in {
        "SSLBL Certificate Blacklist",
        "Tor Exit Relay List",
        "Emerging Threats Block IPs",
        "Public IP reputation feeds",
    }:
        try:
            from .tentacles import open_feeds, sslbl
            from pathlib import Path
            cache_dir = Path(config.DATA_DIR) / "public_feeds"
            if name == "SSLBL Certificate Blacklist":
                specifications = [sslbl.FEED]
            elif name == "Tor Exit Relay List":
                specifications = [next(item for item in open_feeds.FEEDS if item["slug"] == "tor_exit")]
            elif name == "Emerging Threats Block IPs":
                specifications = [next(item for item in open_feeds.FEEDS if item["slug"] == "emerging_threats")]
            else:
                specifications = [
                    item for item in open_feeds.FEEDS
                    if item["slug"] not in {"tor_exit", "emerging_threats"}
                ]
            states = []
            for specification in specifications:
                body, state, error = open_feeds._get_feed(
                    specification, cache_dir, min(float(timeout), 15.0)
                )
                states.append((specification["slug"], state, error, body is not None))
            unavailable = [slug for slug, state, error, ok in states if not ok]
            stale = [slug for slug, state, error, ok in states if error and ok]
            if unavailable:
                return False, "unavailable feeds: " + ", ".join(unavailable[:8])
            if stale:
                return False, "using stale cached feeds: " + ", ".join(stale[:8])
            return True, f"{len(states)} feeds available from local cache or TTL-approved refresh"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name in {"Local NVD 2.0 snapshot", "Local FIRST EPSS snapshot"}:
        try:
            from .tentacles import local_vuln_db
            snapshot = local_vuln_db.status()
            if name == "Local NVD 2.0 snapshot":
                count = snapshot.get("nvd_cves", 0)
                return bool(count), f"local NVD records: {count}"
            count = snapshot.get("epss_scores", 0)
            return bool(count), f"local EPSS scores: {count}"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:180]}"
    if name == "Local DB-IP City Lite GeoIP snapshot":
        try:
            from .tentacles import local_geoip
            snapshot = local_geoip.status()
            return bool(snapshot.get("ready")), (
                f"local GeoIP ranges={snapshot.get('ranges', 0)}, "
                f"release={snapshot.get('release') or 'unknown'}"
            )
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "Local NRO/RIR allocation statistics":
        try:
            from .tentacles import rir_stats
            snapshot = rir_stats.status()
            return bool(snapshot.get("ready")), f"local RIR allocation records: {snapshot.get('records', 0)}"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "Local IPtoASN snapshot":
        try:
            from .tentacles import local_ip_asn
            snapshot = local_ip_asn.status()
            return bool(snapshot.get("ready")), f"local IP ranges: {snapshot.get('ranges', 0)}"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "Local OSV full database snapshot":
        try:
            from .tentacles import local_osv_db
            snapshot = local_osv_db.status()
            return bool(snapshot.get("ready")), (
                f"local OSV vulnerabilities={snapshot.get('vulnerabilities', 0)}, "
                f"ecosystems={snapshot.get('ecosystems', 0)}"
            )
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "Local OSS reconnaissance tools":
        try:
            from .tentacles.tool_catalog import installed
            tools = installed()
            return (True, f"{len(tools)} local OSS tools available") if tools else (False, "no optional reconnaissance binaries installed locally")
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if str(source.get("mode") or "passive") == "active":
        # Active source health is strictly local capability detection. Never
        # connect to an operator target or send a probe from this code path.
        if name == "HTTP/TLS probes":
            return True, "Python HTTP/TLS probe modules available; no target request sent"
        if name == "Network scan":
            available = [tool for tool in ("naabu", "nmap") if shutil.which(tool)]
            return (
                (True, "local scanner binaries available: " + ", ".join(available))
                if available else
                (False, "neither naabu nor nmap is installed locally")
            )
        if name == "DNS brute":
            if importlib.util.find_spec("dns") is None:
                return False, "dnspython dependency is not installed locally"
            return True, "dnspython dependency available; no DNS target query sent"
        if name == "Crawler":
            missing = [
                module for module in ("httpx", "bs4")
                if importlib.util.find_spec(module) is None
            ]
            return (
                (False, "missing local dependencies: " + ", ".join(missing))
                if missing else
                (True, "crawler dependencies available; no target request sent")
            )
        return False, "no local capability check is defined; no target request sent"
    if name == "DNS":
        try:
            import dns.resolver
            answer = dns.resolver.resolve("example.com", "A", lifetime=timeout)
            return bool(list(answer)), "system DNS resolver responded"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:180]}"
    if name == "Email policy":
        try:
            import dns.resolver
            answer = dns.resolver.resolve("example.com", "TXT", lifetime=timeout)
            return bool(list(answer)), "DNS TXT query succeeded"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:180]}"
    url = source.get("url")
    if not url:
        return False, "no health-check endpoint configured"
    return _http_check(str(url), timeout)


def source_contract(source: Dict[str, Any]) -> Dict[str, Any]:
    """Report source-contract completeness without inventing missing policy data."""
    meta = source.get("meta") if isinstance(source.get("meta"), dict) else {}
    missing: list[str] = []
    if not str(source.get("name") or "").strip():
        missing.append("name")
    if not str(source.get("category") or "").strip():
        missing.append("category")
    mode = str(source.get("mode") or "").strip().lower()
    if mode not in {"local", "passive", "active"}:
        missing.append("valid_mode")
    if not str(source.get("license_note") or "").strip():
        missing.append("license_or_terms_note")
    capabilities = source.get("capabilities")
    if not isinstance(capabilities, (list, tuple)) or not capabilities:
        missing.append("capabilities")

    health_defined = bool(
        meta.get("collector") or meta.get("fixture") or source.get("url")
        or meta.get("health_strategy") or meta.get("check")
    )
    if not health_defined:
        missing.append("health_strategy")

    refresh_defined = any(
        key in meta for key in (
            "cache_ttl_seconds", "min_refresh_seconds",
            "publisher_min_refresh_seconds", "refresh_interval_seconds",
            "manual_refresh", "refresh_policy", "incremental",
        )
    ) or mode == "local"
    if not refresh_defined:
        missing.append("refresh_policy")

    rate_defined = any(
        key in meta for key in (
            "rate_limit", "rate_limit_rps", "min_interval_seconds",
            "publisher_min_refresh_seconds", "min_refresh_seconds",
        )
    )
    if not rate_defined and mode != "local":
        missing.append("rate_limit_or_publisher_interval")

    retry_defined = any(
        key in meta for key in (
            "retry_policy", "retry_max_attempts", "uses_shared_backoff",
        )
    )
    if not retry_defined:
        missing.append("retry_policy")

    terms_reviewed = bool(
        meta.get("license_reviewed_at") or meta.get("terms_reviewed_at")
    )
    if not terms_reviewed:
        missing.append("terms_review_date")

    return {
        "status": "complete" if not missing else "partial",
        "complete": not missing,
        "missing": missing,
        "health_strategy": (
            meta.get("health_strategy")
            or ("local_snapshot_or_capability" if mode == "local"
                else "fixed_fixture_or_public_metadata" if mode == "passive"
                else "local_capability_only")
            if health_defined else None
        ),
        "timeout_seconds": meta.get("timeout_seconds", config.HTTP_TIMEOUT),
        "refresh_policy": (
            meta.get("refresh_policy")
            or meta.get("cache_ttl_seconds")
            or meta.get("min_refresh_seconds")
            or meta.get("publisher_min_refresh_seconds")
            or ("operator_managed" if mode == "local" else None)
        ),
        "retry_policy": meta.get("retry_policy"),
        "terms_reviewed_at": meta.get("license_reviewed_at") or meta.get("terms_reviewed_at"),
    }


def _health_failure_class(note: str) -> str:
    value = str(note or "").casefold()
    if "429" in value or "rate limit" in value or "ratelimit" in value or "retry-after" in value:
        return "rate_limited"
    if "timeout" in value or "timed out" in value:
        return "timeout"
    if "ssl" in value or "certificate" in value or "tls" in value:
        return "tls_error"
    if "http " in value or "status" in value:
        return "http_error"
    if "missing" in value or "not installed" in value or "not configured" in value:
        return "dependency_or_configuration"
    if "stale" in value or "partial" in value or "incomplete" in value:
        return "stale_or_partial_data"
    return "adapter_unavailable"


def _health_status(ok: bool, note: str) -> str:
    if ok:
        return "healthy"
    value = str(note or "").casefold()
    if any(marker in value for marker in ("stale", "partial", "incomplete", "using cached")):
        return "degraded"
    return "unavailable"


def _health_check_mode(source: Dict[str, Any]) -> str:
    mode = str(source.get("mode") or "passive").lower()
    if mode == "local":
        return "local_snapshot_or_capability"
    if mode == "active":
        return "local_capability_only"
    return "fixed_fixture_or_public_metadata"


def _save_health(
    conn: sqlite3.Connection,
    source_name: str,
    ok: bool,
    note: str,
    checked: float,
    *,
    latency_ms: float | None = None,
    check_mode: str = "unknown",
    failure_class: str | None = None,
) -> None:
    status = _health_status(ok, note)
    conn.execute(
        """
        UPDATE source_registry
        SET available=?, last_ok=CASE WHEN ?=1 THEN ? ELSE last_ok END,
            last_error=?
        WHERE name=?
        """,
        (int(ok), int(ok), checked, None if ok else note, source_name),
    )
    conn.execute(
        """
        INSERT INTO source_health(source,ok,checked,note) VALUES(?,?,?,?)
        ON CONFLICT(source) DO UPDATE SET
            ok=excluded.ok, checked=excluded.checked, note=excluded.note
        """,
        (source_name, int(ok), checked, note),
    )
    conn.execute(
        """INSERT INTO source_health_event(
               source,checked,status,ok,latency_ms,check_mode,failure_class,note
           ) VALUES(?,?,?,?,?,?,?,?)""",
        (
            source_name, float(checked), status, int(ok),
            max(0.0, float(latency_ms)) if latency_ms is not None else None,
            str(check_mode or "unknown"),
            failure_class or (None if ok else _health_failure_class(note)),
            str(note or "")[:500],
        ),
    )


def refresh(
    conn: sqlite3.Connection,
    registry: Iterable[Dict[str, Any]] | None = None,
    *,
    network: bool = False,
    timeout: float = 8.0,
) -> List[Dict[str, Any]]:
    """Refresh metadata; optional network mode checks documented passive APIs.

    network=False performs no network calls. Network checks use fixed example
    fixtures and never contact assets added by the operator. Unexpected adapter
    exceptions are isolated per source and written as a failed health event.
    """
    entries = list(REGISTRY if registry is None else registry)
    ensure_registry(conn, entries)
    if network:
        for source in entries:
            started = time.monotonic()
            try:
                # Active sources are checked through local capability detection,
                # never by probing an operator target.
                ok, note = check_source(source, timeout=timeout)
            except Exception as exc:
                ok = False
                note = f"{type(exc).__name__}: source health adapter raised unexpectedly"
            latency_ms = (time.monotonic() - started) * 1000.0
            failure_class = None if ok else _health_failure_class(note)
            _save_health(
                conn, source["name"], bool(ok), str(note)[:500], time.time(),
                latency_ms=latency_ms,
                check_mode=_health_check_mode(source),
                failure_class=failure_class,
            )
        conn.commit()
    return list_sources(conn)


def list_sources(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    _create_registry_table(conn)
    rows = conn.execute(
        """SELECT sr.*, sh.ok health_ok, sh.checked last_checked, sh.note health_note
           FROM source_registry sr
           LEFT JOIN source_health sh ON sh.source=sr.name
           ORDER BY sr.name"""
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        try:
            item["capabilities"] = json.loads(item.get("capabilities") or "[]")
        except (TypeError, json.JSONDecodeError):
            item["capabilities"] = []
        try:
            item["meta"] = json.loads(item.get("meta_json") or "{}")
        except (TypeError, json.JSONDecodeError):
            item["meta"] = {}
        latest_event = conn.execute(
            """SELECT id,status,latency_ms,check_mode,failure_class
               FROM source_health_event
               WHERE source=? ORDER BY checked DESC,id DESC LIMIT 1""",
            (item["name"],),
        ).fetchone()
        item["health_event"] = dict(latest_event) if latest_event else None
        item["contract"] = source_contract({
            "name": item.get("name"),
            "category": item.get("category"),
            "mode": item.get("mode"),
            "license_note": item.get("license_note"),
            "capabilities": item.get("capabilities"),
            "url": item.get("meta", {}).get("health_url"),
            "meta": item.get("meta"),
        })
        result.append(item)
    return result


def list_health_history(
    conn: sqlite3.Connection,
    source_name: str,
    *,
    limit: int = 50,
    before_id: int | None = None,
) -> dict[str, Any]:
    bounded = max(1, min(int(limit), 250))
    params: list[Any] = [str(source_name)]
    condition = "source=?"
    if before_id is not None:
        condition += " AND id<?"
        params.append(int(before_id))
    rows = conn.execute(
        f"""SELECT id,source,checked,status,ok,latency_ms,check_mode,
                   failure_class,note
            FROM source_health_event
            WHERE {condition}
            ORDER BY id DESC LIMIT ?""",
        (*params, bounded + 1),
    ).fetchall()
    items = [dict(row) for row in rows[:bounded]]
    return {
        "source": str(source_name),
        "items": items,
        "limit": bounded,
        "has_more": len(rows) > bounded,
        "next_before_id": items[-1]["id"] if len(rows) > bounded and items else None,
    }
