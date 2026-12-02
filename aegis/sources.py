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
        "name": "crt.sh", "category": "certificate-transparency", "mode": "passive",
        "requires_key": 0, "url": "https://crt.sh/?q=example.com&output=json",
        "license_note": "Public Certificate Transparency records; observe service usage policy",
        "capabilities": ["certificate-search", "subdomain-discovery"],
        "meta": {"fixture": "example.com"},
    },
    {
        "name": "DNS", "category": "dns", "mode": "passive", "requires_key": 0,
        "url": "", "license_note": "DNS protocol; respect resolver policy and query rate",
        "capabilities": ["A", "AAAA", "NS", "MX", "TXT", "CAA", "DNSSEC"],
        "meta": {"fixture": "example.com"},
    },
    {
        "name": "RDAP", "category": "registration", "mode": "passive", "requires_key": 0,
        "url": "https://rdap.org/domain/example.com",
        "license_note": "Public RDAP endpoint; subject to registry rate limits",
        "capabilities": ["registration", "nameservers", "events"],
        "meta": {"fixture": "example.com"},
    },
    {
        "name": "RIPEstat", "category": "routing", "mode": "passive", "requires_key": 0,
        "url": "https://stat.ripe.net/data/as-overview/data.json?resource=AS3333",
        "license_note": "Public RIPEstat API; respect API acceptable-use policy",
        "capabilities": ["asn", "routing", "prefix-overview"],
        "meta": {"fixture": "AS3333"},
    },
    {
        "name": "Wayback Machine", "category": "archive", "mode": "passive", "requires_key": 0,
        "url": "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&limit=1",
        "license_note": "Internet Archive CDX API; respect request limits",
        "capabilities": ["historical-url", "archived-hostnames"],
        "meta": {"fixture": "example.com"},
    },
    {
        "name": "Team Cymru IP-to-ASN mapping", "category": "routing",
        "mode": "passive", "requires_key": 0, "url": "https://www.team-cymru.com/ip-asn-mapping",
        "license_note": "Free Team Cymru community service; bulk WHOIS TCP/43 or DNS interface, no account/API key; group bulk queries and avoid excessive load",
        "capabilities": ["origin-asn", "bgp-prefix", "registry", "allocation-date", "asn-description"],
        "meta": {"collector": "team_cymru", "api_key_required": False, "cache_ttl_seconds": 14400, "max_addresses_per_query": 250},
    },
    {
        "name": "InternetDB", "category": "exposure-intelligence", "mode": "passive",
        "requires_key": 0, "url": "https://internetdb.shodan.io/1.1.1.1",
        "license_note": "Public InternetDB dataset lookup; this is not an active scan",
        "capabilities": ["ports-dataset", "cpes", "vulnerability-hints", "hostnames"],
        "meta": {"fixture": "1.1.1.1"},
    },
    {
        "name": "NVD", "category": "vulnerability-intelligence", "mode": "passive",
        "requires_key": 0,
        "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe%3A2.3%3Aa%3Aapache%3Ahttp_server%3A2.4.58%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A&isVulnerable=true&resultsPerPage=1",
        "license_note": "NVD public CVE/CPE data; respect documented request limits",
        "capabilities": ["CPE-applicability", "CVE", "CVSS-v2-v3-v4"],
        "meta": {"collector": "nvd", "optional_api_key_env": "NVD_API_KEY"},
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
        "name": "IPinfo Legacy Public API", "category": "ip-intelligence",
        "mode": "passive", "requires_key": 0,
        "url": "https://ipinfo.io/8.8.8.8/json",
        "license_note": "Unauthenticated legacy public endpoint; shared 1,000 requests/day per egress IP; IPinfo Lite is a separate token-required service",
        "capabilities": ["ip-hostname", "asn", "organization", "country"],
        "meta": {"collector": "ipinfo", "api_key_required": False, "daily_shared_limit": 1000, "cache_ttl_seconds": 604800, "per_scan_budget": 20},
    },
    {
        "name": "DNS-over-HTTPS", "category": "dns",
        "mode": "passive", "requires_key": 0,
        "url": "https://dns.google/resolve?name=example.com&type=A",
        "license_note": "Public Cloudflare, Google and Quad9 DNS-over-HTTPS; no account/key; resolver privacy and fair-use policies apply",
        "capabilities": ["A", "AAAA", "DNSSEC-AD", "resolver-consensus", "RFC8484-wire-format"],
        "meta": {"collector": "doh", "api_key_required": False, "cache_ttl_seconds": 43200},
    },
    {
        "name": "Common Crawl", "category": "archive",
        "mode": "passive", "requires_key": 0,
        "url": "https://index.commoncrawl.org/collinfo.json",
        "license_note": "Public web crawl index and data; respect robots, rate guidance and individual page rights",
        "capabilities": ["historical-url-discovery", "archive-index", "mime-timestamps"],
        "meta": {"collector": "common_crawl", "api_key_required": False, "cache_ttl_seconds": 604800},
    },
    {
        "name": "CIRCL Vulnerability-Lookup", "category": "vulnerability-intelligence",
        "mode": "passive", "requires_key": 0,
        "url": "https://vulnerability.circl.lu/api/cve/CVE-2010-3333",
        "license_note": "Public CIRCL, FIRST EPSS and GitHub GHSA data; GitHub anonymous API is rate-limited to 60 requests/hour per IP",
        "capabilities": ["CVE-record", "multi-source-advisories", "CWE", "CVSS"],
        "meta": {"collector": "vuln_intel", "api_key_required": False},
    },
    {
        "name": "FIRST EPSS", "category": "vulnerability-intelligence",
        "mode": "passive", "requires_key": 0,
        "url": "https://api.first.org/data/v1/epss?cve=CVE-2010-3333",
        "license_note": "Public daily EPSS API; attribution requested; use lookup rather than bulk sync",
        "capabilities": ["EPSS-probability", "EPSS-percentile", "daily-score"],
        "meta": {"collector": "vuln_intel", "api_key_required": False},
    },
    {
        "name": "GitHub Security Advisory Database", "category": "vulnerability-intelligence",
        "mode": "passive", "requires_key": 0,
        "url": "https://api.github.com/advisories?cve_id=CVE-2021-44228&per_page=1&type=reviewed",
        "license_note": "Public global advisories can be queried without authentication; anonymous REST budget is 60 requests/hour per egress IP",
        "capabilities": ["GHSA", "CVE", "CVSS", "affected-package-ranges"],
        "meta": {"collector": "vuln_intel", "api_key_required": False, "max_queries_per_scan": 5},
    },
    {
        "name": "OSV.dev", "category": "vulnerability-intelligence",
        "mode": "passive", "requires_key": 0, "url": "",
        "license_note": "Public OSV query and batch API; no authentication. Query requires package ecosystem/name/version",
        "capabilities": ["package-version-matching", "GHSA", "CVE", "OSV"],
        "meta": {"collector": "osv_packages", "api_key_required": False, "max_packages_per_batch": 100},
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
        "license_note": "Local open-source binaries; optional provider integrations may require credentials",
        "capabilities": ["port-scanning", "passive-enumeration", "web-crawling", "tls-audit", "content-discovery"],
        "meta": {"collector": "tool_catalog", "api_key_required": False},
    },
    {
        "name": "WHOIS", "category": "registration", "mode": "passive", "requires_key": 0,
        "url": "", "license_note": "WHOIS server policies and registrar terms apply",
        "capabilities": ["registration"], "meta": {"dependency": "python-whois"},
    },
    {
        "name": "Email policy", "category": "email-security", "mode": "passive",
        "requires_key": 0, "url": "",
        "license_note": "DNS TXT/MX metadata queries; respect resolver policy",
        "capabilities": ["SPF", "DKIM", "DMARC", "MTA-STS"],
        "meta": {"fixture": "example.com", "dependency": "dnspython"},
    },
    {
        "name": "subfinder", "category": "subdomain-discovery", "mode": "passive",
        "requires_key": 0, "url": "",
        "license_note": "Uses configured public data sources; observe their individual terms",
        "capabilities": ["subdomain-discovery"],
        "meta": {"dependency": "subfinder"},
    },
    {
        "name": "Assetfinder", "category": "subdomain-discovery", "mode": "passive",
        "requires_key": 0, "url": "",
        "license_note": "Local passive subdomain enumerator; no API key/account required; public source policies still apply",
        "capabilities": ["passive-subdomain-discovery", "subdomain-correlation"],
        "meta": {"dependency": "assetfinder", "collector": "assetfinder", "api_key_required": False},
    },
    {
        "name": "Amass", "category": "subdomain-discovery", "mode": "passive",
        "requires_key": 0, "url": "",
        "license_note": "Optional Amass passive enumeration; -passive mode only",
        "capabilities": ["passive-subdomain-discovery", "source-attribution"],
        "meta": {"dependency": "amass", "collector": "amass"},
    },
    {
        "name": "gau", "category": "archive", "mode": "passive",
        "requires_key": 0, "url": "",
        "license_note": "Local archive URL enumerator; no API key/account; archive providers may apply limits",
        "capabilities": ["historical-url-discovery", "subdomain-urls"],
        "meta": {"dependency": "gau", "collector": "gau", "api_key_required": False},
    },
    {
        "name": "waybackurls", "category": "archive", "mode": "passive",
        "requires_key": 0, "url": "",
        "license_note": "Local Internet Archive CDX URL enumerator; no API key/account; respect archive service policy",
        "capabilities": ["historical-url-discovery", "subdomain-urls"],
        "meta": {"dependency": "waybackurls", "collector": "waybackurls", "api_key_required": False},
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
    if name == "Team Cymru IP-to-ASN mapping":
        try:
            from .tentacles.team_cymru import lookup_many
            result = lookup_many(["8.8.8.8"], timeout=min(timeout, 8.0))
            if result.get("items"):
                return True, "public WHOIS TCP/43 responded; no account or API key"
            if result.get("source_errors"):
                item = result["source_errors"][0]
                return False, f"{item.get('error')}: {item.get('message', '')[:140]}"
            return False, "service returned no mapping for fixed public fixture 8.8.8.8"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {str(exc)[:160]}"
    if name == "OSV.dev":
        # Doctor does not fabricate a package target just to test this source.
        return True, "public no-auth API configured; a package/version is required for a meaningful query"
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
    if name == "WHOIS":
        if importlib.util.find_spec("whois") is None:
            return False, "python-whois dependency is not installed"
        return True, "python-whois dependency available; no WHOIS query sent"
    if name == "subfinder":
        return (True, "subfinder binary available") if shutil.which("subfinder") else (False, "subfinder binary is not installed")
    if name == "Assetfinder":
        return (True, "Assetfinder binary available; passive enumeration only") if shutil.which("assetfinder") else (False, "Assetfinder binary is not installed")
    if name == "gau":
        return (True, "gau binary available; passive archive URLs only") if shutil.which("gau") else (False, "gau binary is not installed")
    if name == "waybackurls":
        return (True, "waybackurls binary available; passive archive URLs only") if shutil.which("waybackurls") else (False, "waybackurls binary is not installed")
    if name == "Amass":
        return (True, "Amass binary available") if shutil.which("amass") else (False, "Amass binary is not installed")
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


def _save_health(
    conn: sqlite3.Connection, source_name: str, ok: bool, note: str, checked: float
) -> None:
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


def refresh(
    conn: sqlite3.Connection,
    registry: Iterable[Dict[str, Any]] | None = None,
    *,
    network: bool = False,
    timeout: float = 8.0,
) -> List[Dict[str, Any]]:
    """Refresh metadata; optional network mode checks documented passive APIs.

    network=False performs no network calls. Network checks use fixed example
    fixtures and never contact assets added by the operator.
    """
    entries = list(REGISTRY if registry is None else registry)
    ensure_registry(conn, entries)
    if network:
        for source in entries:
            # Passive services use fixed public fixtures; active collectors
            # only inspect local dependencies/binaries and never probe targets.
            ok, note = check_source(source, timeout=timeout)
            _save_health(conn, source["name"], ok, note, time.time())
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
        result.append(item)
    return result
