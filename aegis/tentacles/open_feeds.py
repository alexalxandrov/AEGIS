"""Public IP reputation feeds that do not require API keys or accounts.

Feeds are used only for exact-IP/CIDR correlation with inventory already in
AEGIS. No listed address is contacted. Downloaded data is cached on disk so
feed operators are not queried on every scan.
"""
from __future__ import annotations

import ipaddress
from email.utils import parsedate_to_datetime
import json
import time
from pathlib import Path
from typing import Any

import requests

from .. import config

USER_AGENT = getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0")
MAX_FEED_BYTES = 64 * 1024 * 1024
FEEDS = (
    {
        "name": "IPsum (30+ upstream lists)",
        "slug": "ipsum",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        "format": "ip_count",
        "ttl": 24 * 60 * 60,
        "description": "Daily public-domain IP feed aggregated from 30+ public lists; occurrence count is list overlap, not probability or event severity",
        "attribution": "stamparm/IPsum, Unlicense; https://github.com/stamparm/ipsum",
    },
    {
        "name": "CINS Army",
        "slug": "cins_army",
        "url": "https://cinsscore.com/list/ci-badguys.txt",
        "format": "ip",
        "ttl": 24 * 60 * 60,
        "description": "Public CINS Army community list, capped at 15,000 IPs; this is not the full Sentinel CINS Active Threat Intelligence service",
        "attribution": "CINS / Sentinel IPS; publisher permits parsing and use of this public text list",
    },
    {
        "name": "Feodo Tracker",
        "slug": "feodo",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
        "format": "json",
        "ttl": 15 * 60,
        "description": "Recent botnet C2 IP indicators; feed can legitimately be empty",
        "attribution": "abuse.ch Feodo Tracker",
    },
    {
        "name": "Spamhaus DROP",
        "slug": "spamhaus_drop",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "format": "cidr",
        "ttl": 24 * 60 * 60,
        "description": "DROP network ranges; download cache is at least 24 hours",
        "attribution": "The Spamhaus Project",
    },
    {
        "name": "FireHOL Level 1",
        "slug": "firehol_level1",
        "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "format": "cidr",
        "ttl": 24 * 60 * 60,
        "description": "Aggregated basic IP reputation netset; includes upstream feeds and can contain false positives",
        "attribution": "FireHOL and the respective upstream list maintainers",
    },
    {
        "name": "Blocklist.de (48h attackers)",
        "slug": "blocklist_de",
        "url": "https://lists.blocklist.de/lists/all.txt",
        "format": "ip",
        "ttl": 30 * 60,
        "description": "IPs reported attacking Blocklist.de customers and partners in the past 48 hours; community reports may include false positives",
        "attribution": "Blocklist.de; list metadata says generated every 30 minutes",
    },
    {
        "name": "Blocklist.de SSH attackers",
        "slug": "blocklist_de_ssh",
        "url": "https://lists.blocklist.de/lists/ssh.txt",
        "format": "ip", "ttl": 30 * 60,
        "description": "IPs reported for SSH attacks in Blocklist.de rolling 48-hour export",
        "attribution": "Blocklist.de; report data and list supplied as-is",
    },
    {
        "name": "Blocklist.de Apache attackers",
        "slug": "blocklist_de_apache",
        "url": "https://lists.blocklist.de/lists/apache.txt",
        "format": "ip", "ttl": 30 * 60,
        "description": "IPs reported for Apache/web attacks in Blocklist.de rolling 48-hour export",
        "attribution": "Blocklist.de; report data and list supplied as-is",
    },
    {
        "name": "Blocklist.de Mail attackers",
        "slug": "blocklist_de_mail",
        "url": "https://lists.blocklist.de/lists/mail.txt",
        "format": "ip", "ttl": 30 * 60,
        "description": "IPs reported for mail/Postfix attacks in Blocklist.de rolling 48-hour export",
        "attribution": "Blocklist.de; report data and list supplied as-is",
    },
    {
        "name": "SANS DShield Top Attacking Networks",
        "slug": "dshield_topnets",
        "url": "https://feeds.dshield.org/feeds/block.txt",
        "format": "dshield_cidr", "ttl": 60 * 60,
        "description": "Top 20 attacking /24 networks seen over the previous three days; network-level indicator with broad false-positive potential",
        "attribution": "SANS Technology Institute / Internet Storm Center; attribution required, do not resell",
    },
    {
        "name": "SANS DShield Top IPs",
        "slug": "dshield_topips",
        "url": "https://feeds.dshield.org/feeds/topips.txt",
        "format": "ip",
        "ttl": 60 * 60,
        "description": "Top 100 IP addresses observed by the DShield Internet Storm Center",
        "attribution": "SANS Technology Institute / Internet Storm Center; do not resell data",
    },
    {
        "name": "Tor Exit Relays (context only)",
        "slug": "tor_exit",
        "url": "https://check.torproject.org/exit-addresses",
        "format": "tor_exit",
        "ttl": 60 * 60,
        "description": "Current Tor exit relay IPs; this is an anonymity-network classification, not a malicious-IP list",
        "attribution": "The Tor Project; https://check.torproject.org/exit-addresses",
    },
    {
        "name": "Emerging Threats Block IPs",
        "slug": "emerging_threats",
        "url": "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
        "format": "cidr",
        "ttl": 12 * 60 * 60,
        "description": "Aggregated firewall IP/CIDR list from Emerging Threats; overlaps with DShield, Spamhaus and abuse.ch sources",
        "attribution": "Emerging Threats / Proofpoint; observe published feed terms",
    },
    {
        "name": "ThreatHive",
        "slug": "threathive",
        "url": "https://threathive.net/hiveblocklist.txt",
        "format": "ip",
        "ttl": 60 * 60,
        "description": "Community IP blocklist (CC BY 4.0)",
        "attribution": "ThreatHive, CC BY 4.0",
    },
)


def _read_cache(path: Path, ttl: int):
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
        age = max(0.0, time.time() - float(stored["fetched_at"]))
        if age < ttl and isinstance(stored.get("body"), str):
            return stored["body"], age, True
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        pass
    return None, None, False


def _download(url: str, timeout: float = 15.0) -> str:
    response = requests.get(
        url,
        timeout=(5, timeout),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"},
        stream=True,
    )
    try:
        response.raise_for_status()
        content = bytearray()
        for chunk in response.iter_content(65536):
            if not chunk:
                continue
            content.extend(chunk)
            if len(content) > MAX_FEED_BYTES:
                raise ValueError(f"feed exceeds {MAX_FEED_BYTES} bytes")
        return bytes(content).decode("utf-8-sig", errors="replace")
    finally:
        response.close()



def _publisher_retry_after(exc: Exception, fallback_seconds: int) -> int:
    """Return the publisher's Retry-After interval, preserving HTTP-date values."""
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", {}) or {}
    value = headers.get("Retry-After")
    if value is not None:
        try:
            return max(1, int(float(value)))
        except (TypeError, ValueError, OverflowError):
            try:
                return max(1, int(parsedate_to_datetime(str(value)).timestamp() - time.time()))
            except (TypeError, ValueError, OverflowError):
                pass
    return max(1, int(fallback_seconds))


def _get_feed(spec: dict, cache_dir: Path, timeout: float):
    path = cache_dir / (spec["slug"] + ".json")
    retry_path = cache_dir / (spec["slug"] + ".retry.json")
    body, age, fresh = _read_cache(path, int(spec["ttl"]))
    if fresh:
        return body, {
            "source": spec["slug"], "name": spec["name"], "status": "cached",
            "entries": None, "cache_age_seconds": round(age, 1),
            "attribution": spec["attribution"],
        }, None

    stale_body = None
    stale_fetched_at = None
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(stored.get("body"), str):
            stale_body = stored["body"]
            stale_fetched_at = float(stored.get("fetched_at") or 0)
    except Exception:
        stale_body = None
        stale_fetched_at = None

    retry_after = 0.0
    retry_error = "upstream refresh recently failed"
    try:
        retry_state = json.loads(retry_path.read_text(encoding="utf-8"))
        retry_after = float(retry_state.get("retry_after") or 0)
        retry_error = str(retry_state.get("error") or retry_error)
    except Exception:
        pass
    now = time.time()
    if retry_after > now:
        remaining = int(retry_after - now)
        status = {
            "source": spec["slug"], "name": spec["name"],
            "status": "stale-cache" if stale_body is not None else "backoff",
            "entries": None, "cache_age_seconds": (
                round(max(0.0, now - stale_fetched_at), 1)
                if stale_fetched_at is not None else None
            ),
            "retry_after_seconds": remaining,
            "attribution": spec["attribution"],
        }
        error = {
            "source": spec["slug"], "error": "RefreshBackoff",
            "message": f"{retry_error}; next attempt in {remaining}s",
        }
        return stale_body, status, error

    try:
        body = _download(spec["url"], timeout=timeout)
        cache_dir.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps({"fetched_at": time.time(), "body": body}, ensure_ascii=False),
            encoding="utf-8",
        )
        temporary.replace(path)
        retry_path.unlink(missing_ok=True)
        return body, {
            "source": spec["slug"], "name": spec["name"], "status": "fresh",
            "entries": None, "cache_age_seconds": 0,
            "attribution": spec["attribution"],
        }, None
    except Exception as exc:
        # Persist publisher Retry-After when present; do not retry a feed early.
        retry_seconds = _publisher_retry_after(
            exc, min(max(int(spec["ttl"]) // 4, 300), 3600)
        )
        retry_path.parent.mkdir(parents=True, exist_ok=True)
        retry_temporary = retry_path.with_suffix(".tmp")
        retry_temporary.write_text(
            json.dumps({
                "failed_at": now,
                "retry_after": time.time() + retry_seconds,
                "error": type(exc).__name__,
            }),
            encoding="utf-8",
        )
        retry_temporary.replace(retry_path)
        if stale_body is not None:
            return stale_body, {
                "source": spec["slug"], "name": spec["name"], "status": "stale-cache",
                "entries": None,
                "cache_age_seconds": round(max(0.0, now - (stale_fetched_at or now)), 1),
                "retry_after_seconds": retry_seconds,
                "attribution": spec["attribution"],
            }, {
                "source": spec["slug"], "error": type(exc).__name__,
                "message": f"refresh failed; using cached feed; retry after {retry_seconds}s: {str(exc)[:160]}",
            }
        return None, {
            "source": spec["slug"], "name": spec["name"], "status": "unavailable",
            "entries": 0, "cache_age_seconds": None,
            "retry_after_seconds": retry_seconds,
            "attribution": spec["attribution"],
        }, {
            "source": spec["slug"], "error": type(exc).__name__,
            "message": f"{str(exc)[:180]}; retry after {retry_seconds}s",
        }


def _feed_indicators(spec: dict, body: str) -> tuple[set[str], list[tuple[Any, str]]]:
    exact: set[str] = set()
    networks = []
    if spec["format"] == "json":
        try:
            rows = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ValueError("Feodo JSON feed is malformed") from exc
        if not isinstance(rows, list):
            raise ValueError("Feodo JSON feed must be an array")
        for row in rows:
            if not isinstance(row, dict):
                continue
            raw = str(row.get("ip_address") or "").strip()
            try:
                exact.add(str(ipaddress.ip_address(raw)))
            except ValueError:
                continue
    else:
        count = 0
        for line in body.splitlines():
            raw = line.strip()
            if not raw or raw.startswith(("#", ";")):
                continue
            raw = raw.split(";", 1)[0].strip()
            if spec["format"] == "ip":
                # Some public IP feeds append reverse-DNS hostnames after tabs.
                raw = raw.split()[0] if raw.split() else ""
            if spec["format"] == "tor_exit":
                columns = raw.split()
                if len(columns) >= 2 and columns[0] == "ExitAddress":
                    try:
                        exact.add(str(ipaddress.ip_address(columns[1])))
                        count += 1
                    except ValueError:
                        pass
                continue
            if spec["format"] == "dshield_cidr":
                # DShield block.txt is TSV: start_ip, end_ip, prefix, ...
                columns = raw.split()
                if len(columns) < 3:
                    continue
                try:
                    start_ip = ipaddress.ip_address(columns[0])
                    end_ip = ipaddress.ip_address(columns[1])
                    prefix = int(columns[2])
                    network = ipaddress.ip_network(f"{start_ip}/{prefix}", strict=False)
                    if (
                        start_ip.version != end_ip.version
                        or network.network_address != start_ip
                        or network.broadcast_address != end_ip
                    ):
                        continue
                    networks.append((network, str(network)))
                except (ValueError, TypeError):
                    continue
                count += 1
                continue
            try:
                if "/" in raw:
                    networks.append((ipaddress.ip_network(raw, strict=False), raw))
                else:
                    exact.add(str(ipaddress.ip_address(raw)))
            except ValueError:
                continue
            count += 1
    return exact, networks



def _feed_ip_counts(body: str) -> dict[str, int]:
    """Parse IPsum IP/count rows; counts are source-list overlap, not scores."""
    counts = {}
    for line in (body or '').splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        columns = raw.split()
        if len(columns) < 2:
            continue
        try:
            address = ipaddress.ip_address(columns[0])
            count = int(columns[1])
        except (ValueError, TypeError):
            continue
        if not address.is_global or count < 1 or count > 100:
            continue
        counts[str(address)] = count
    return counts
def collect_matches(
    ip_values,
    *,
    cache_dir: str | Path | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Match inventory IPs against unauthenticated public IP feeds."""
    targets = set()
    for value in ip_values or []:
        try:
            address = ipaddress.ip_address(str(value).strip())
            if address.is_global:
                targets.add(str(address))
        except ValueError:
            continue

    directory = Path(cache_dir or (Path(config.DATA_DIR) / "public_feeds")).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    result = {"matches": [], "feeds": [], "source_errors": []}
    parsed_feeds = []

    for spec in FEEDS:
        body, status, error = _get_feed(spec, directory, timeout)
        if error:
            result["source_errors"].append(error)
        if body is None:
            result["feeds"].append(status)
            continue
        try:
            source_counts = _feed_ip_counts(body) if spec["format"] == "ip_count" else {}
            if spec["format"] == "ip_count":
                exact, networks = set(source_counts), []
            else:
                exact, networks = _feed_indicators(spec, body)
            status["entries"] = len(exact) + len(networks)
            parsed_feeds.append((spec, exact, networks, source_counts))
        except Exception as exc:
            status["status"] = "invalid-feed"
            result["source_errors"].append({
                "source": spec["slug"], "error": type(exc).__name__,
                "message": str(exc)[:240],
            })
        result["feeds"].append(status)

    # Build local prefix indexes once. A naïve target × network loop becomes
    # quadratic on large public feeds; prefix-length lookup is O(32/128) per IP.
    exact_index: dict[str, list[tuple[dict, str, dict]]] = {}
    network_index: dict[int, dict[int, dict[int, list[tuple[dict, str]]]]] = {
        4: {}, 6: {},
    }
    for spec, exact, networks, source_counts in parsed_feeds:
        for ip_value in exact:
            exact_index.setdefault(ip_value, []).append((spec, ip_value, source_counts))
        for network, original in networks:
            family = network.version
            prefix = network.prefixlen
            address = int(network.network_address)
            family_index = network_index[family]
            prefix_index = family_index.setdefault(prefix, {})
            prefix_index.setdefault(address, []).append((spec, original))

    for ip_value in sorted(targets):
        address = ipaddress.ip_address(ip_value)
        for spec, indicator, source_counts in exact_index.get(ip_value, []):
            match = {
                "ip": ip_value, "source": spec["slug"],
                "feed": spec["name"], "indicator": indicator,
                "detail": spec["description"],
                "attribution": spec["attribution"],
            }
            if ip_value in source_counts:
                match["source_count"] = source_counts[ip_value]
            result["matches"].append(match)

        bits = address.max_prefixlen
        value = int(address)
        for prefix, prefix_index in network_index[address.version].items():
            host_bits = bits - prefix
            mask = ((1 << bits) - 1) ^ ((1 << host_bits) - 1) if host_bits else (1 << bits) - 1
            network_address = value & mask
            for spec, original in prefix_index.get(network_address, []):
                result["matches"].append({
                    "ip": ip_value, "source": spec["slug"],
                    "feed": spec["name"], "indicator": original,
                    "detail": spec["description"],
                    "attribution": spec["attribution"],
                })
    result["matches"].sort(key=lambda row: (row["ip"], row["source"], row["indicator"]))
    return result


__all__ = ["FEEDS", "collect_matches"]
