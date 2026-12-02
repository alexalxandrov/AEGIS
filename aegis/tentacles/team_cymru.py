"""Team Cymru public IP-to-ASN mapping via unauthenticated WHOIS TCP/43.

The community service is free and requires no account or API key. Bulk
requests are grouped by IP family and split into wire-safe chunks; all globally
routable inventory IPs are processed. The result is routing metadata, not geolocation.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Any

WHOIS_HOST = "whois.cymru.com"
WHOIS_PORT = 43
MAX_ADDRESSES = 250
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


def _normalize_ip(value: object) -> str | None:
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    if not address.is_global:
        return None
    return str(address)


def _parse_record(line: str) -> dict[str, Any] | None:
    columns = [part.strip() for part in line.split("|")]
    if len(columns) < 7:
        return None
    asn_text, ip_text, prefix_text, cc, registry, allocated = columns[:6]
    as_name = "|".join(columns[6:]).strip()[:500]
    try:
        asn = int(asn_text)
        address = ipaddress.ip_address(ip_text)
        prefix = ipaddress.ip_network(prefix_text, strict=False)
    except (ValueError, TypeError):
        return None
    if not 1 <= asn <= 4294967295:
        return None
    if address.version != prefix.version or address not in prefix:
        return None
    country = cc.upper() if len(cc) == 2 and cc.isalpha() else None
    return {
        "ip": str(address),
        "asn": asn,
        "asn_label": f"AS{asn}",
        "prefix": str(prefix),
        "country_code": country,
        "registry": registry.lower()[:40] or None,
        "allocated": allocated[:20] or None,
        "asn_name": as_name or None,
        "source": "team_cymru_ip_asn",
        "service": "Team Cymru IP-to-ASN Mapping",
    }


def _query_family(addresses: list[str], *, timeout: float = 12.0) -> list[dict[str, Any]]:
    """Submit one bulk request for one address family and parse echoed results."""
    if not addresses:
        return []
    family = ipaddress.ip_address(addresses[0]).version
    if any(ipaddress.ip_address(value).version != family for value in addresses):
        raise ValueError("Team Cymru bulk request cannot mix IPv4 and IPv6")
    query = "begin\nverbose\n" + "\n".join(addresses) + "\nend\n"
    limit = max(1.0, min(float(timeout), 30.0))
    response = bytearray()
    with socket.create_connection((WHOIS_HOST, WHOIS_PORT), timeout=limit) as connection:
        connection.settimeout(limit)
        connection.sendall(query.encode("ascii"))
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            response.extend(chunk)
            if len(response) > MAX_RESPONSE_BYTES:
                raise ValueError("Team Cymru WHOIS response exceeds 2 MiB")
    decoded = bytes(response).decode("utf-8", errors="replace")
    parsed = []
    for line in decoded.splitlines():
        if not line.strip() or line.lstrip().startswith("#") or line.lower().startswith("as "):
            continue
        record = _parse_record(line)
        if record:
            parsed.append(record)
    allowed = set(addresses)
    by_ip = {}
    for record in parsed:
        if record["ip"] in allowed:
            by_ip[record["ip"]] = record
    return [by_ip[value] for value in addresses if value in by_ip]


def lookup_many(addresses, *, limit: int | None = None, timeout: float = 12.0) -> dict[str, Any]:
    """Map every unique public IP, splitting work into bounded wire batches.

    `limit` is retained as a backwards-compatible batch-size parameter;
    it never truncates the overall input inventory.
    """
    normalized = []
    seen = set()
    for value in addresses or []:
        ip_value = _normalize_ip(value)
        if ip_value and ip_value not in seen:
            seen.add(ip_value)
            normalized.append(ip_value)

    try:
        batch_size = max(1, min(int(limit or MAX_ADDRESSES), MAX_ADDRESSES))
    except (TypeError, ValueError):
        batch_size = MAX_ADDRESSES

    result: dict[str, Any] = {
        "items": [],
        "unmapped": [],
        "source_errors": [],
        "sources": ["Team Cymru IP-to-ASN Mapping"],
    }
    for family in (4, 6):
        selected = [value for value in normalized if ipaddress.ip_address(value).version == family]
        for offset in range(0, len(selected), batch_size):
            batch = selected[offset:offset + batch_size]
            try:
                found = _query_family(batch, timeout=timeout)
                result["items"].extend(found)
                returned = {row["ip"] for row in found}
                result["unmapped"].extend(value for value in batch if value not in returned)
            except Exception as exc:
                result["unmapped"].extend(batch)
                result["source_errors"].append({
                    "source": "team_cymru",
                    "error": type(exc).__name__,
                    "message": f"IPv{family} bulk batch {offset // batch_size + 1}: {str(exc)[:200]}",
                })
    result["unmapped"].sort()
    return result


__all__ = ["lookup_many", "WHOIS_HOST", "WHOIS_PORT", "MAX_ADDRESSES"]
