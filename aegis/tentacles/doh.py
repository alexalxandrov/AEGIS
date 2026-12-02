"""Keyless DNS-over-HTTPS cross-check using Cloudflare, Google and Quad9.

Only A/AAAA metadata is queried. Quad9 uses the standard RFC 8484 wire format.
No API keys, cookies, account tokens or operator-specific resolver settings are used.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

import requests

from .. import config

PROVIDERS = {
    "cloudflare": {
        "url": "https://cloudflare-dns.com/dns-query",
        "headers": {"Accept": "application/dns-json"},
        "format": "json",
    },
    "google": {
        "url": "https://dns.google/resolve",
        "headers": {"Accept": "application/json"},
        "format": "json",
    },
    "quad9": {
        "url": "https://dns.quad9.net/dns-query",
        "headers": {
            "Accept": "application/dns-message",
            "Content-Type": "application/dns-message",
        },
        "format": "wire",
    },
}
RECORD_TYPES = {"A": 1, "AAAA": 28}
MAX_ANSWER_ROWS = 100


def _normalize_domain(value: str) -> str:
    raw = str(value or "").strip().rstrip(".")
    if not raw or len(raw) > 253 or any(ch in raw for ch in ("/", "\\", ":", "@")):
        raise ValueError("a bare domain name is required")
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        pass
    else:
        raise ValueError("DoH lookup expects a domain, not an IP address")
    try:
        domain = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid internationalized domain name") from exc
    labels = domain.split(".")
    if len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("invalid domain name")
    return domain


def _encode_dns_question(domain: str, rtype: str) -> bytes:
    if rtype not in RECORD_TYPES:
        raise ValueError("unsupported DNS record type")
    labels = domain.encode("ascii").split(b".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("invalid DNS question name")
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return (
        (0xA361).to_bytes(2, "big")
        + (0x0100).to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + b"\x00\x00\x00\x00\x00\x00"
        + qname + RECORD_TYPES[rtype].to_bytes(2, "big") + (1).to_bytes(2, "big")
    )


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name with compression-pointer and bounds checks."""
    labels = []
    cursor = offset
    end_offset = None
    jumped = False
    visited = set()
    for _ in range(128):
        if cursor >= len(packet):
            raise ValueError("DNS name exceeds response bounds")
        length = packet[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise ValueError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if pointer >= len(packet) or pointer in visited:
                raise ValueError("invalid DNS compression pointer")
            visited.add(pointer)
            if not jumped:
                end_offset = cursor + 2
            cursor = pointer
            jumped = True
            continue
        if length & 0xC0:
            raise ValueError("unsupported DNS label encoding")
        cursor += 1
        if length == 0:
            if not jumped:
                end_offset = cursor
            return ".".join(labels), int(end_offset)
        if length > 63 or cursor + length > len(packet):
            raise ValueError("invalid DNS label length")
        try:
            labels.append(packet[cursor:cursor + length].decode("ascii").lower())
        except UnicodeDecodeError as exc:
            raise ValueError("non-ASCII DNS wire label") from exc
        cursor += length
    raise ValueError("DNS compression pointer depth exceeded")


def _quad9_query(domain: str, rtype: str, timeout: float) -> dict[str, Any]:
    spec = PROVIDERS["quad9"]
    response = requests.post(
        spec["url"],
        data=_encode_dns_question(domain, rtype),
        headers={
            **spec["headers"],
            "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
        },
        timeout=(4, timeout),
    )
    try:
        response.raise_for_status()
        packet = bytes(response.content or b"")
    finally:
        response.close()
    if len(packet) < 12:
        raise ValueError("Quad9 returned a truncated DNS message")
    if int.from_bytes(packet[0:2], "big") != 0xA361:
        raise ValueError("Quad9 DNS transaction ID mismatch")
    flags = int.from_bytes(packet[2:4], "big")
    qdcount = int.from_bytes(packet[4:6], "big")
    ancount = int.from_bytes(packet[6:8], "big")
    rcode = flags & 0x0F
    if rcode not in {0, 3}:
        raise ValueError(f"Quad9 DNS response code is {rcode}")
    offset = 12
    for _ in range(min(qdcount, 16)):
        _name, offset = _decode_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("truncated DNS question")
        offset += 4
    answers = []
    expected_type = RECORD_TYPES[rtype]
    for _ in range(min(ancount, MAX_ANSWER_ROWS * 4)):
        _name, offset = _decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("truncated DNS resource record")
        answer_type = int.from_bytes(packet[offset:offset + 2], "big")
        answer_class = int.from_bytes(packet[offset + 2:offset + 4], "big")
        ttl = int.from_bytes(packet[offset + 4:offset + 8], "big")
        rdlength = int.from_bytes(packet[offset + 8:offset + 10], "big")
        offset += 10
        if offset + rdlength > len(packet):
            raise ValueError("truncated DNS RDATA")
        rdata = packet[offset:offset + rdlength]
        offset += rdlength
        if answer_class != 1 or answer_type != expected_type:
            continue
        expected_length = 4 if rtype == "A" else 16
        if len(rdata) != expected_length:
            continue
        address = ipaddress.ip_address(rdata)
        answers.append({
            "address": str(address),
            "ttl": max(0, min(ttl, 604800)),
        })
    return {
        "status": rcode,
        "dnssec_ad": bool(flags & 0x0020),
        "records": sorted(
            {row["address"]: row for row in answers}.values(),
            key=lambda row: row["address"],
        ),
    }


def _provider_query(provider: str, domain: str, rtype: str, timeout: float) -> dict[str, Any]:
    spec = PROVIDERS[provider]
    if spec.get("format") == "wire":
        return _quad9_query(domain, rtype, timeout)
    response = requests.get(
        spec["url"],
        params={"name": domain, "type": rtype, "do": "true"},
        headers={
            **spec["headers"],
            "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
        },
        timeout=(4, timeout),
    )
    try:
        response.raise_for_status()
        payload = response.json()
    finally:
        response.close()
    if not isinstance(payload, dict):
        raise ValueError(f"{provider} returned a non-object DNS response")
    try:
        status = int(payload.get("Status", -1))
    except (TypeError, ValueError):
        status = -1
    answers = []
    for row in (payload.get("Answer") or [])[:MAX_ANSWER_ROWS]:
        if not isinstance(row, dict):
            continue
        try:
            answer_type = int(row.get("type", 0))
        except (TypeError, ValueError):
            continue
        if answer_type != RECORD_TYPES[rtype]:
            continue
        try:
            address = ipaddress.ip_address(str(row.get("data") or "").strip())
        except ValueError:
            continue
        if (rtype == "A" and address.version != 4) or (rtype == "AAAA" and address.version != 6):
            continue
        try:
            ttl = int(row.get("TTL") or 0)
        except (TypeError, ValueError):
            ttl = 0
        answers.append({
            "address": str(address),
            "ttl": max(0, min(ttl, 604800)),
        })
    return {
        "status": status,
        "dnssec_ad": bool(payload.get("AD")),
        "records": sorted(
            {row["address"]: row for row in answers}.values(),
            key=lambda row: row["address"],
        ),
    }


def lookup(domain: str, *, timeout: float = 8.0) -> dict[str, Any]:
    """Query A/AAAA via three keyless public resolvers and compare answers."""
    root = _normalize_domain(domain)
    result: dict[str, Any] = {
        "domain": root,
        "providers": {},
        "consensus": {},
        "source_errors": [],
        "sources": [
            "Cloudflare 1.1.1.1 DoH",
            "Google Public DNS DoH",
            "Quad9 DNS-over-HTTPS",
        ],
    }
    for rtype in RECORD_TYPES:
        provider_results = {}
        for provider in PROVIDERS:
            try:
                provider_results[provider] = _provider_query(provider, root, rtype, timeout)
            except Exception as exc:
                provider_results[provider] = None
                result["source_errors"].append({
                    "source": f"doh_{provider}",
                    "error": type(exc).__name__,
                    "message": f"{rtype} query: {str(exc)[:200]}",
                })
        result["providers"][rtype] = provider_results
        available = {
            name: {row["address"] for row in value["records"]}
            for name, value in provider_results.items()
            if value is not None
        }
        dnssec_values = [
            value["dnssec_ad"] for value in provider_results.values()
            if value is not None
        ]
        if len(available) >= 2:
            address_sets = list(available.values())
            all_equal = all(values == address_sets[0] for values in address_sets[1:])
            union = set().union(*address_sets)
            common = set.intersection(*address_sets)
            only_by_provider = {}
            for name, values in available.items():
                other_values = set().union(*[
                    value for other_name, value in available.items() if other_name != name
                ])
                only_by_provider[name] = sorted(values - other_values)
            result["consensus"][rtype] = {
                "matched": all_equal,
                "providers_compared": sorted(available),
                "only_by_provider": only_by_provider,
                "unmatched_addresses": sorted(union - common),
                "cloudflare_only": only_by_provider.get("cloudflare", []),
                "google_only": only_by_provider.get("google", []),
                "dnssec_any": any(dnssec_values),
                "dnssec_both": bool(
                    provider_results.get("cloudflare")
                    and provider_results.get("google")
                    and provider_results["cloudflare"]["dnssec_ad"]
                    and provider_results["google"]["dnssec_ad"]
                ),
                "dnssec_all": bool(dnssec_values) and all(dnssec_values),
            }
        else:
            result["consensus"][rtype] = {
                "matched": None,
                "providers_compared": sorted(available),
                "only_by_provider": {},
                "unmatched_addresses": [],
                "cloudflare_only": [],
                "google_only": [],
                "dnssec_any": any(dnssec_values),
                "dnssec_both": False,
                "dnssec_all": False,
            }
    return result


__all__ = ["lookup", "PROVIDERS", "RECORD_TYPES", "_encode_dns_question", "_decode_dns_name"]
