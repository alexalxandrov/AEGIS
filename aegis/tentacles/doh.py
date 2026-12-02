"""Unauthenticated DNS-over-HTTPS cross-check using Cloudflare and Google.

Only A/AAAA metadata is queried. The module does not use DNS cookies,
credentials, account tokens, or operator-specific resolver configuration.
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
    },
    "google": {
        "url": "https://dns.google/resolve",
        "headers": {"Accept": "application/json"},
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


def _provider_query(provider: str, domain: str, rtype: str, timeout: float) -> dict[str, Any]:
    spec = PROVIDERS[provider]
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
        data = str(row.get("data") or "").strip()
        try:
            address = ipaddress.ip_address(data)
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
    """Query A and AAAA via both keyless public resolvers and compare answers."""
    root = _normalize_domain(domain)
    result: dict[str, Any] = {
        "domain": root,
        "providers": {},
        "consensus": {},
        "source_errors": [],
        "sources": ["Cloudflare 1.1.1.1 DoH", "Google Public DNS DoH"],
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
        cloudflare = provider_results.get("cloudflare")
        google = provider_results.get("google")
        if cloudflare is not None and google is not None:
            cf_set = {row["address"] for row in cloudflare["records"]}
            google_set = {row["address"] for row in google["records"]}
            result["consensus"][rtype] = {
                "matched": cf_set == google_set,
                "cloudflare_only": sorted(cf_set - google_set),
                "google_only": sorted(google_set - cf_set),
                "dnssec_any": bool(cloudflare["dnssec_ad"] or google["dnssec_ad"]),
                "dnssec_both": bool(cloudflare["dnssec_ad"] and google["dnssec_ad"]),
            }
        else:
            result["consensus"][rtype] = {
                "matched": None,
                "cloudflare_only": [],
                "google_only": [],
                "dnssec_any": bool(
                    (cloudflare and cloudflare["dnssec_ad"])
                    or (google and google["dnssec_ad"])
                ),
                "dnssec_both": False,
            }
    return result


__all__ = ["lookup", "PROVIDERS", "RECORD_TYPES"]
