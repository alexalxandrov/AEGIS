"""Keyless IPinfo legacy public IP metadata lookup.

The public legacy endpoint works without an account/token, but IPinfo documents
a shared 1,000-request/day unauthenticated limit per egress IP. The runner adds
a conservative per-scan budget and seven-day per-IP evidence cache.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import quote

from .ct import fetch_json

API_URL = "https://ipinfo.io/"
ASN_RE = re.compile("^AS([0-9]{1,10})" + chr(92) + "b", re.IGNORECASE)


def lookup(ip: str, *, timeout: float = 10.0) -> dict[str, Any]:
    """Return basic hostname/ASN/country hints for one public IP, no token."""
    address = ipaddress.ip_address(str(ip).strip())
    if not address.is_global:
        raise ValueError("IPinfo public metadata lookup accepts only global IP addresses")
    payload = fetch_json(
        API_URL + quote(str(address), safe=":") + "/json",
        timeout=timeout,
        retries=0,
        max_bytes=256 * 1024,
    )
    if not isinstance(payload, dict):
        raise ValueError("IPinfo returned a non-object response")
    if payload.get("error"):
        error = payload["error"]
        if isinstance(error, dict):
            message = str(error.get("message") or error.get("title") or "IPinfo lookup failed")
        else:
            message = str(error)
        raise ValueError(message[:200])
    returned_ip = ipaddress.ip_address(str(payload.get("ip") or ""))
    if returned_ip != address:
        raise ValueError("IPinfo response IP does not match requested IP")
    org = str(payload.get("org") or "").strip()[:240]
    match = ASN_RE.match(org)
    asn = "AS" + match.group(1) if match else None
    hostname = str(payload.get("hostname") or "").strip().lower().rstrip(".")
    if len(hostname) > 253 or any(ch in hostname for ch in ("/", chr(92), ":", "@")):
        hostname = ""
    country = str(payload.get("country") or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", country):
        country = ""
    return {
        "ip": str(address),
        "hostname": hostname or None,
        "asn": asn,
        "org": org or None,
        "country": country or None,
        "source": "ipinfo_legacy_public",
    }


__all__ = ["lookup", "API_URL"]
