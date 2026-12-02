"""Passive IP-to-prefix and ASN enrichment through RIPEstat."""
from __future__ import annotations

import ipaddress
from typing import Any

from .base import BaseTentacle
from .ct import fetch_json


class BGP(BaseTentacle):
    """Resolve an IP asset to its announced prefix and origin ASN metadata."""

    name = "bgp"
    mode = "passive"

    def run(self, target: str) -> dict[str, Any]:
        try:
            address = str(ipaddress.ip_address(str(target).strip()))
        except ValueError:
            return {"bgp_error": "target must be an IPv4 or IPv6 address"}

        url = (
            "https://stat.ripe.net/data/prefix-overview/data.json"
            f"?resource={address}"
        )
        try:
            payload = fetch_json(url)
            data = payload.get("data", {}) if isinstance(payload, dict) else {}
            block = data.get("block") or {}
            asns = [
                {
                    "asn": int(item["asn"]),
                    "holder": str(item.get("holder") or ""),
                }
                for item in data.get("asns", [])
                if isinstance(item, dict) and item.get("asn") is not None
            ]
            return {
                "bgp_prefix": block.get("resource") or data.get("resource"),
                "bgp_asns": sorted(asns, key=lambda item: item["asn"]),
            }
        except Exception as exc:
            self.log.warning("RIPEstat prefix lookup failed for %s: %s", address, type(exc).__name__)
            return {"bgp_error": type(exc).__name__}
