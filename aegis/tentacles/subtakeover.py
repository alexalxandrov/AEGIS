"""Scope-gated DNS alias takeover verification helpers."""
from __future__ import annotations

import urllib.error
import urllib.request

import dns.resolver

from .base import BaseTentacle


class DNS:
    """Small injectable DNS facade used by the checker and its tests."""

    def resolve(self, domain: str, rtype: str):
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=4)
            return {"values": [str(answer.to_text()).rstrip(".") for answer in answers]}
        except Exception:
            return {"values": []}


class Subtakeover(BaseTentacle):
    name = "subtakeover"
    mode = "active"
    requires_scope = True

    @staticmethod
    def _status(url: str) -> int | None:
        request = urllib.request.Request(
            url, headers={"User-Agent": "AEGIS/0.2 (authorized-security-assessment)"}
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.getcode()
        except urllib.error.HTTPError as error:
            return error.code
        except Exception:
            return None

    @classmethod
    def check(cls, domain: str):
        """Check a CNAME target for unclaimed-host HTTP signatures.

        This is an active HTTP check. Callers must enforce VERIFIED scope before
        invoking it; the generic engine does this for classes marked active.
        """
        targets = DNS().resolve(domain, "CNAME").get("values", [])
        vulnerable = False
        evidence = []
        for target in targets[:3]:
            host = str(target).strip().rstrip(".")
            if not host:
                continue
            https_status = cls._status("https://" + host)
            http_status = None
            if https_status is None or https_status == 404:
                http_status = cls._status("http://" + host)
            evidence.append({
                "target": host,
                "https_status": https_status,
                "http_status": http_status,
            })
            if https_status == 404 or (https_status is None and http_status == 404):
                vulnerable = True
        return [{"key": "subtakeover", "value": vulnerable, "evidence": evidence}]

    def run(self, target: str):
        return {item["key"]: item["value"] for item in self.check(target)}


__all__ = ["DNS", "Subtakeover"]
