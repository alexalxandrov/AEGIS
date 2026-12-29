"""Scope-gated DNS alias takeover verification using HEAD metadata only."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

import dns.resolver

from .. import scope
from .base import BaseTentacle


class DNS:
    """Small injectable DNS facade used by the checker and its tests."""

    def resolve(self, domain: str, rtype: str):
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=4)
            return {"values": [str(answer.to_text()).rstrip(".") for answer in answers]}
        except Exception:
            return {"values": []}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, msg, headers, newurl):
        return None


class Subtakeover(BaseTentacle):
    name = "subtakeover"
    mode = "active"
    requires_scope = True

    @staticmethod
    def _status(url: str) -> int | None:
        request = urllib.request.Request(
            url,
            method="HEAD",
            headers={"User-Agent": "AEGIS/0.2 (authorized-security-assessment)"},
        )
        opener = urllib.request.build_opener(_NoRedirectHandler)
        try:
            with opener.open(request, timeout=5) as response:
                return response.getcode()
        except urllib.error.HTTPError as error:
            return error.code
        except Exception:
            return None

    def check(self, domain: str):
        """Check only CNAME targets that are independently VERIFIED and not excluded.

        A verified alias never authorizes an HTTP request to a third-party CNAME
        destination. Each destination must already exist in this organization
        and pass the ordinary scope/exclusion gate.
        """
        evidence = []
        if self.db is None or self.engine is None:
            return [{"target": domain, "status": "scope_context_unavailable"}]

        targets = DNS().resolve(domain, "CNAME").get("values", [])
        vulnerable = False
        for target in targets[:3]:
            host = str(target).strip().rstrip(".").lower()
            if not host:
                continue
            row = self.db.execute(
                """SELECT id FROM asset
                   WHERE org_id=? AND kind='domain' AND lower(value)=?""",
                (int(self.engine.org_id), host),
            ).fetchone()
            if row is None:
                evidence.append({
                    "target": host,
                    "status": "scope_denied",
                    "reason": "CNAME destination is not an inventoried VERIFIED asset",
                })
                continue
            try:
                scope.require_active(
                    self.db,
                    int(row["id"]),
                    ai_decision="subtakeover",
                    action="subtakeover_cname_target",
                )
                # Commit the independent target authorization before network I/O.
                self.db.commit()
            except scope.ScopeDenied as exc:
                self.db.commit()
                evidence.append({
                    "target": host,
                    "status": "scope_denied",
                    "reason": str(exc)[:240],
                })
                continue

            https_status = self._status("https://" + host)
            http_status = self._status("http://" + host)
            evidence.append({
                "target": host,
                "status": "checked",
                "method": "HEAD",
                "https_status": https_status,
                "http_status": http_status,
            })
            if https_status == 404 or http_status == 404:
                vulnerable = True
        return [{
            "key": "subtakeover",
            "value": vulnerable,
            "evidence": evidence,
        }]

    def run(self, target: str):
        results = self.check(target)
        return {
            "subtakeover": bool(results and results[0].get("value")),
            "subtakeover_evidence": json.dumps(
                results[0].get("evidence", []) if results else [],
                ensure_ascii=False,
            ),
        }


__all__ = ["DNS", "Subtakeover"]
