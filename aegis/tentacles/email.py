"""Пассивная проверка почтовой защиты домена: SPF, DMARC, DKIM-селекторы (частые)."""
from . import dns as dnsmod
from .. import config
from ..tentacle import Tentacle

DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "s1", "dkim"]

class Email(Tentacle):
    """Passive email security check: SPF, DMARC, DKIM selectors."""
    name = "email"
    active = False

    def run(self, target: str):
        return {}

    @staticmethod
    def check(name):
        def policy_record(query_name, prefix):
            result = dnsmod.resolve(query_name, "TXT", config.DNS_RESOLVERS)
            for value in result.get("values", []):
                normalized = value.strip('"')
                if normalized.lower().startswith(prefix):
                    return normalized
            errors = result.get("errors") or {}
            # A timeout, NXDOMAIN or resolver failure is not evidence that a
            # policy is absent. Only a completed TXT lookup can prove absence.
            if any(error != "no_answer" for error in errors.values()):
                return {"status": "unknown", "errors": errors}
            return {"status": "missing"}

        out = {
            "spf": policy_record(name, "v=spf1"),
            "dmarc": policy_record("_dmarc." + name, "v=dmarc1"),
            "dkim": [],
        }
        for sel in DKIM_SELECTORS:
            if dnsmod.resolve(f"{sel}._domainkey.{name}", "TXT", config.DNS_RESOLVERS).get("values"):
                out["dkim"].append(sel)
        return out

# Compatibility shim for the original module‑level ``check`` function.
def check(*args, **kwargs):  # pragma: no cover
    """Proxy to :meth:`Email.check`.

    The test suite patches ``aegis.tentacles.email.check`` expecting a
    function at the module level.  Providing this wrapper preserves that
    API contract while keeping the class‑based implementation.
    """
    return Email.check(*args, **kwargs)
