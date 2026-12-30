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
                    return normalized, result.get("ttl")
            errors = result.get("errors") or {}
            # A timeout, NXDOMAIN or resolver failure is not evidence that a
            # policy is absent. Only a completed TXT lookup can prove absence.
            if any(error != "no_answer" for error in errors.values()):
                return {"status": "unknown", "errors": errors}, None
            return {"status": "missing"}, None

        spf, spf_ttl = policy_record(name, "v=spf1")
        dmarc, dmarc_ttl = policy_record("_dmarc." + name, "v=dmarc1")
        dkim = []
        dkim_ttls = []
        for selector in DKIM_SELECTORS:
            result = dnsmod.resolve(
                f"{selector}._domainkey.{name}", "TXT", config.DNS_RESOLVERS
            )
            if result.get("values"):
                dkim.append(selector)
                dkim_ttls.append(result.get("ttl"))

        # These are real TXT RRset TTLs. If any positive selector answer lacks
        # a trustworthy TTL, freshness for the aggregate DKIM observation is
        # unknown rather than guessed. Negative lookups do not get a synthetic
        # expiry because the resolver path has no SOA-derived negative TTL.
        dkim_ttl = (
            min(dkim_ttls)
            if dkim_ttls and all(value is not None for value in dkim_ttls)
            else None
        )
        return {
            "spf": spf,
            "dmarc": dmarc,
            "dkim": dkim,
            "_ttls": {
                "spf": spf_ttl,
                "dmarc": dmarc_ttl,
                "dkim": dkim_ttl,
            },
        }

# Compatibility shim for the original module‑level ``check`` function.
def check(*args, **kwargs):  # pragma: no cover
    """Proxy to :meth:`Email.check`.

    The test suite patches ``aegis.tentacles.email.check`` expecting a
    function at the module level.  Providing this wrapper preserves that
    API contract while keeping the class‑based implementation.
    """
    return Email.check(*args, **kwargs)
