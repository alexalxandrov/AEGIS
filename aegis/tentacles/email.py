"""Пассивная проверка почтовой защиты домена: SPF, DMARC, DKIM-селекторы (частые)."""
from . import dns as dnsmod
from ..dns_evidence import classify_dns_rrset_result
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
        def policy_record(query_name, prefix, policy_key):
            result = dnsmod.resolve(query_name, "TXT", config.DNS_RESOLVERS)
            resolution = classify_dns_rrset_result(
                result, cache_info={"cache_hit": False}
            )
            matches = [
                value.strip('"')
                for value in result.get("values", [])
                if value.strip('"').lower().startswith(prefix)
            ]
            policy_present = bool(matches)
            complete = resolution["coverage_complete"] is True
            if not complete:
                value = {
                    "status": "unknown",
                    "reason": (
                        "resolver_disagreement"
                        if result.get("agree") is False
                        else resolution.get("reason") or "TXT resolver coverage is incomplete"
                    ),
                    "errors": result.get("errors") or {},
                }
            elif policy_present:
                value = matches[0]
            else:
                value = {"status": "missing"}

            evaluation = {
                "coverage_complete": complete,
                # The evaluation is about the target finding: a policy present
                # proves the absence of NO_SPF/NO_DMARC; a missing policy means
                # the corresponding warning condition remains present.
                "outcome": (
                    "negative" if complete and policy_present
                    else "positive" if complete
                    else "unknown"
                ),
                "policy_present": policy_present if complete else None,
                "negative_proof": (
                    f"{policy_key}_policy_present_consensus"
                    if complete and policy_present else None
                ),
                "resolver_count": resolution["resolver_count"],
                "cache_hit": False,
                "txt_rrset_outcome": resolution["outcome"],
                "txt_rrset_proof": (
                    resolution.get("positive_proof")
                    or resolution.get("negative_proof")
                ),
                "records": sorted({
                    str(item).strip() for item in result.get("values", [])
                }),
                "reason": resolution.get("reason"),
            }
            ttl = result.get("ttl") if complete else None
            return value, ttl, evaluation

        spf, spf_ttl, spf_evaluation = policy_record(
            name, "v=spf1", "spf"
        )
        dmarc, dmarc_ttl, dmarc_evaluation = policy_record(
            "_dmarc." + name, "v=dmarc1", "dmarc"
        )
        dkim = []
        dkim_ttls = []
        for selector in DKIM_SELECTORS:
            result = dnsmod.resolve(
                f"{selector}._domainkey.{name}", "TXT", config.DNS_RESOLVERS
            )
            if result.get("values"):
                dkim.append(selector)
                dkim_ttls.append(result.get("ttl"))

        # The aggregate DKIM observation uses the minimum TTL only when each
        # positive selector response supplies one. Negative selector lookups
        # remain unknown because no SOA-derived negative TTL is available here.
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
            "_evaluations": {
                "spf": spf_evaluation,
                "dmarc": dmarc_evaluation,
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
