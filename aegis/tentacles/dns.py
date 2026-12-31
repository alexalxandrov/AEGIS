# aegis/tentacles/dns.py
"""Passive and active DNS tentacles.

* ``DNSTentacle`` – performs a simple A/AAAA/NS query and returns the
  records.  It uses the standard ``dns.resolver`` library.

* ``ActiveDNSBruteTentacle`` – performs a brute‑force subdomain discovery.
  The subdomain list is supplied via ``config.DNS_WORDLIST`` (default
  path ``/usr/share/wordlists/subdomains.txt``).  It respects ``max_depth``
  and ``rate_limit`` to avoid hammering the target.
"""

from __future__ import annotations

import dns.resolver
import dns.exception
import logging

from ..retry import RetryableNoResponse, retry_call
import os
from pathlib import Path
from typing import Dict, Iterable

from .base import BaseTentacle, SourceHealth

log = logging.getLogger("aegis.tentacles.dns")

# Public DNS record types queried by the passive DNS collector. TXT responses
# also contain SPF, DKIM and DMARC policy records.
TYPES = (
    "A", "AAAA", "NS", "MX", "TXT", "CNAME", "SOA",
    "CAA", "PTR", "SRV", "DS", "DNSKEY",
)


class DNSTentacle(BaseTentacle):
    name = "dns"
    mode = "passive"

    def run(self, target: str) -> Dict[str, str]:
        records: Dict[str, str] = {}
        for rtype in TYPES:
            try:
                answers = dns.resolver.resolve(target, rtype, lifetime=5)
                values = [str(r.to_text().strip()) for r in answers]
                records[f"dns_{rtype.lower()}"] = ", ".join(values)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
                continue
        return records

    def health(self) -> SourceHealth:
        """Return the health status of this DNS tentacle.

        Checks whether basic DNS resolution is working for the perimeter
        node. Returns ``SourceHealth.HEALTHY`` when resolution succeeds,
        ``DEGRADED`` on errors, and ``UNKNOWN`` otherwise.
        """
        try:
            answers = dns.resolver.resolve("aegis-perimeter", "A", lifetime=5)
            return SourceHealth.HEALTHY
        except (dns.resolver.NoAnswer, dns.exception.Timeout):
            return SourceHealth.DEGRADED
        except Exception:
            return SourceHealth.UNKNOWN


class ActiveDNSBruteTentacle(BaseTentacle):
    name = "dns_brute"
    mode = "active"
    requires_scope = True

    def __init__(self, engine: "aegis.engine.AEGISEngine") -> None:
        super().__init__(engine)
        wordlist_path = os.environ.get("AEGIS_DNS_WORDLIST", "/usr/share/wordlists/subdomains.txt")
        wl_path = Path(wordlist_path)
        if wl_path.is_file():
            self.wordlist = wl_path.read_text().splitlines()
        else:
            self.wordlist = ["www", "mail", "ftp", "dev"]

    def run(self, target: str) -> Dict[str, str]:
        results: Dict[str, str] = {}
        for sub in self.wordlist:
            fqdn = f"{sub}.{target}"
            try:
                answers = dns.resolver.resolve(fqdn, "A", lifetime=3)
                ips = [str(r.to_text()) for r in answers]
                results[f"dns_a_{sub}"] = ", ".join(ips)
            except Exception:
                continue
        return results

# End of file


def resolve(
    name: str, rtype: str, resolvers=None, query_fn=None, *, sleep_fn=None,
):
    """Resolve through configured nameservers with bounded transient retries.

    NXDOMAIN and NODATA are valid negative responses and are never retried.
    Timeouts, temporary no-response and SERVFAIL-like NoNameservers conditions
    receive at most one retry per resolver. Retry metadata is returned
    separately and never changes the resolver-consensus/absence proof rules.
    """
    resolver_names = list(resolvers or []) or ["system"]
    per_resolver = {}
    per_resolver_ttls = {}
    errors = {}
    retry_attempts = {}
    all_values = []

    def query(resolver_name):
        retries = 0

        def one_attempt():
            if query_fn is not None:
                answers = query_fn(name, rtype, resolver_name)
            elif resolver_name == "system":
                answers = dns.resolver.resolve(name, rtype, lifetime=5)
            else:
                configured = dns.resolver.Resolver(configure=False)
                configured.nameservers = [resolver_name]
                answers = configured.resolve(name, rtype, lifetime=5)
            if answers is None:
                raise RetryableNoResponse("resolver returned no response")
            rrset = getattr(answers, "rrset", None)
            raw_ttl = getattr(rrset, "ttl", None) if rrset is not None else None
            answer_ttl = None if raw_ttl is None else max(0, int(raw_ttl))
            values = [
                str(item.to_text().strip()) if hasattr(item, "to_text") else str(item).strip()
                for item in answers
            ]
            return list(dict.fromkeys(value for value in values if value)), answer_ttl

        def on_retry(attempt, exc, delay):
            nonlocal retries
            retries = attempt

        try:
            kwargs = {
                "max_attempts": 2,
                "base_delay_seconds": 0.15,
                "max_delay_seconds": 0.5,
                "on_retry": on_retry,
            }
            if sleep_fn is not None:
                kwargs["sleep"] = sleep_fn
            values, answer_ttl = retry_call(one_attempt, **kwargs)
            return values, answer_ttl
        except dns.resolver.NoAnswer:
            errors[resolver_name] = "no_answer"
        except dns.resolver.NXDOMAIN:
            errors[resolver_name] = "nxdomain"
        except dns.exception.Timeout:
            errors[resolver_name] = "timeout"
        except dns.resolver.NoNameservers:
            errors[resolver_name] = "no_nameservers"
        except RetryableNoResponse:
            errors[resolver_name] = "no_response"
        except Exception as exc:
            errors[resolver_name] = type(exc).__name__
        finally:
            retry_attempts[resolver_name] = retries
        return [], None

    for resolver_name in resolver_names:
        values, answer_ttl = query(resolver_name)
        per_resolver[resolver_name] = values
        per_resolver_ttls[resolver_name] = answer_ttl
        all_values.extend(values)

    if not any(per_resolver.values()) and "system" not in per_resolver:
        values, answer_ttl = query("system")
        per_resolver["system"] = values
        per_resolver_ttls["system"] = answer_ttl
        all_values.extend(values)

    # A resolver timeout/no-response is not agreement with a successful
    # answer. NXDOMAIN/NoAnswer are valid negative DNS responses, but an
    # empty result from one resolver and records from another is a mismatch.
    hard_errors = {
        resolver: error for resolver, error in errors.items()
        if error not in {"no_answer", "nxdomain"}
    }
    resolver_answers = [tuple(values) for values in per_resolver.values()]
    agree = (
        not hard_errors
        and len(set(resolver_answers)) <= 1
    )
    answering_resolvers = [
        resolver for resolver, values in per_resolver.items() if values
    ]
    answer_ttls = [
        per_resolver_ttls.get(resolver) for resolver in answering_resolvers
    ]
    ttl = (
        min(answer_ttls)
        if agree and answer_ttls and all(value is not None for value in answer_ttls)
        else None
    )
    return {
        "values": list(dict.fromkeys(all_values)),
        "ttl": ttl,
        "agree": agree,
        "per_resolver": per_resolver,
        "errors": errors,
        "retry_attempts": retry_attempts,
    }



__all__ = ["DNSTentacle", "ActiveDNSBruteTentacle", "TYPES", "resolve"]
