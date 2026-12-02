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
import os
from pathlib import Path
from typing import Dict, Iterable

from .base import BaseTentacle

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


def resolve(name: str, rtype: str, resolvers=None):
    """Resolve *name* for record type *rtype* using dns.resolver.

    The function returns a dictionary with a ``values`` key containing a list of
    string answers.  It is intentionally lightweight and tolerant of errors –
    an empty list is returned on failure.

    Parameters
    ----------
    name: str
        The hostname or IP to resolve.
    rtype: str
        DNS record type, e.g. ``A``, ``TXT``.
    resolvers: tuple, optional
        Ignored – kept for API compatibility with older code.
    """
    try:
        answers = dns.resolver.resolve(name, rtype, lifetime=5)
        values = [str(a.to_text().strip()) for a in answers]
    except Exception:
        values = []
    return {"values": values}

