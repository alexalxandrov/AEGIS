"""Active DNS lookup using socket and dns.resolver.

This module provides a minimal implementation for performing an active DNS query to retrieve IP addresses for a given domain.

The implementation uses the standard ``socket.getaddrinfo`` function to resolve the domain and returns a deduplicated list of IP addresses.

Logging is enabled to provide real‑time console output when ``config.DEBUG`` is ``True``.
"""

import socket
import json
import logging
from typing import List

logger = logging.getLogger("aegis.tentacles.active_dns")


def query_domain(domain: str) -> List[str]:
    """Return list of IP addresses for a domain via DNS queries.

    The function performs a standard DNS resolution using ``socket.getaddrinfo`` and
    returns a list of unique IP addresses.  In case of an error the empty list
    is returned and a warning is logged.
    """
    try:
        addrinfo = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = list({item[4][0] for item in addrinfo})
        logger.debug(f"Active DNS query for {domain}: {ips}")
        return ips
    except Exception as exc:
        logger.warning(f"Active DNS query failed for {domain}: {exc}")
        return []
