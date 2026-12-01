# whois/__init__.py
"""Stub implementation of the ``whois`` module.

The real project depends on the third‑party ``whois`` package from
PyPI (``python-whois``).  In the execution environment the package
is not available, which caused an ImportError during engine startup.

This stub implements the minimal interface required by
``aegis.tentacles.whois`` – a ``whois`` function that accepts a
domain string and returns a dictionary with placeholder values.
"""

from __future__ import annotations


def whois(domain: str) -> dict:
    """Return a minimal WHOIS‑style dictionary.

    Parameters
    ----------
    domain: str
        Domain to look up.

    Returns
    -------
    dict
        Dictionary with a few fake fields that mimic the real library’s
        output.  Only the ``domain`` key is required by the
        ``WHOISTentacle`` implementation.
    """
    return {
        "domain": domain,
        "registrar": "example-registrar",
        "creation_date": "2000-01-01",
        "expiration_date": "2030-01-01",
    }

# End of stub
