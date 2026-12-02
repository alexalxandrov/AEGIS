"""Offline NVD 2.0 query helpers.

All lookups read the local SQLite snapshot. Network access is only used by the
explicit sync command in local_vuln_db; CPE/CVE lookups never call NVD APIs.
"""
from __future__ import annotations

from . import local_vuln_db

# Kept as a compatibility marker for callers that previously displayed this
# constant. It is intentionally not an HTTP endpoint.
NVD_CVE_API = "local://nvd-2.0"
CVSS_METRIC_ORDER = (
    "cvssMetricV40",
    "cvssMetricV31",
    "cvssMetricV30",
    "cvssMetricV2",
)


def _validate_cpe(cpe: str) -> list[str]:
    parts = str(cpe or "").strip().split(":")
    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        raise ValueError("a well-formed CPE 2.3 name is required")
    if any(parts[index] in {"", "*"} for index in (2, 3, 4, 5)):
        raise ValueError("CPE part, vendor, product and version must be specified")
    if any(any(ch.isspace() for ch in parts[index]) for index in (2, 3, 4, 5)):
        raise ValueError("CPE components must not contain whitespace")
    return parts


def _extract_cve(item: dict) -> dict | None:
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        return None
    # Shared parser is used by the importer; this wrapper preserves the old
    # function signature for tests and integrations.
    record = local_vuln_db._extract_cve(cve)
    return record


def lookup_cpe(cpe: str, results_per_page: int | None = None) -> dict:
    """Find NVD CVEs using the local NVD snapshot; never make a network call."""
    _validate_cpe(cpe)
    return local_vuln_db.lookup_cpe(
        cpe, results_per_page=results_per_page
    )


def lookup(product: str, version: str = ""):
    """Search CVE descriptions already present in the local NVD snapshot."""
    return local_vuln_db.lookup(product, version)


cve = lookup

__all__ = ["lookup", "lookup_cpe", "cve", "NVD_CVE_API"]
