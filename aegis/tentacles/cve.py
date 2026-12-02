"""NVD CVE API 2.0 lookup helpers.

CPE lookups are optional reconnaissance enrichment. Results are hints derived
from NVD applicability matches, not proof that a particular host is vulnerable.
"""
from __future__ import annotations

import logging
import os
from urllib.parse import urlencode

from .ct import fetch_json

logger = logging.getLogger("aegis.tentacles.cve")

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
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
    # NVD requires concrete part, vendor, product and version components.
    if any(parts[index] in {"", "*"} for index in (2, 3, 4, 5)):
        raise ValueError("CPE part, vendor, product and version must be specified")
    if any(any(ch.isspace() for ch in parts[index]) for index in (2, 3, 4, 5)):
        raise ValueError("CPE components must not contain whitespace")
    return parts


def _extract_cve(item: dict) -> dict | None:
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict) or not cve.get("id"):
        return None
    descriptions = cve.get("descriptions") or []
    description = next(
        (
            row.get("value")
            for row in descriptions
            if isinstance(row, dict) and row.get("lang") == "en"
        ),
        None,
    )
    metric_data = None
    metric_name = None
    metric_severity = None
    for metric_type in CVSS_METRIC_ORDER:
        metric_rows = (cve.get("metrics") or {}).get(metric_type) or []
        if not metric_rows:
            continue
        metric = metric_rows[0]
        if not isinstance(metric, dict):
            continue
        data = metric.get("cvssData") or {}
        if not isinstance(data, dict):
            continue
        metric_data = data
        metric_name = metric_type.replace("cvssMetric", "").replace("V", "v")
        metric_severity = metric.get("baseSeverity") or data.get("baseSeverity")
        break

    return {
        "id": str(cve["id"]).upper(),
        "description": str(description or "")[:4000],
        "cvss_version": metric_name,
        "cvss_score": metric_data.get("baseScore") if metric_data else None,
        "cvss_severity": str(metric_severity).upper() if metric_severity else None,
        "cvss_vector": metric_data.get("vectorString") if metric_data else None,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
    }


def lookup_cpe(cpe: str, results_per_page: int = 100) -> dict:
    """Find NVD CVEs whose applicability statements match a concrete CPE."""
    _validate_cpe(cpe)
    limit = max(1, min(int(results_per_page), 200))
    query = urlencode({
        "cpeName": cpe,
        "isVulnerable": "true",
        "resultsPerPage": limit,
    })
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else None
    payload = fetch_json(
        NVD_CVE_API + "?" + query,
        timeout=20,
        retries=2,
        headers=headers,
    )
    if not isinstance(payload, dict):
        raise ValueError("NVD CVE API returned a non-object response")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("NVD CVE API response is missing vulnerabilities")
    findings = [
        record for record in (_extract_cve(item) for item in vulnerabilities)
        if record is not None
    ]
    try:
        total_results = int(payload.get("totalResults", len(findings)))
    except (TypeError, ValueError):
        total_results = len(findings)
    return {
        "cpe": cpe,
        "total_results": max(0, total_results),
        "returned": len(findings),
        "truncated": total_results > len(vulnerabilities),
        "items": findings,
    }


def lookup(product: str, version: str = ""):
    """Backwards-compatible NVD keyword search, now using the CVE API 2.0."""
    terms = " ".join(part.strip() for part in (str(product), str(version)) if part.strip())
    if not terms:
        raise ValueError("product or version must be specified")
    query = urlencode({"keywordSearch": terms, "resultsPerPage": 100})
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else None
    payload = fetch_json(
        NVD_CVE_API + "?" + query,
        timeout=20,
        retries=2,
        headers=headers,
    )
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("NVD CVE API response is malformed")
    return [
        result for result in (_extract_cve(item) for item in payload["vulnerabilities"])
        if result is not None
    ]


cve = lookup

__all__ = ["lookup", "lookup_cpe", "cve", "NVD_CVE_API"]
