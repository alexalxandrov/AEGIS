"""Unauthenticated OSV.dev package-version vulnerability queries.

The module accepts package URLs (PURLs) or explicit ecosystem/name/version
records. It only queries public vulnerability metadata; it does not install,
download, execute or exploit packages.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote, quote

import requests

from .. import config

QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/"
MAX_PACKAGES = 100
MAX_RESPONSE_BYTES = 32 * 1024 * 1024

PURL_ECOSYSTEM = {
    "pypi": "PyPI",
    "npm": "npm",
    "golang": "Go",
    "maven": "Maven",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "deb": "Debian",
    "apk": "Alpine",
    "hex": "Hex",
    "composer": "Packagist",
    "swift": "SwiftURL",
    "pub": "Pub",
}
ALLOWED_ECOSYSTEMS = set(PURL_ECOSYSTEM.values())
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)


def parse_purl(value: str) -> dict[str, str]:
    """Parse a bounded PURL subset into ecosystem, package name and version."""
    raw = str(value or "").strip()
    if len(raw) > 2048 or not raw.startswith("pkg:"):
        raise ValueError("package asset must be a package URL (pkg:...)")
    body = raw[4:].split("#", 1)[0].split("?", 1)[0]
    if "@" not in body:
        raise ValueError("package URL must include a version")
    package_part, version = body.rsplit("@", 1)
    if "/" not in package_part:
        raise ValueError("package URL is missing package name")
    purl_type, encoded_name = package_part.split("/", 1)
    ecosystem = PURL_ECOSYSTEM.get(purl_type.lower())
    name = unquote(encoded_name).strip("/")
    version = unquote(version).strip()
    if not ecosystem or ecosystem not in ALLOWED_ECOSYSTEMS:
        raise ValueError("unsupported OSV ecosystem in package URL")
    if not name or len(name) > 500 or not version or len(version) > 200:
        raise ValueError("invalid package name or version")
    if any(ch in name + version for ch in ("\x00", "\n", "\r")):
        raise ValueError("invalid package URL characters")
    return {"ecosystem": ecosystem, "name": name, "version": version, "purl": raw}


def normalize_package(value: dict[str, Any] | str) -> dict[str, str]:
    if isinstance(value, str):
        return parse_purl(value)
    if not isinstance(value, dict):
        raise ValueError("package query must be a PURL or object")
    if value.get("purl"):
        return parse_purl(str(value["purl"]))
    ecosystem = str(value.get("ecosystem") or "").strip()
    name = str(value.get("name") or "").strip()
    version = str(value.get("version") or "").strip()
    if ecosystem.lower() in {key.lower() for key in PURL_ECOSYSTEM}:
        ecosystem = PURL_ECOSYSTEM.get(ecosystem.lower(), ecosystem)
    if ecosystem not in ALLOWED_ECOSYSTEMS:
        raise ValueError("unsupported OSV ecosystem")
    if not name or len(name) > 500 or not version or len(version) > 200:
        raise ValueError("package name and version are required")
    if any(ch in name + version for ch in ("\x00", "\n", "\r")):
        raise ValueError("invalid package characters")
    return {"ecosystem": ecosystem, "name": name, "version": version}


def _post_json(url: str, payload: dict, timeout: float) -> dict[str, Any]:
    response = requests.post(
        url,
        json=payload,
        timeout=(5, max(1.0, min(float(timeout), 60.0))),
        headers={
            "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    try:
        response.raise_for_status()
        body = response.content
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError(f"OSV response exceeds {MAX_RESPONSE_BYTES} bytes")
        data = json.loads(body)
    finally:
        response.close()
    if not isinstance(data, dict):
        raise ValueError("OSV querybatch returned a non-object response")
    return data


def _normalize_vulnerability(payload: dict[str, Any]) -> dict[str, Any]:
    aliases = []
    for alias in payload.get("aliases") or []:
        value = str(alias or "").upper()
        if CVE_RE.fullmatch(value) and value not in aliases:
            aliases.append(value)
    affected = []
    for item in (payload.get("affected") or [])[:30]:
        if not isinstance(item, dict):
            continue
        package = item.get("package") or {}
        ranges = []
        for range_item in (item.get("ranges") or [])[:10]:
            if not isinstance(range_item, dict):
                continue
            ranges.append({
                "type": str(range_item.get("type") or "")[:40],
                "events": range_item.get("events") or [],
            })
        affected.append({
            "ecosystem": str(package.get("ecosystem") or "")[:60],
            "name": str(package.get("name") or "")[:500],
            "purl": str(package.get("purl") or "")[:1000],
            "ranges": ranges,
            "versions": [str(v)[:200] for v in (item.get("versions") or [])[:50]],
        })
    references = [
        str(row.get("url") or "")[:2000]
        for row in (payload.get("references") or [])[:30]
        if isinstance(row, dict) and str(row.get("url") or "").startswith("https://")
    ]
    return {
        "id": str(payload.get("id") or "")[:120],
        "aliases": aliases,
        "summary": str(payload.get("summary") or "")[:2000],
        "details": str(payload.get("details") or "")[:5000],
        "published": payload.get("published"),
        "modified": payload.get("modified"),
        "withdrawn": payload.get("withdrawn"),
        "affected": affected,
        "references": references,
        "severity": payload.get("severity") or [],
        "database_specific": payload.get("database_specific") or {},
    }


def query_many(packages, *, limit: int = MAX_PACKAGES, timeout: float = 20.0) -> dict[str, Any]:
    """Query every valid package version, splitting into OSV API-sized batches.

    The limit parameter controls packages per HTTP batch only. It never
    truncates the total inventory. OSV currently documents no request-rate
    limit; responses remain bounded to protect local memory.
    """
    normalized = []
    errors = []
    for raw in packages or []:
        try:
            normalized.append(normalize_package(raw))
        except Exception as exc:
            errors.append({
                "source": "osv", "error": type(exc).__name__, "message": str(exc)[:200],
            })

    result = {
        "items": [],
        "source_errors": errors,
        "sources": ["OSV.dev"],
    }
    if not normalized:
        return result

    try:
        batch_size = max(1, min(int(limit), MAX_PACKAGES))
    except (TypeError, ValueError):
        batch_size = MAX_PACKAGES

    unique_ids = []
    for offset in range(0, len(normalized), batch_size):
        chunk = normalized[offset:offset + batch_size]
        try:
            payload = _post_json(
                QUERY_BATCH_URL,
                {"queries": [
                    {
                        "package": {"ecosystem": item["ecosystem"], "name": item["name"]},
                        "version": item["version"],
                    }
                    for item in chunk
                ]},
                timeout,
            )
            rows = payload.get("results")
            if not isinstance(rows, list) or len(rows) != len(chunk):
                raise ValueError("OSV querybatch result count does not match package queries")
        except Exception as exc:
            result["source_errors"].append({
                "source": "osv_querybatch",
                "error": type(exc).__name__,
                "message": f"batch {offset // batch_size + 1}: {str(exc)[:200]}",
            })
            rows = [{} for _ in chunk]

        for index, package in enumerate(chunk):
            row = rows[index] if isinstance(rows[index], dict) else {}
            vulnerabilities = []
            for vuln in row.get("vulns") or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id") or "").strip()
                if not vuln_id or len(vuln_id) > 120:
                    continue
                vulnerabilities.append({"id": vuln_id, "modified": vuln.get("modified")})
                if vuln_id not in unique_ids:
                    unique_ids.append(vuln_id)
            result["items"].append({
                "package": package,
                "vulnerability_ids": vulnerabilities,
                "vulnerabilities": [],
            })

    details_by_id = {}
    for vuln_id in unique_ids:
        try:
            response = requests.get(
                VULN_URL + quote(vuln_id, safe="-._"),
                timeout=(5, max(1.0, min(float(timeout), 60.0))),
                headers={
                    "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
                    "Accept": "application/json",
                },
            )
            try:
                response.raise_for_status()
                body = response.content
                if len(body) > MAX_RESPONSE_BYTES:
                    raise ValueError("OSV vulnerability detail exceeds 32 MiB")
                detail_payload = json.loads(body)
            finally:
                response.close()
            if not isinstance(detail_payload, dict):
                raise ValueError("OSV vulnerability detail must be an object")
            details_by_id[vuln_id] = _normalize_vulnerability(detail_payload)
        except Exception as exc:
            result["source_errors"].append({
                "source": "osv_vulnerability",
                "error": type(exc).__name__,
                "message": f"{vuln_id}: {str(exc)[:180]}",
            })

    for item in result["items"]:
        for row in item["vulnerability_ids"]:
            detail = details_by_id.get(row["id"])
            if detail is not None:
                item["vulnerabilities"].append(detail)

    return result


__all__ = [
    "query_many", "normalize_package", "parse_purl",
    "QUERY_BATCH_URL", "VULN_URL", "PURL_ECOSYSTEM",
]
