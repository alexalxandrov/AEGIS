"""PURL normalization and local-only OSV database compatibility API.

Live per-package OSV querybatch/detail calls were replaced by the complete
local OSV snapshot in local_osv_db.py. These helpers remain for SBOM import,
CLI validation and callers migrating to the local database.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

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
    ecosystem_map = {key.lower(): value for key, value in PURL_ECOSYSTEM.items()}
    if ecosystem.lower() in ecosystem_map:
        ecosystem = ecosystem_map[ecosystem.lower()]
    if ecosystem not in ALLOWED_ECOSYSTEMS:
        raise ValueError("unsupported OSV ecosystem")
    if not name or len(name) > 500 or not version or len(version) > 200:
        raise ValueError("package name and version are required")
    if any(ch in name + version for ch in ("\x00", "\n", "\r")):
        raise ValueError("invalid package characters")
    return {"ecosystem": ecosystem, "name": name, "version": version}


def query_many(
    packages,
    *,
    limit: int | None = None,
    timeout: float | None = None,
    path=None,
) -> dict[str, Any]:
    """Backward-compatible package lookup against the local SQLite snapshot.

    limit and timeout are accepted only for call compatibility; neither
    controls nor truncates the local inventory lookup.
    """
    from . import local_osv_db
    values = list(packages or [])
    try:
        return local_osv_db.lookup_many(values, path=path)
    except RuntimeError as exc:
        if "snapshot is missing" not in str(exc):
            raise
        errors = []
        for raw in values:
            try:
                normalize_package(raw)
            except Exception as invalid:
                errors.append({
                    "source": "local_osv",
                    "error": type(invalid).__name__,
                    "message": str(invalid)[:240],
                })
            else:
                errors.append({
                    "source": "local_osv",
                    "error": "DatasetMissing",
                    "message": "local OSV snapshot is missing; run --sync-local-osv",
                })
        return {
            "items": [],
            "source_errors": errors,
            "sources": ["Local OSV full database snapshot"],
        }


__all__ = [
    "query_many", "normalize_package", "parse_purl",
    "PURL_ECOSYSTEM", "ALLOWED_ECOSYSTEMS", "CVE_RE",
]
