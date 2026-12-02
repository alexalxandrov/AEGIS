"""SBOM import helpers for CycloneDX, SPDX and Syft JSON.

Only explicit PURLs are imported as package assets. No package names or
versions are guessed from banners, filenames or other incomplete metadata.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from . import db

MAX_SBOM_BYTES = 50 * 1024 * 1024
MAX_COMPONENTS = 50000


def _clean(value: Any, limit: int = 1000) -> str:
    return str(value or "").strip()[:limit]


def _component_record(row: dict[str, Any], purl: str) -> dict[str, Any]:
    licenses = []
    for item in (row.get("licenses") or [])[:20]:
        if not isinstance(item, dict):
            continue
        license_data = item.get("license") or item.get("expression") or {}
        if isinstance(license_data, str):
            value = license_data
        elif isinstance(license_data, dict):
            value = license_data.get("id") or license_data.get("name") or ""
        else:
            value = ""
        value = _clean(value, 160)
        if value and value not in licenses:
            licenses.append(value)
    supplier = row.get("supplier") or row.get("publisher") or {}
    if isinstance(supplier, dict):
        supplier = supplier.get("name") or supplier.get("url") or ""
    return {
        "purl": purl,
        "name": _clean(row.get("name"), 500),
        "version": _clean(row.get("version") or row.get("versionInfo"), 200),
        "type": _clean(row.get("type"), 80),
        "supplier": _clean(supplier, 300),
        "licenses": licenses,
        "bom_ref": _clean(row.get("bom-ref") or row.get("SPDXID"), 200),
    }


def _cyclonedx(payload: dict[str, Any]) -> list[dict[str, Any]]:
    found = []
    stack = list(reversed(payload.get("components") or []))
    visited = 0
    while stack and visited < MAX_COMPONENTS:
        row = stack.pop()
        visited += 1
        if not isinstance(row, dict):
            continue
        nested = row.get("components") or []
        if isinstance(nested, list):
            stack.extend(reversed(nested[:MAX_COMPONENTS]))
        purl = _clean(row.get("purl"), 2048)
        if purl.startswith("pkg:"):
            found.append(_component_record(row, purl))
    return found


def _spdx(payload: dict[str, Any]) -> list[dict[str, Any]]:
    found = []
    for row in (payload.get("packages") or [])[:MAX_COMPONENTS]:
        if not isinstance(row, dict):
            continue
        purls = []
        for reference in (row.get("externalRefs") or [])[:100]:
            if not isinstance(reference, dict):
                continue
            locator = _clean(reference.get("referenceLocator"), 2048)
            if locator.startswith("pkg:"):
                purls.append(locator)
        for purl in sorted(set(purls)):
            found.append(_component_record(row, purl))
    return found


def _syft(payload: dict[str, Any]) -> list[dict[str, Any]]:
    found = []
    for row in (payload.get("artifacts") or [])[:MAX_COMPONENTS]:
        if not isinstance(row, dict):
            continue
        purl = _clean(row.get("purl"), 2048)
        if purl.startswith("pkg:"):
            found.append(_component_record(row, purl))
    return found


def parse_sbom(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize known JSON SBOM formats into deduplicated PURL components."""
    if not isinstance(payload, dict):
        raise ValueError("SBOM root must be a JSON object")
    fmt = _clean(payload.get("bomFormat") or payload.get("spdxVersion"), 80).lower()
    if fmt == "cyclonedx":
        components = _cyclonedx(payload)
        format_name = "CycloneDX"
    elif fmt.startswith("spdx-") or fmt.startswith("spdx "):
        components = _spdx(payload)
        format_name = "SPDX"
    elif isinstance(payload.get("artifacts"), list) and isinstance(payload.get("descriptor"), dict):
        components = _syft(payload)
        format_name = "Syft JSON"
    else:
        raise ValueError("unsupported SBOM JSON format (expected CycloneDX, SPDX or Syft)")
    by_purl = {}
    for component in components:
        by_purl.setdefault(component["purl"], component)
    return {
        "format": format_name,
        "serial_number": _clean(payload.get("serialNumber") or payload.get("documentNamespace"), 500),
        "metadata": payload.get("metadata") or {},
        "components": [by_purl[key] for key in sorted(by_purl)],
        "components_seen": len(components),
    }


def import_payload(
    conn,
    org_id: int,
    payload: dict[str, Any],
    *,
    source: str = "sbom_import",
) -> dict[str, Any]:
    """Import explicit package PURLs from an already-decoded SBOM object."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) <= 0 or len(encoded) > MAX_SBOM_BYTES:
        raise ValueError(f"SBOM size must be between 1 byte and {MAX_SBOM_BYTES} bytes")
    report = parse_sbom(payload)
    components = report["components"]
    added = 0
    observations_new = 0
    for component in components:
        package_id, created = db.insert_asset(
            conn, org_id, "package", component["purl"], "CANDIDATE"
        )
        if created:
            added += 1
        value = {
            "sbom_format": report["format"],
            "sbom_serial_number": report["serial_number"],
            "component": component,
        }
        if db.insert_observation(
            conn, package_id, source, "component", value,
            source_class="software-inventory", confidence=0.9,
        ):
            observations_new += 1
    conn.commit()
    return {
        "format": report["format"],
        "components_seen": report["components_seen"],
        "packages_imported": len(components),
        "assets_new": added,
        "observations_new": observations_new,
        "source": source,
    }


def import_file(conn, org_id: int, file_path: str | Path) -> dict[str, Any]:
    """Import explicit PURLs from an SBOM file into an organization's inventory."""
    path = Path(file_path).expanduser()
    size = path.stat().st_size
    if size <= 0 or size > MAX_SBOM_BYTES:
        raise ValueError(f"SBOM size must be between 1 byte and {MAX_SBOM_BYTES} bytes")
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    result = import_payload(conn, org_id, payload, source="sbom_import")
    result["source"] = str(path)
    return result


def scan_local_directory(
    conn,
    org_id: int,
    directory: str | Path,
    *,
    timeout: int = 300,
) -> dict[str, Any]:
    """Generate a local CycloneDX SBOM with Syft and import its package PURLs.

    This deliberately uses Syft's dir: source, never a container daemon,
    registry reference, Docker socket, remote image, shell, or network target.
    """
    target = Path(directory).expanduser().resolve(strict=True)
    if not target.is_dir():
        raise ValueError("Syft local scan requires an existing directory")
    binary = shutil.which("syft")
    if not binary:
        raise FileNotFoundError("syft is not installed; install the standalone Syft binary")
    timeout_value = max(10, min(int(timeout), 1800))
    command = [binary, f"dir:{target}", "-o", "cyclonedx-json"]

    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        try:
            process = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                timeout=timeout_value,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(f"Syft timed out after {timeout_value} seconds") from exc
        stderr_file.seek(0, 2)
        stderr_size = stderr_file.tell()
        stderr_file.seek(max(0, stderr_size - 8192))
        stderr_text = stderr_file.read(8192).decode("utf-8", errors="replace")
        if process.returncode != 0:
            raise RuntimeError(
                f"Syft exited with {process.returncode}: {stderr_text[-1000:]}"
            )
        stdout_file.seek(0, 2)
        output_size = stdout_file.tell()
        if output_size <= 0 or output_size > MAX_SBOM_BYTES:
            raise ValueError(
                f"Syft SBOM size must be between 1 byte and {MAX_SBOM_BYTES} bytes"
            )
        stdout_file.seek(0)
        payload = json.loads(stdout_file.read(MAX_SBOM_BYTES + 1).decode("utf-8-sig"))

    result = import_payload(
        conn, org_id, payload,
        source="local_syft",
    )
    result["scanner"] = "syft"
    result["path"] = str(target)
    result["stderr"] = stderr_text[-2000:]
    return result


__all__ = ["parse_sbom", "import_payload", "import_file", "scan_local_directory", "MAX_SBOM_BYTES", "MAX_COMPONENTS"]
