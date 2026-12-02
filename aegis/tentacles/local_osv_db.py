"""Offline OSV vulnerability database importer and package matcher.

OSV publishes a complete multi-ecosystem ZIP snapshot in a public GCS bucket.
This module imports that snapshot into SQLite so ordinary scans do not send
package names or versions to the OSV query API.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import time
import zipfile
import shutil
from pathlib import Path
from typing import Any

import requests

from .. import config
from . import osv

OSV_ALL_ZIP = "https://storage.googleapis.com/osv-vulnerabilities/all.zip"
OSV_ECOSYSTEMS = "https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt"
MAX_RECORD_BYTES = 32 * 1024 * 1024
MAX_COMPRESSED_BYTES = 20 * 1024 * 1024 * 1024
BATCH_SIZE = 1000


def database_path(path: str | Path | None = None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "osv.sqlite3"))


def _connect(path: str | Path | None = None) -> sqlite3.Connection:
    target = database_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(target), timeout=60)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")
    connection.execute("PRAGMA busy_timeout=60000")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS osv_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at REAL NOT NULL
        )
    """)
    connection.commit()
    return connection


def status(path: str | Path | None = None) -> dict[str, Any]:
    connection = _connect(path)
    try:
        tables = {
            row["name"] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if "osv_vulnerability" not in tables:
            return {
                "database": str(database_path(path)),
                "vulnerabilities": 0,
                "package_mappings": 0,
                "ecosystems": 0,
                "ready": False,
                "snapshot": {},
            }
        vulnerabilities = int(connection.execute(
            "SELECT COUNT(*) FROM osv_vulnerability"
        ).fetchone()[0])
        package_mappings = int(connection.execute(
            "SELECT COUNT(*) FROM osv_affected_package"
        ).fetchone()[0])
        ecosystems = int(connection.execute(
            "SELECT COUNT(DISTINCT ecosystem) FROM osv_affected_package"
        ).fetchone()[0])
        meta = {
            row["key"]: {"value": row["value"], "updated_at": row["updated_at"]}
            for row in connection.execute(
                "SELECT key,value,updated_at FROM osv_meta ORDER BY key"
            )
        }
        return {
            "database": str(database_path(path)),
            "vulnerabilities": vulnerabilities,
            "package_mappings": package_mappings,
            "ecosystems": ecosystems,
            "snapshot": meta,
            "ready": vulnerabilities > 0 and package_mappings > 0,
        }
    finally:
        connection.close()


def _version_key(value: str) -> tuple:
    tokens = re.findall(r"[0-9]+|[A-Za-z]+", str(value or "").strip().lstrip("vV"))
    result = []
    for token in tokens:
        if token.isdigit():
            result.append((0, int(token)))
        else:
            result.append((1, token.casefold()))
    return tuple(result)


def _compare_versions(left: str, right: str) -> int:
    left, right = str(left or "").strip(), str(right or "").strip()
    if left == right:
        return 0
    try:
        from packaging.version import Version
        a, b = Version(left), Version(right)
        return (a > b) - (a < b)
    except Exception:
        a, b = _version_key(left), _version_key(right)
        width = max(len(a), len(b))
        a += ((0, 0),) * (width - len(a))
        b += ((0, 0),) * (width - len(b))
        return (a > b) - (a < b)


def _range_contains(version: str, range_record: dict) -> bool:
    if str(range_record.get("type") or "").upper() not in {"ECOSYSTEM", "SEMVER"}:
        return False
    events = range_record.get("events") or []
    introduced = None
    for event in events:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            introduced = str(event["introduced"])
        elif "fixed" in event:
            boundary = str(event["fixed"])
            if introduced is not None:
                if (
                    _compare_versions(version, introduced) >= 0
                    and _compare_versions(version, boundary) < 0
                ):
                    return True
            introduced = None
        elif "last_affected" in event:
            boundary = str(event["last_affected"])
            if introduced is not None:
                if (
                    _compare_versions(version, introduced) >= 0
                    and _compare_versions(version, boundary) <= 0
                ):
                    return True
            introduced = None
        elif "limit" in event:
            boundary = str(event["limit"])
            if introduced is not None:
                if (
                    _compare_versions(version, introduced) >= 0
                    and _compare_versions(version, boundary) < 0
                ):
                    return True
            introduced = None
    return introduced is not None and _compare_versions(version, introduced) >= 0


def _affected_matches(affected: dict, version: str) -> tuple[bool, str | None]:
    versions = affected.get("versions") or []
    if any(str(item) == str(version) for item in versions):
        return True, "exact"
    for range_record in affected.get("ranges") or []:
        if _range_contains(version, range_record):
            return True, "ecosystem-range"
    return False, None


def _record_packages(record: dict):
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        if not isinstance(package, dict):
            continue
        ecosystem = str(package.get("ecosystem") or "").strip()
        name = str(package.get("name") or "").strip()
        if not ecosystem or not name:
            continue
        yield {
            "ecosystem": ecosystem,
            "package_name": name,
            "purl": str(package.get("purl") or ""),
            "versions_json": json.dumps(affected.get("versions") or [], ensure_ascii=False),
            "ranges_json": json.dumps(affected.get("ranges") or [], ensure_ascii=False),
        }


def _download(url: str, directory: Path, timeout: float = 600.0) -> tuple[Path, str, int]:
    directory.mkdir(parents=True, exist_ok=True)
    fd, filename = tempfile.mkstemp(prefix="aegis-osv-", suffix=".zip.part", dir=str(directory))
    os.close(fd)
    target = Path(filename)
    digest = hashlib.sha256()
    total = 0
    response = None
    try:
        response = requests.get(
            url,
            stream=True,
            timeout=(20, max(30.0, min(float(timeout), 1800.0))),
            headers={
                "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
                "Accept": "application/zip, application/octet-stream, */*",
            },
        )
        response.raise_for_status()
        with target.open("wb") as stream:
            for chunk in response.iter_content(1024 * 1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_COMPRESSED_BYTES:
                    raise ValueError("OSV full database archive exceeds 20 GiB safety ceiling")
                free_space = shutil.disk_usage(directory).free
                if free_space < 512 * 1024 * 1024:
                    raise OSError("insufficient free disk space for OSV snapshot download")
                digest.update(chunk)
                stream.write(chunk)
        if total == 0:
            raise ValueError("OSV full database download was empty")
        return target, digest.hexdigest(), total
    except Exception:
        target.unlink(missing_ok=True)
        raise
    finally:
        if response is not None:
            response.close()


def _parse_member(raw: bytes) -> dict | None:
    if not raw or len(raw) > MAX_RECORD_BYTES:
        return None
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(value, dict):
        return None
    vuln_id = str(value.get("id") or "").strip()
    if not vuln_id or len(vuln_id) > 200:
        return None
    return value


def import_zip(
    archive_path: str | Path,
    *,
    path: str | Path | None = None,
    source_sha256: str | None = None,
    source_etag: str | None = None,
) -> dict[str, Any]:
    """Atomically replace the local OSV snapshot from the official all.zip file."""
    archive = Path(archive_path)
    if not archive.is_file():
        raise FileNotFoundError(str(archive))
    connection = _connect(path)
    imported = 0
    package_rows = 0
    batch_vulns = []
    batch_packages = []
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DROP TABLE IF EXISTS osv_vulnerability_stage")
        connection.execute("DROP TABLE IF EXISTS osv_affected_package_stage")
        connection.execute("""
            CREATE TABLE osv_vulnerability_stage (
                vuln_id TEXT PRIMARY KEY,
                modified TEXT,
                published TEXT,
                withdrawn TEXT,
                raw_json TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE osv_affected_package_stage (
                vuln_id TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package_name TEXT NOT NULL,
                package_key TEXT NOT NULL,
                purl TEXT NOT NULL,
                versions_json TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                UNIQUE(vuln_id,ecosystem,package_key,record_hash)
            )
        """)
        with zipfile.ZipFile(archive, "r") as zipped:
            for member in zipped.infolist():
                if member.is_dir() or not member.filename.lower().endswith(".json"):
                    continue
                if member.file_size > MAX_RECORD_BYTES:
                    raise ValueError(
                        f"OSV record exceeds {MAX_RECORD_BYTES} bytes: {member.filename}"
                    )
                with zipped.open(member, "r") as handle:
                    record = _parse_member(handle.read(MAX_RECORD_BYTES + 1))
                if not record:
                    continue
                vuln_id = str(record["id"])
                raw_json = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
                batch_vulns.append((
                    vuln_id,
                    str(record.get("modified") or ""),
                    str(record.get("published") or ""),
                    str(record.get("withdrawn") or ""),
                    raw_json,
                ))
                for package in _record_packages(record):
                    batch_packages.append((
                        vuln_id,
                        package["ecosystem"],
                        package["package_name"],
                        package["package_name"].casefold(),
                        package["purl"],
                        package["versions_json"],
                        package["ranges_json"],
                        hashlib.sha256(
                            (package["versions_json"] + "\\0" + package["ranges_json"]).encode("utf-8")
                        ).hexdigest(),
                    ))
                if len(batch_vulns) >= BATCH_SIZE:
                    connection.executemany(
                        "INSERT OR REPLACE INTO osv_vulnerability_stage VALUES(?,?,?,?,?)",
                        batch_vulns,
                    )
                    imported += len(batch_vulns)
                    batch_vulns.clear()
                if len(batch_packages) >= BATCH_SIZE * 4:
                    connection.executemany(
                        "INSERT OR IGNORE INTO osv_affected_package_stage VALUES(?,?,?,?,?,?,?,?)",
                        batch_packages,
                    )
                    package_rows += len(batch_packages)
                    batch_packages.clear()
        if batch_vulns:
            connection.executemany(
                "INSERT OR REPLACE INTO osv_vulnerability_stage VALUES(?,?,?,?,?)",
                batch_vulns,
            )
            imported += len(batch_vulns)
        if batch_packages:
            connection.executemany(
                "INSERT OR IGNORE INTO osv_affected_package_stage VALUES(?,?,?,?,?,?,?,?)",
                batch_packages,
            )
            package_rows += len(batch_packages)
        imported = int(connection.execute(
            "SELECT COUNT(*) FROM osv_vulnerability_stage"
        ).fetchone()[0])
        package_rows = int(connection.execute(
            "SELECT COUNT(*) FROM osv_affected_package_stage"
        ).fetchone()[0])
        if imported == 0 or package_rows == 0:
            raise ValueError("OSV archive did not contain usable vulnerability/package records")

        connection.execute(
            "CREATE INDEX idx_osv_stage_package ON osv_affected_package_stage(ecosystem,package_key)"
        )
        connection.execute("DROP TABLE IF EXISTS osv_affected_package")
        connection.execute("DROP TABLE IF EXISTS osv_vulnerability")
        connection.execute(
            "ALTER TABLE osv_vulnerability_stage RENAME TO osv_vulnerability"
        )
        connection.execute(
            "ALTER TABLE osv_affected_package_stage RENAME TO osv_affected_package"
        )
        connection.execute("DROP INDEX idx_osv_stage_package")
        connection.execute(
            "CREATE INDEX idx_osv_package_lookup ON osv_affected_package(ecosystem,package_key)"
        )
        connection.execute(
            "CREATE INDEX idx_osv_vuln_modified ON osv_vulnerability(modified)"
        )
        now = time.time()
        metadata = {
            "source_url": OSV_ALL_ZIP,
            "sha256": source_sha256 or _file_sha256(archive),
            "etag": source_etag or "",
            "vulnerability_count": str(imported),
            "package_mapping_count": str(package_rows),
        }
        for key, value in metadata.items():
            connection.execute(
                """INSERT INTO osv_meta(key,value,updated_at) VALUES(?,?,?)
                   ON CONFLICT(key) DO UPDATE SET
                     value=excluded.value,updated_at=excluded.updated_at""",
                (key, value, now),
            )
        connection.commit()
        return {
            "status": "updated", "vulnerabilities": imported,
            "package_mappings": package_rows, "sha256": metadata["sha256"],
        }
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sync(
    *,
    path: str | Path | None = None,
    url: str = OSV_ALL_ZIP,
    timeout: float = 600.0,
    force: bool = False,
) -> dict[str, Any]:
    """Download the complete OSV snapshot; skip the transfer when ETag is unchanged."""
    target = database_path(path)
    connection = _connect(path)
    try:
        current_sha = connection.execute(
            "SELECT value FROM osv_meta WHERE key='sha256'"
        ).fetchone()
        current_etag = connection.execute(
            "SELECT value FROM osv_meta WHERE key='etag'"
        ).fetchone()
    finally:
        connection.close()

    remote_etag = None
    head_response = None
    try:
        head_response = requests.head(
            url,
            timeout=(10, min(float(timeout), 30.0)),
            allow_redirects=True,
            headers={"User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0")},
        )
        if head_response.status_code < 400:
            remote_etag = head_response.headers.get("ETag")
    except requests.RequestException:
        remote_etag = None
    finally:
        if head_response is not None:
            head_response.close()

    if (
        not force and remote_etag and current_etag
        and current_etag["value"] == remote_etag and current_sha
    ):
        return {
            "status": "unchanged",
            "sha256": current_sha["value"],
            "etag": remote_etag,
            "compressed_bytes": 0,
            "snapshot": status(path),
        }

    archive_path = None
    try:
        archive_path, digest, compressed_bytes = _download(url, target.parent, timeout)
        if not force and current_sha and current_sha["value"] == digest:
            connection = _connect(path)
            try:
                now = time.time()
                connection.execute(
                    """INSERT INTO osv_meta(key,value,updated_at) VALUES('etag',?,?)
                       ON CONFLICT(key) DO UPDATE SET
                         value=excluded.value,updated_at=excluded.updated_at""",
                    (remote_etag or "", now),
                )
                connection.commit()
            finally:
                connection.close()
            return {
                "status": "unchanged",
                "sha256": digest,
                "etag": remote_etag,
                "compressed_bytes": compressed_bytes,
                "snapshot": status(path),
            }
        result = import_zip(
            archive_path,
            path=path,
            source_sha256=digest,
            source_etag=remote_etag,
        )
        result["compressed_bytes"] = compressed_bytes
        result["snapshot"] = status(path)
        return result
    finally:
        if archive_path is not None:
            archive_path.unlink(missing_ok=True)


def _lookup_conn(
    connection: sqlite3.Connection,
    ecosystem: str,
    package_name: str,
    version: str,
) -> list[dict[str, Any]]:
    rows = connection.execute(
        """SELECT v.raw_json
           FROM osv_affected_package a
           JOIN osv_vulnerability v ON v.vuln_id=a.vuln_id
           WHERE a.ecosystem=? AND a.package_key=?""",
        (ecosystem, package_name.casefold()),
    ).fetchall()
    matches = []
    seen = set()
    for row in rows:
        record = json.loads(row["raw_json"])
        vuln_id = str(record.get("id") or "")
        if vuln_id in seen:
            continue
        seen.add(vuln_id)
        match_reason = None
        for affected in record.get("affected") or []:
            if not isinstance(affected, dict):
                continue
            package = affected.get("package") or {}
            if (
                str(package.get("ecosystem") or "") != ecosystem
                or str(package.get("name") or "").casefold() != package_name.casefold()
            ):
                continue
            matched, reason = _affected_matches(affected, version)
            if matched:
                match_reason = reason
                break
        if match_reason:
            matches.append({
                **record,
                "_aegis_match": {
                    "ecosystem": ecosystem,
                    "package": package_name,
                    "version": version,
                    "method": match_reason,
                },
            })
    matches.sort(
        key=lambda item: (str(item.get("modified") or ""), str(item.get("id") or "")),
        reverse=True,
    )
    return matches


def lookup(
    ecosystem: str,
    package_name: str,
    version: str,
    *,
    path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return every local OSV advisory matching a package/version."""
    ecosystem = str(ecosystem or "").strip()
    package_name = str(package_name or "").strip()
    version = str(version or "").strip()
    if not ecosystem or not package_name or not version:
        raise ValueError("ecosystem, package name and version are required")
    connection = _connect(path)
    try:
        tables = {
            row["name"] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if "osv_affected_package" not in tables:
            raise RuntimeError("local OSV snapshot is missing; run --sync-local-osv")
        return _lookup_conn(connection, ecosystem, package_name, version)
    finally:
        connection.close()


def lookup_many(packages, *, path: str | Path | None = None) -> dict[str, Any]:
    """Use one local SQLite connection for the complete package inventory."""
    result = {
        "items": [],
        "source_errors": [],
        "sources": ["Local OSV full database snapshot"],
    }
    connection = _connect(path)
    try:
        tables = {
            row["name"] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if "osv_affected_package" not in tables:
            raise RuntimeError("local OSV snapshot is missing; run --sync-local-osv")
        for raw in packages or []:
            try:
                package = osv.normalize_package(raw)
                matches = _lookup_conn(
                    connection,
                    package["ecosystem"],
                    package["name"],
                    package["version"],
                )
                result["items"].append({
                    "asset_value": str(raw),
                    "package": package,
                    "vulnerability_ids": [
                        {"id": item.get("id"), "modified": item.get("modified")}
                        for item in matches
                    ],
                    "vulnerabilities": matches,
                })
            except Exception as exc:
                result["source_errors"].append({
                    "source": "local_osv",
                    "error": type(exc).__name__,
                    "message": str(exc)[:240],
                })
        return result
    finally:
        connection.close()


__all__ = [
    "OSV_ALL_ZIP", "database_path", "status", "import_zip", "sync",
    "lookup", "lookup_many",
]
