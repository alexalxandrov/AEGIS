"""Local IP-to-ASN intelligence backed by the public IPtoASN bulk snapshot.

No IP is sent to a third-party API during scans. The official combined TSV
snapshot is downloaded explicitly and queried locally through SQLite range
indexes. IPtoASN publishes the dataset in the public domain (PDDL 1.0).
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import ipaddress
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any

import requests

from .. import config

IP2ASN_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
MAX_COMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_ROWS = 10_000_000


def database_path(path: str | Path | None = None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "ip_asn.sqlite3"))


def _connect(path: str | Path | None = None) -> sqlite3.Connection:
    target = database_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(target), timeout=60)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")
    connection.execute("PRAGMA busy_timeout=60000")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS ip_asn_meta (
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
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ip_asn_range'"
        ).fetchone()
        count = 0
        if table:
            count = int(connection.execute("SELECT COUNT(*) FROM ip_asn_range").fetchone()[0])
        meta = {
            row["key"]: {"value": row["value"], "updated_at": row["updated_at"]}
            for row in connection.execute(
                "SELECT key,value,updated_at FROM ip_asn_meta ORDER BY key"
            )
        }
        return {
            "database": str(database_path(path)),
            "ranges": count,
            "snapshot": meta,
            "ready": count > 0,
        }
    finally:
        connection.close()


def _ip_hex(value: str) -> tuple[int, str]:
    address = ipaddress.ip_address(value)
    width = 8 if address.version == 4 else 32
    return address.version, f"{int(address):0{width}x}"


def _download_snapshot(url: str, directory: Path, timeout: float) -> tuple[Path, str, int]:
    directory.mkdir(parents=True, exist_ok=True)
    fd, raw_path = tempfile.mkstemp(prefix="iptoasn-", suffix=".tsv.gz.part", dir=str(directory))
    os.close(fd)
    path = Path(raw_path)
    digest = hashlib.sha256()
    total = 0
    response = None
    try:
        response = requests.get(
            url,
            stream=True,
            timeout=(15, max(10.0, min(float(timeout), 600.0))),
            headers={
                "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
                "Accept": "application/gzip, application/octet-stream, */*",
            },
        )
        response.raise_for_status()
        with path.open("wb") as handle:
            for chunk in response.iter_content(1024 * 1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_COMPRESSED_BYTES:
                    raise ValueError("IPtoASN compressed snapshot exceeds safety ceiling")
                digest.update(chunk)
                handle.write(chunk)
        if total == 0:
            raise ValueError("IPtoASN returned an empty snapshot")
        return path, digest.hexdigest(), total
    except Exception:
        path.unlink(missing_ok=True)
        raise
    finally:
        if response is not None:
            response.close()


def _parse_range(row: list[str]) -> tuple[int, str, str, int, str, str] | None:
    if len(row) < 5:
        return None
    try:
        start = ipaddress.ip_address(row[0].strip())
        end = ipaddress.ip_address(row[1].strip())
        asn = int(row[2].strip())
    except (ValueError, TypeError):
        return None
    if start.version != end.version or int(start) > int(end):
        return None
    if asn < 0 or asn > 4294967295:
        return None
    width = 8 if start.version == 4 else 32
    country = row[3].strip().upper()[:2]
    if len(country) != 2 or not country.isalpha():
        country = ""
    description = "\t".join(row[4:])[:500]
    return (
        start.version,
        f"{int(start):0{width}x}",
        f"{int(end):0{width}x}",
        asn,
        country,
        description,
    )


def sync(
    *,
    path: str | Path | None = None,
    url: str = IP2ASN_URL,
    timeout: float = 300.0,
    force: bool = False,
) -> dict[str, Any]:
    """Download and atomically replace the local combined IPv4+IPv6 ASN table.

    Prefer publisher ETag metadata for zero-byte unchanged checks. If the
    server omits ETag, fall back to a streamed SHA-256 comparison.
    """
    db_path = database_path(path)
    connection = _connect(path)
    try:
        current_sha = connection.execute(
            "SELECT value FROM ip_asn_meta WHERE key='sha256'"
        ).fetchone()
        current_etag = connection.execute(
            "SELECT value FROM ip_asn_meta WHERE key='etag'"
        ).fetchone()
    finally:
        connection.close()

    remote_etag = None
    remote_modified = None
    head = None
    try:
        head = requests.head(
            url,
            timeout=(10, min(float(timeout), 30.0)),
            allow_redirects=True,
            headers={"User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0")},
        )
        if head.status_code < 400:
            remote_etag = head.headers.get("ETag")
            remote_modified = head.headers.get("Last-Modified")
    except requests.RequestException:
        remote_etag = None
        remote_modified = None
    finally:
        if head is not None:
            head.close()

    if (
        not force and remote_etag and current_etag and current_sha
        and current_etag["value"] == remote_etag
    ):
        return {
            "status": "unchanged",
            "ranges": status(path)["ranges"],
            "sha256": current_sha["value"],
            "etag": remote_etag,
            "compressed_bytes": 0,
        }

    downloaded_path: Path | None = None
    connection = _connect(path)
    try:
        downloaded_path, sha256, compressed_bytes = _download_snapshot(
            url, db_path.parent, timeout
        )
        if not force and current_sha and current_sha["value"] == sha256:
            now = time.time()
            for key, value in (("etag", remote_etag or ""), ("last_modified", remote_modified or "")):
                connection.execute(
                    """INSERT INTO ip_asn_meta(key,value,updated_at) VALUES(?,?,?)
                       ON CONFLICT(key) DO UPDATE SET
                         value=excluded.value,updated_at=excluded.updated_at""",
                    (key, value, now),
                )
            connection.commit()
            return {
                "status": "unchanged",
                "ranges": status(path)["ranges"],
                "sha256": sha256,
                "etag": remote_etag,
                "compressed_bytes": compressed_bytes,
            }

        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DROP TABLE IF EXISTS ip_asn_range_stage")
        connection.execute("""
            CREATE TABLE ip_asn_range_stage (
                family INTEGER NOT NULL,
                start_hex TEXT NOT NULL,
                end_hex TEXT NOT NULL,
                asn INTEGER NOT NULL,
                country TEXT NOT NULL,
                description TEXT NOT NULL
            )
        """)
        inserted = 0
        batch: list[tuple[int, str, str, int, str, str]] = []
        with gzip.open(downloaded_path, "rt", encoding="utf-8", errors="replace", newline="") as stream:
            reader = csv.reader(stream, delimiter="\t")
            for raw in reader:
                if not raw or raw[0].lstrip().startswith("#"):
                    continue
                parsed = _parse_range(raw)
                if parsed is None:
                    continue
                batch.append(parsed)
                if len(batch) >= 10_000:
                    connection.executemany(
                        "INSERT INTO ip_asn_range_stage VALUES(?,?,?,?,?,?)", batch
                    )
                    inserted += len(batch)
                    batch.clear()
                    if inserted > MAX_ROWS:
                        raise ValueError("IPtoASN row count exceeds safety ceiling")
            if batch:
                connection.executemany(
                    "INSERT INTO ip_asn_range_stage VALUES(?,?,?,?,?,?)", batch
                )
                inserted += len(batch)
        if inserted < 1000:
            raise ValueError(f"IPtoASN snapshot contains too few valid ranges: {inserted}")
        if inserted > MAX_ROWS:
            raise ValueError("IPtoASN row count exceeds safety ceiling")

        connection.execute(
            "CREATE INDEX idx_ip_asn_stage_lookup ON ip_asn_range_stage(family,start_hex)"
        )
        connection.execute("DROP TABLE IF EXISTS ip_asn_range")
        connection.execute("ALTER TABLE ip_asn_range_stage RENAME TO ip_asn_range")
        connection.execute("DROP INDEX idx_ip_asn_stage_lookup")
        connection.execute(
            "CREATE INDEX idx_ip_asn_lookup ON ip_asn_range(family,start_hex)"
        )
        now = time.time()
        metadata = (
            ("sha256", sha256),
            ("row_count", str(inserted)),
            ("source_url", url),
            ("last_sync", str(now)),
            ("etag", remote_etag or ""),
            ("last_modified", remote_modified or ""),
        )
        for key, value in metadata:
            connection.execute(
                """INSERT INTO ip_asn_meta(key,value,updated_at) VALUES(?,?,?)
                   ON CONFLICT(key) DO UPDATE SET
                     value=excluded.value,updated_at=excluded.updated_at""",
                (key, value, now),
            )
        connection.commit()
        return {
            "status": "updated",
            "ranges": inserted,
            "sha256": sha256,
            "etag": remote_etag,
            "compressed_bytes": compressed_bytes,
        }
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
        if downloaded_path is not None:
            downloaded_path.unlink(missing_ok=True)


def lookup_many(addresses, *, path: str | Path | None = None) -> dict[str, Any]:
    """Resolve every unique global IP against the local snapshot; no network calls."""
    normalized: list[str] = []
    seen = set()
    for value in addresses or []:
        try:
            address = ipaddress.ip_address(str(value or "").strip())
        except ValueError:
            continue
        if not address.is_global:
            continue
        canonical = str(address)
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)

    result: dict[str, Any] = {
        "items": [],
        "unmapped": [],
        "source_errors": [],
        "sources": ["Local IPtoASN snapshot"],
        "database": str(database_path(path)),
    }
    if not normalized:
        return result

    connection = _connect(path)
    try:
        ready = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ip_asn_range'"
        ).fetchone()
        if not ready:
            result["source_errors"].append({
                "source": "local_ip2asn",
                "error": "DatasetMissing",
                "message": "Run the explicit local IP-to-ASN snapshot sync first",
            })
            return result
        for ip_value in normalized:
            family, key = _ip_hex(ip_value)
            row = connection.execute(
                """SELECT start_hex,end_hex,asn,country,description
                   FROM ip_asn_range
                   WHERE family=? AND start_hex<=?
                   ORDER BY start_hex DESC LIMIT 1""",
                (family, key),
            ).fetchone()
            if row is None or key > row["end_hex"]:
                result["unmapped"].append(ip_value)
                continue
            result["items"].append({
                "ip": ip_value,
                "asn": row["asn"],
                "asn_label": f"AS{row['asn']}" if row["asn"] else None,
                "prefix": None,
                "country_code": row["country"] or None,
                "asn_name": row["description"] or None,
                "source": "local_ip2asn",
                "service": "Local IPtoASN snapshot",
                "snapshot_range_start": row["start_hex"],
                "snapshot_range_end": row["end_hex"],
            })
        return result
    finally:
        connection.close()


__all__ = ["database_path", "status", "sync", "lookup_many", "IP2ASN_URL"]
