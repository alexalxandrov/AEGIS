"""Offline NRO/RIR delegated-resource statistics.

The NRO publishes a consolidated daily delegated-extended file containing
IPv4, IPv6 and ASN allocations from the five Regional Internet Registries.
This module downloads that public bulk file explicitly and indexes it locally.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import sqlite3
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

import requests

from .. import config

NRO_DELEGATED_URL = "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats"
MAX_LINE_BYTES = 64 * 1024
MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024


def database_path(path=None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "rir_stats.sqlite3"))


def _connect(path=None):
    target = database_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=60)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=60000")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rir_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at REAL NOT NULL
        )
    """)
    # Convert development snapshots created with unpadded decimal text
    # keys to the fixed-width sortable representation used by the current index.
    has_ranges = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rir_resource'"
    ).fetchone()
    key_format = conn.execute(
        "SELECT value FROM rir_meta WHERE key='index_key_format'"
    ).fetchone()
    if has_ranges and (key_format is None or key_format["value"] != "fixed-width-decimal-v1"):
        conn.execute("BEGIN IMMEDIATE")
        for row in conn.execute(
            "SELECT rowid,family,start_num,end_num FROM rir_resource"
        ).fetchall():
            width = 39 if int(row["family"]) in (4, 6) else 10
            conn.execute(
                "UPDATE rir_resource SET start_num=?,end_num=? WHERE rowid=?",
                (
                    str(int(row["start_num"])).zfill(width),
                    str(int(row["end_num"])).zfill(width),
                    row["rowid"],
                ),
            )
        conn.execute(
            """INSERT INTO rir_meta(key,value,updated_at) VALUES('index_key_format','fixed-width-decimal-v1',?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at""",
            (time.time(),),
        )
        conn.commit()
    conn.commit()
    return conn


def _parse_record(line: str):
    fields = line.rstrip("\r\n").split("|")
    if len(fields) < 7:
        return None
    registry, country, kind, start, value, date, status = fields[:7]
    registry = registry.strip().lower()
    country = country.strip().upper()
    kind = kind.strip().lower()
    start = start.strip()
    value = value.strip()
    date = date.strip()
    status = status.strip().lower()
    if registry not in {"afrinic", "apnic", "arin", "lacnic", "ripencc"}:
        return None
    if kind not in {"ipv4", "ipv6", "asn"}:
        return None
    try:
        if kind == "ipv4":
            first = int(ipaddress.IPv4Address(start))
            count = int(value)
            if count < 1 or first + count - 1 > (1 << 32) - 1:
                return None
            family, start_num, end_num, prefix = 4, first, first + count - 1, None
        elif kind == "ipv6":
            network = ipaddress.IPv6Network(f"{start}/{int(value)}", strict=False)
            family, start_num, end_num, prefix = (
                6, int(network.network_address), int(network.broadcast_address), int(value)
            )
        else:
            first = int(start)
            count = int(value)
            if count < 1 or first < 0 or first + count - 1 > 4294967295:
                return None
            family, start_num, end_num, prefix = 0, first, first + count - 1, None
    except (ValueError, TypeError, OverflowError):
        return None
    extensions = "|".join(fields[7:])[:2000] if len(fields) > 7 else ""
    return (
        registry, country, kind, family, start_num, end_num, prefix,
        date[:16], status[:40], extensions,
    )


def status(path=None) -> dict[str, Any]:
    conn = _connect(path)
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rir_resource'"
        ).fetchone()
        if not exists:
            return {"database": str(database_path(path)), "records": 0, "ready": False, "snapshot": {}}
        count = int(conn.execute("SELECT COUNT(*) FROM rir_resource").fetchone()[0])
        by_type = {
            row["resource_type"]: row["count"]
            for row in conn.execute(
                "SELECT resource_type,COUNT(*) count FROM rir_resource GROUP BY resource_type"
            )
        }
        by_registry = {
            row["registry"]: row["count"]
            for row in conn.execute(
                "SELECT registry,COUNT(*) count FROM rir_resource GROUP BY registry"
            )
        }
        meta = {
            row["key"]: {"value": row["value"], "updated_at": row["updated_at"]}
            for row in conn.execute("SELECT key,value,updated_at FROM rir_meta")
        }
        return {
            "database": str(database_path(path)),
            "records": count,
            "by_type": by_type,
            "by_registry": by_registry,
            "snapshot": meta,
            "ready": count > 0,
        }
    finally:
        conn.close()


def import_file(file_path, *, path=None, sha256=None, etag=None, last_modified=None) -> dict[str, Any]:
    source = Path(file_path)
    if not source.is_file():
        raise FileNotFoundError(str(source))
    conn = _connect(path)
    total = 0
    counts = {"ipv4": 0, "ipv6": 0, "asn": 0}
    batch = []
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DROP TABLE IF EXISTS rir_resource_stage")
        conn.execute("""
            CREATE TABLE rir_resource_stage (
                registry TEXT NOT NULL,
                country TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                family INTEGER NOT NULL,
                start_num TEXT NOT NULL,
                end_num TEXT NOT NULL,
                prefix INTEGER,
                allocation_date TEXT,
                status TEXT NOT NULL,
                extensions TEXT NOT NULL
            )
        """)
        with source.open("rb") as raw:
            for raw_line in raw:
                if len(raw_line) > MAX_LINE_BYTES:
                    raise ValueError(f"NRO/RIR delegated record exceeds {MAX_LINE_BYTES} bytes")
                line = raw_line.decode("utf-8", errors="replace")
                if not line or line.startswith("#") or line.startswith("2|"):
                    continue
                parsed = _parse_record(line)
                if parsed is None:
                    continue
                batch.append((
                    parsed[0], parsed[1], parsed[2], parsed[3],
                    str(parsed[4]).zfill(39 if parsed[3] in (4, 6) else 10), str(parsed[5]).zfill(39 if parsed[3] in (4, 6) else 10), parsed[6],
                    parsed[7], parsed[8], parsed[9],
                ))
                if len(batch) >= 10_000:
                    conn.executemany(
                        "INSERT INTO rir_resource_stage VALUES(?,?,?,?,?,?,?,?,?,?)", batch
                    )
                    for row in batch:
                        counts[row[2]] += 1
                    total += len(batch)
                    batch.clear()
            if batch:
                conn.executemany(
                    "INSERT INTO rir_resource_stage VALUES(?,?,?,?,?,?,?,?,?,?)", batch
                )
                for row in batch:
                    counts[row[2]] += 1
                total += len(batch)
        if total < 1000:
            raise ValueError(f"RIR delegated file has too few valid records: {total}")
        conn.execute(
            "CREATE INDEX idx_rir_stage_ip ON rir_resource_stage(resource_type,family,start_num)"
        )
        conn.execute("DROP TABLE IF EXISTS rir_resource")
        conn.execute("ALTER TABLE rir_resource_stage RENAME TO rir_resource")
        conn.execute("DROP INDEX idx_rir_stage_ip")
        conn.execute(
            "CREATE INDEX idx_rir_resource_ip ON rir_resource(resource_type,family,start_num)"
        )
        conn.execute(
            "CREATE INDEX idx_rir_resource_registry ON rir_resource(registry,country)"
        )
        now = time.time()
        metadata = {
            "source_url": NRO_DELEGATED_URL,
            "sha256": sha256 or _file_sha256(source),
            "etag": etag or "",
            "last_modified": last_modified or "",
            "records": str(total),
            "index_key_format": "fixed-width-decimal-v1",
            "ipv4": str(counts["ipv4"]),
            "ipv6": str(counts["ipv6"]),
            "asn": str(counts["asn"]),
        }
        for key, value in metadata.items():
            conn.execute(
                """INSERT INTO rir_meta(key,value,updated_at) VALUES(?,?,?)
                   ON CONFLICT(key) DO UPDATE SET
                     value=excluded.value,updated_at=excluded.updated_at""",
                (key, value, now),
            )
        conn.commit()
        return {"status": "updated", "records": total, "by_type": counts, "sha256": metadata["sha256"]}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sync(*, path=None, url=NRO_DELEGATED_URL, timeout=600.0, force=False) -> dict[str, Any]:
    """Refresh the consolidated RIR snapshot, preferring publisher ETag checks."""
    target = database_path(path)
    conn = _connect(path)
    try:
        current = conn.execute(
            "SELECT value FROM rir_meta WHERE key='sha256'"
        ).fetchone()
        current_etag = conn.execute(
            "SELECT value FROM rir_meta WHERE key='etag'"
        ).fetchone()
    finally:
        conn.close()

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
        not force and remote_etag and current_etag and current
        and current_etag["value"] == remote_etag
    ):
        return {
            "status": "unchanged",
            "sha256": current["value"],
            "etag": remote_etag,
            "bytes": 0,
            "snapshot": status(path),
        }

    fd, name = tempfile.mkstemp(
        prefix="aegis-rir-", suffix=".txt.part", dir=str(target.parent)
    )
    os.close(fd)
    temporary = Path(name)
    response = None
    digest = hashlib.sha256()
    total_bytes = 0
    try:
        response = requests.get(
            url,
            stream=True,
            timeout=(20, max(30.0, min(float(timeout), 1800.0))),
            headers={
                "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
                "Accept": "text/plain, application/octet-stream, */*",
            },
        )
        response.raise_for_status()
        response_etag = response.headers.get("ETag") or remote_etag
        response_modified = response.headers.get("Last-Modified") or remote_modified
        with temporary.open("wb") as stream:
            for chunk in response.iter_content(1024 * 1024):
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > MAX_DOWNLOAD_BYTES:
                    raise ValueError("NRO/RIR delegated snapshot exceeds 512 MiB safety ceiling")
                if shutil.disk_usage(target.parent).free < 256 * 1024 * 1024:
                    raise OSError("insufficient free disk space for NRO/RIR snapshot")
                digest.update(chunk)
                stream.write(chunk)
        sha = digest.hexdigest()
        if current and current["value"] == sha and not force:
            conn = _connect(path)
            try:
                now = time.time()
                for key, value in (("etag", response_etag or ""), ("last_modified", response_modified or "")):
                    conn.execute(
                        """INSERT INTO rir_meta(key,value,updated_at) VALUES(?,?,?)
                           ON CONFLICT(key) DO UPDATE SET
                             value=excluded.value,updated_at=excluded.updated_at""",
                        (key, value, now),
                    )
                conn.commit()
            finally:
                conn.close()
            return {
                "status": "unchanged",
                "sha256": sha,
                "etag": response_etag,
                "bytes": total_bytes,
                "snapshot": status(path),
            }
        result = import_file(
            temporary,
            path=path,
            sha256=sha,
            etag=response_etag,
            last_modified=response_modified,
        )
        result["bytes"] = total_bytes
        result["snapshot"] = status(path)
        return result
    finally:
        if response is not None:
            response.close()
        temporary.unlink(missing_ok=True)


def _lookup_conn(conn, resource_type: str, family: int, value: int):
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rir_resource'"
    ).fetchone()
    if not exists:
        raise RuntimeError("local RIR snapshot missing; run --sync-local-rir")
    row = conn.execute(
        """SELECT registry,country,resource_type,start_num,end_num,prefix,
                  allocation_date,status,extensions
           FROM rir_resource
           WHERE resource_type=? AND family=? AND start_num<=?
           ORDER BY length(start_num) DESC,start_num DESC LIMIT 1""",
        (resource_type, family, str(value).zfill(39 if family in (4, 6) else 10)),
    ).fetchone()
    if row is None or value > int(row["end_num"]):
        return None
    return dict(row)


def _lookup(resource_type: str, family: int, value: int, *, path=None):
    conn = _connect(path)
    try:
        return _lookup_conn(conn, resource_type, family, value)
    finally:
        conn.close()


def lookup_ip(value: str, *, path=None) -> dict[str, Any] | None:
    address = ipaddress.ip_address(str(value).strip())
    if not address.is_global:
        return None
    return _lookup("ipv4" if address.version == 4 else "ipv6", address.version, int(address), path=path)


def lookup_asn(value: int | str, *, path=None) -> dict[str, Any] | None:
    text = str(value).upper()
    if text.startswith("AS"):
        text = text[2:]
    asn = int(text)
    if not 0 <= asn <= 4294967295:
        raise ValueError("ASN is outside the 32-bit range")
    return _lookup("asn", 0, asn, path=path)


def lookup_many(ip_values, *, path=None) -> dict[str, Any]:
    items, unmapped, errors = [], [], []
    conn = _connect(path)
    try:
        for value in ip_values or []:
            raw = str(value or "").strip()
            try:
                address = ipaddress.ip_address(raw)
                if not address.is_global:
                    unmapped.append(raw)
                    continue
                row = _lookup_conn(
                    conn, "ipv4" if address.version == 4 else "ipv6",
                    address.version, int(address),
                )
                if row is None:
                    unmapped.append(raw)
                else:
                    items.append({"ip": raw, **row})
            except Exception as exc:
                errors.append({
                    "source": "local_rir_stats", "error": type(exc).__name__,
                    "message": str(exc)[:200], "ip": raw,
                })
    finally:
        conn.close()
    return {
        "items": items,
        "unmapped": unmapped,
        "source_errors": errors,
        "sources": ["Local NRO/RIR delegated statistics"],
    }


__all__ = [
    "NRO_DELEGATED_URL", "database_path", "status", "import_file", "sync",
    "lookup_ip", "lookup_asn", "lookup_many",
]
