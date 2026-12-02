"""Offline DB-IP City Lite geolocation snapshot.

DB-IP Lite is published monthly as a public CC BY 4.0 bulk CSV. This importer
stores IPv4/IPv6 ranges in SQLite; scans never submit individual IP addresses
to a geolocation service. Displaying or using results requires DB-IP attribution.
"""
from __future__ import annotations

import csv
import datetime as dt
import gzip
import hashlib
import ipaddress
import os
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any

import requests

from .. import config

DBIP_CITY_URL = "https://download.db-ip.com/free/dbip-city-lite-{year}-{month}.csv.gz"
DBIP_DOWNLOAD_PAGE = "https://db-ip.com/db/download/ip-to-city-lite"
ATTRIBUTION = "IP Geolocation by DB-IP"
ATTRIBUTION_URL = "https://db-ip.com"
MAX_COMPRESSED_BYTES = 1024 * 1024 * 1024
MIN_FREE_SPACE_BYTES = 3 * 1024 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
IMPORT_BATCH_SIZE = 10_000


def database_path(path=None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "dbip_geo.sqlite3"))


def _connect(path=None):
    target = database_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=60)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=60000")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dbip_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at REAL NOT NULL
        )
    """)
    conn.commit()
    return conn


def _month_candidates(today=None):
    value = today or dt.datetime.now(dt.timezone.utc).date()
    current = value.replace(day=1)
    previous = (current - dt.timedelta(days=1)).replace(day=1)
    return [current, previous]


def _url_for_month(value):
    return DBIP_CITY_URL.format(year=value.year, month=f"{value.month:02d}")


def status(path=None) -> dict[str, Any]:
    conn = _connect(path)
    try:
        table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dbip_geo_range'"
        ).fetchone()
        if not table:
            return {
                "database": str(database_path(path)),
                "ranges": 0,
                "ready": False,
                "release": None,
                "attribution": ATTRIBUTION,
                "attribution_url": ATTRIBUTION_URL,
            }
        ranges = int(conn.execute("SELECT COUNT(*) FROM dbip_geo_range").fetchone()[0])
        by_family = {
            str(row["family"]): int(row["count"])
            for row in conn.execute(
                "SELECT family,COUNT(*) count FROM dbip_geo_range GROUP BY family"
            )
        }
        meta = {
            row["key"]: {"value": row["value"], "updated_at": row["updated_at"]}
            for row in conn.execute("SELECT key,value,updated_at FROM dbip_meta")
        }
        release = meta.get("release", {}).get("value")
        return {
            "database": str(database_path(path)),
            "ranges": ranges,
            "by_family": by_family,
            "release": release,
            "snapshot": meta,
            "ready": ranges > 0,
            "attribution": ATTRIBUTION,
            "attribution_url": ATTRIBUTION_URL,
            "license": "CC BY 4.0",
        }
    finally:
        conn.close()


def _parse_row(row):
    if len(row) < 8:
        return None
    start_raw, end_raw, continent, country, region, city, latitude, longitude = row[:8]
    try:
        start = ipaddress.ip_address(str(start_raw).strip())
        end = ipaddress.ip_address(str(end_raw).strip())
        if start.version != end.version or int(start) > int(end):
            return None
        lat = float(latitude)
        lon = float(longitude)
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            return None
    except (ValueError, TypeError, OverflowError):
        return None
    width = 39 if start.version == 6 else 10
    return (
        start.version,
        str(int(start)).zfill(width),
        str(int(end)).zfill(width),
        str(continent or "").strip().upper()[:2],
        str(country or "").strip().upper()[:2],
        str(region or "").strip()[:120],
        str(city or "").strip()[:120],
        lat,
        lon,
    )


def import_csv_gz(file_path, *, path=None, release: str | None = None, sha256: str | None = None):
    source = Path(file_path)
    if not source.is_file():
        raise FileNotFoundError(str(source))
    conn = _connect(path)
    total = 0
    counts = {4: 0, 6: 0}
    batch = []
    rejected = 0
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DROP TABLE IF EXISTS dbip_geo_range_stage")
        conn.execute("""
            CREATE TABLE dbip_geo_range_stage (
                family INTEGER NOT NULL,
                start_num TEXT NOT NULL,
                end_num TEXT NOT NULL,
                continent TEXT NOT NULL,
                country TEXT NOT NULL,
                region TEXT NOT NULL,
                city TEXT NOT NULL,
                latitude REAL NOT NULL,
                longitude REAL NOT NULL,
                PRIMARY KEY(family,start_num)
            )
        """)
        csv.field_size_limit(MAX_LINE_BYTES)
        with gzip.open(source, "rt", encoding="utf-8-sig", errors="replace", newline="") as stream:
            reader = csv.reader(stream)
            for row in reader:
                if not row:
                    continue
                # The official CSV is headerless. Invalid/header rows are rejected
                # by IP address parsing instead of assuming a fixed first line.
                parsed = _parse_row(row)
                if parsed is None:
                    rejected += 1
                    continue
                batch.append(parsed)
                if len(batch) >= IMPORT_BATCH_SIZE:
                    conn.executemany(
                        "INSERT OR REPLACE INTO dbip_geo_range_stage VALUES(?,?,?,?,?,?,?,?,?)",
                        batch,
                    )
                    for item in batch:
                        counts[item[0]] += 1
                    total += len(batch)
                    batch.clear()
            if batch:
                conn.executemany(
                    "INSERT OR REPLACE INTO dbip_geo_range_stage VALUES(?,?,?,?,?,?,?,?,?)",
                    batch,
                )
                for item in batch:
                    counts[item[0]] += 1
                total += len(batch)
        total = int(conn.execute("SELECT COUNT(*) FROM dbip_geo_range_stage").fetchone()[0])
        if total < 1000:
            raise ValueError(f"DB-IP City Lite file has too few valid ranges: {total}")
        counts = {
            int(row["family"]): int(row["count"])
            for row in conn.execute(
                "SELECT family,COUNT(*) count FROM dbip_geo_range_stage GROUP BY family"
            )
        }
        conn.execute(
            "CREATE INDEX idx_dbip_geo_stage_lookup ON dbip_geo_range_stage(family,start_num)"
        )
        conn.execute("DROP TABLE IF EXISTS dbip_geo_range")
        conn.execute("ALTER TABLE dbip_geo_range_stage RENAME TO dbip_geo_range")
        conn.execute("DROP INDEX idx_dbip_geo_stage_lookup")
        conn.execute(
            "CREATE INDEX idx_dbip_geo_lookup ON dbip_geo_range(family,start_num)"
        )
        now = time.time()
        meta = {
            "source_url": DBIP_CITY_URL.format(
                year=(release or "unknown").split("-")[0],
                month=(release or "unknown").split("-")[-1],
            ),
            "release": release or "unknown",
            "sha256": sha256 or _file_sha256(source),
            "ranges": str(total),
            "attribution": ATTRIBUTION,
            "attribution_url": ATTRIBUTION_URL,
            "license": "CC BY 4.0",
        }
        for key, value in meta.items():
            conn.execute(
                """INSERT INTO dbip_meta(key,value,updated_at) VALUES(?,?,?)
                   ON CONFLICT(key) DO UPDATE SET
                     value=excluded.value,updated_at=excluded.updated_at""",
                (key, value, now),
            )
        conn.commit()
        return {
            "status": "updated",
            "ranges": total,
            "by_family": {str(k): v for k, v in counts.items()},
            "release": release or "unknown",
            "sha256": meta["sha256"],
            "rejected_rows": rejected,
        }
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


def _download(url, directory, timeout=900.0):
    directory.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(directory).free < MIN_FREE_SPACE_BYTES:
        raise OSError("DB-IP City Lite import requires at least 3 GiB free space")
    fd, name = tempfile.mkstemp(prefix="aegis-dbip-", suffix=".csv.gz.part", dir=str(directory))
    os.close(fd)
    destination = Path(name)
    response = None
    digest = hashlib.sha256()
    total = 0
    try:
        response = requests.get(
            url, stream=True,
            timeout=(20, max(30.0, min(float(timeout), 1800.0))),
            headers={
                "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
                "Accept": "application/gzip, application/octet-stream, */*",
            },
        )
        response.raise_for_status()
        with destination.open("wb") as stream:
            for chunk in response.iter_content(1024 * 1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_COMPRESSED_BYTES:
                    raise ValueError("DB-IP City Lite archive exceeds 1 GiB safety ceiling")
                digest.update(chunk)
                stream.write(chunk)
        if total == 0:
            raise ValueError("DB-IP City Lite download was empty")
        return destination, digest.hexdigest(), total
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    finally:
        if response is not None:
            response.close()


def sync(*, path=None, timeout=900.0, force=False, today=None) -> dict[str, Any]:
    target = database_path(path)
    conn = _connect(path)
    try:
        current_release = conn.execute(
            "SELECT value FROM dbip_meta WHERE key='release'"
        ).fetchone()
        current_sha = conn.execute(
            "SELECT value FROM dbip_meta WHERE key='sha256'"
        ).fetchone()
    finally:
        conn.close()

    errors = []
    for month in _month_candidates(today):
        release = f"{month.year}-{month.month:02d}"
        url = _url_for_month(month)
        head = None
        try:
            head = requests.head(
                url, allow_redirects=True,
                timeout=(10, min(float(timeout), 30.0)),
                headers={"User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0")},
            )
            if head.status_code == 404:
                errors.append(f"{release}: not published")
                continue
            head.raise_for_status()
        except requests.HTTPError as exc:
            status_code = getattr(getattr(exc, "response", None), "status_code", None)
            if status_code == 404:
                errors.append(f"{release}: monthly release not published (HTTP 404)")
                continue
            # Never try another filename to work around an upstream denial or
            # rate-limit response. The operator can retry after Retry-After.
            raise
        except requests.RequestException:
            raise
        finally:
            if head is not None:
                head.close()

        if current_release and current_release["value"] == release and not force:
            return {
                "status": "unchanged",
                "release": release,
                "sha256": current_sha["value"] if current_sha else None,
                "compressed_bytes": 0,
                "snapshot": status(path),
            }
        archive = None
        try:
            archive, digest, compressed_bytes = _download(url, target.parent, timeout)
            if (
                current_release and current_release["value"] == release
                and current_sha and current_sha["value"] == digest and not force
            ):
                return {
                    "status": "unchanged", "release": release,
                    "sha256": digest, "compressed_bytes": compressed_bytes,
                    "snapshot": status(path),
                }
            result = import_csv_gz(
                archive, path=path, release=release, sha256=digest
            )
            result["compressed_bytes"] = compressed_bytes
            result["snapshot"] = status(path)
            return result
        finally:
            if archive is not None:
                archive.unlink(missing_ok=True)
    raise RuntimeError("No current or previous DB-IP City Lite release was downloadable: " + "; ".join(errors))


def _lookup_conn(conn, value: str):
    address = ipaddress.ip_address(str(value).strip())
    if not address.is_global:
        return None
    width = 39 if address.version == 6 else 10
    key = str(int(address)).zfill(width)
    table = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dbip_geo_range'"
    ).fetchone()
    if not table:
        raise RuntimeError("local DB-IP GeoIP snapshot missing; run --sync-local-geoip")
    row = conn.execute(
        """SELECT start_num,end_num,continent,country,region,city,latitude,longitude
           FROM dbip_geo_range
           WHERE family=? AND start_num<=?
           ORDER BY start_num DESC LIMIT 1""",
        (address.version, key),
    ).fetchone()
    if row is None or key > row["end_num"]:
        return None
    return {
        "ip": str(address),
        "continent": row["continent"] or None,
        "country_code": row["country"] or None,
        "region": row["region"] or None,
        "city": row["city"] or None,
        "latitude": row["latitude"],
        "longitude": row["longitude"],
        "geo_precision": "DB-IP City Lite range",
        "data_source": "DB-IP Lite",
        "attribution": ATTRIBUTION,
        "attribution_url": ATTRIBUTION_URL,
        "license": "CC BY 4.0",
    }


def lookup_many(values, *, path=None) -> dict[str, Any]:
    conn = _connect(path)
    items, unmapped, errors = [], [], []
    try:
        for raw in values or []:
            value = str(raw or "").strip()
            try:
                result = _lookup_conn(conn, value)
                if result is None:
                    unmapped.append(value)
                else:
                    items.append(result)
            except Exception as exc:
                errors.append({
                    "source": "local_dbip_geo",
                    "error": type(exc).__name__,
                    "message": str(exc)[:200],
                    "ip": value,
                })
    finally:
        conn.close()
    return {
        "items": items,
        "unmapped": unmapped,
        "source_errors": errors,
        "sources": ["Local DB-IP City Lite snapshot"],
    }


__all__ = [
    "DBIP_CITY_URL", "DBIP_DOWNLOAD_PAGE", "ATTRIBUTION", "ATTRIBUTION_URL",
    "database_path", "status", "import_csv_gz", "sync", "lookup_many",
]
