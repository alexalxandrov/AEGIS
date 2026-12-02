"""Local vulnerability intelligence snapshots.

Per-asset scans never call NVD, FIRST EPSS, CIRCL or GitHub REST endpoints.
NVD 2.0 bulk feeds and the daily EPSS CSV are imported explicitly into a
local SQLite database. Offline lookups are then used by collectors.
"""
from __future__ import annotations

import csv
import fnmatch
import gzip
import io
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests

from .. import config

NVD_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0/"
EPSS_CURRENT_CSV = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
MAX_COMPRESSED_BYTES = 256 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024
MAX_NVD_RECORD_BYTES = 8 * 1024 * 1024
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)
FEED_RE = re.compile(r"^(?:recent|modified|20[0-9]{2})$")


def database_path(path: str | Path | None = None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "vulnerability_intel.sqlite3"))


def _connect(path: str | Path | None = None) -> sqlite3.Connection:
    target = database_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(target), timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS nvd_cve (
            cve_id TEXT PRIMARY KEY,
            published TEXT,
            last_modified TEXT,
            description TEXT NOT NULL DEFAULT '',
            cvss_version TEXT,
            cvss_score REAL,
            cvss_severity TEXT,
            cvss_vector TEXT,
            status TEXT,
            raw_json TEXT NOT NULL,
            source_feed TEXT NOT NULL,
            imported_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nvd_cpe_match (
            id INTEGER PRIMARY KEY,
            cve_id TEXT NOT NULL REFERENCES nvd_cve(cve_id) ON DELETE CASCADE,
            criteria TEXT NOT NULL,
            part TEXT NOT NULL,
            vendor TEXT NOT NULL,
            product TEXT NOT NULL,
            version TEXT NOT NULL,
            vulnerable INTEGER NOT NULL DEFAULT 0,
            version_start_including TEXT,
            version_start_excluding TEXT,
            version_end_including TEXT,
            version_end_excluding TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_nvd_cpe_product
            ON nvd_cpe_match(part, vendor, product);
        CREATE INDEX IF NOT EXISTS idx_nvd_cpe_cve
            ON nvd_cpe_match(cve_id);
        CREATE TABLE IF NOT EXISTS epss_score (
            cve_id TEXT PRIMARY KEY,
            score REAL NOT NULL,
            percentile REAL NOT NULL,
            score_date TEXT,
            model_version TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_epss_score ON epss_score(score);
        CREATE TABLE IF NOT EXISTS local_intel_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at REAL NOT NULL
        );
    """)
    connection.commit()
    return connection


def _set_meta(connection: sqlite3.Connection, key: str, value: str) -> None:
    connection.execute(
        """INSERT INTO local_intel_meta(key,value,updated_at) VALUES(?,?,?)
           ON CONFLICT(key) DO UPDATE SET
             value=excluded.value, updated_at=excluded.updated_at""",
        (key, value, time.time()),
    )


def status(path: str | Path | None = None) -> dict[str, Any]:
    connection = _connect(path)
    try:
        cves = int(connection.execute("SELECT COUNT(*) FROM nvd_cve").fetchone()[0])
        cpe_matches = int(connection.execute("SELECT COUNT(*) FROM nvd_cpe_match").fetchone()[0])
        epss = int(connection.execute("SELECT COUNT(*) FROM epss_score").fetchone()[0])
        meta = {
            row["key"]: {"value": row["value"], "updated_at": row["updated_at"]}
            for row in connection.execute(
                "SELECT key,value,updated_at FROM local_intel_meta ORDER BY key"
            )
        }
        return {
            "database": str(database_path(path)),
            "nvd_cves": cves,
            "nvd_cpe_matches": cpe_matches,
            "epss_scores": epss,
            "feeds": meta,
            "ready": bool(cves or epss),
        }
    finally:
        connection.close()


def _download(url: str, *, timeout: float = 90.0, max_bytes: int = MAX_COMPRESSED_BYTES) -> bytes:
    response = requests.get(
        url,
        stream=True,
        timeout=(10, max(5.0, min(float(timeout), 300.0))),
        headers={
            "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
            "Accept": "application/gzip, application/octet-stream, text/plain, */*",
        },
    )
    try:
        response.raise_for_status()
        content = bytearray()
        for chunk in response.iter_content(1024 * 1024):
            if not chunk:
                continue
            content.extend(chunk)
            if len(content) > max_bytes:
                raise ValueError(f"download exceeds {max_bytes} bytes: {url}")
        return bytes(content)
    finally:
        response.close()


def _decompress_json(data: bytes) -> dict[str, Any]:
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
        raw = stream.read(MAX_UNCOMPRESSED_BYTES + 1)
    if len(raw) > MAX_UNCOMPRESSED_BYTES:
        raise ValueError("decompressed NVD feed exceeds safety ceiling")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("NVD feed is not a CVE 2.0 JSON feed")
    return payload


def _extract_cve(cve: dict[str, Any]) -> dict[str, Any] | None:
    cve_id = str(cve.get("id") or "").upper()
    if not CVE_RE.fullmatch(cve_id):
        return None
    description = ""
    for row in cve.get("descriptions") or []:
        if isinstance(row, dict) and str(row.get("lang") or "").lower() == "en":
            description = str(row.get("value") or "")[:4000]
            if description:
                break
    metric_data = None
    metric_version = None
    metric_severity = None
    metrics = cve.get("metrics") or {}
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(name) or []
        if not rows or not isinstance(rows[0], dict):
            continue
        metric = rows[0]
        candidate = metric.get("cvssData") or {}
        if isinstance(candidate, dict):
            metric_data = candidate
            metric_version = name.replace("cvssMetric", "").replace("V", "v")
            metric_severity = metric.get("baseSeverity") or candidate.get("baseSeverity")
            break
    return {
        "id": cve_id,
        "description": description,
        "cvss_version": metric_version,
        "cvss_score": metric_data.get("baseScore") if metric_data else None,
        "cvss_severity": str(metric_severity).upper() if metric_severity else None,
        "cvss_vector": metric_data.get("vectorString") if metric_data else None,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
    }


def _split_cpe(value: str) -> list[str] | None:
    parts = re.split(r"(?<!\\):", str(value or ""))
    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        return None
    return [part.replace(r"\:", ":") for part in parts]


def _iter_cpe_matches(value: Any):
    if isinstance(value, dict):
        for row in value.get("cpeMatch") or []:
            if isinstance(row, dict):
                yield row
        for key in ("nodes", "children"):
            for child in value.get(key) or []:
                yield from _iter_cpe_matches(child)
    elif isinstance(value, list):
        for child in value:
            yield from _iter_cpe_matches(child)


def import_nvd_payload(
    payload: dict[str, Any],
    *,
    source_feed: str = "manual",
    path: str | Path | None = None,
) -> int:
    """Import one validated NVD 2.0 feed into the local indexed database."""
    rows = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise ValueError("NVD payload is missing vulnerabilities[]")
    connection = _connect(path)
    imported = 0
    try:
        connection.execute("BEGIN")
        for wrapper in rows:
            if not isinstance(wrapper, dict) or not isinstance(wrapper.get("cve"), dict):
                continue
            cve = wrapper["cve"]
            record = _extract_cve(cve)
            if not record:
                continue
            raw_json = json.dumps(cve, ensure_ascii=False, separators=(",", ":"))
            if len(raw_json.encode("utf-8")) > MAX_NVD_RECORD_BYTES:
                raise ValueError(
                    f"NVD CVE record exceeds {MAX_NVD_RECORD_BYTES} bytes: {record['id']}"
                )
            cve_id = record["id"]
            connection.execute(
                """INSERT INTO nvd_cve(
                    cve_id,published,last_modified,description,cvss_version,cvss_score,
                    cvss_severity,cvss_vector,status,raw_json,source_feed,imported_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    published=excluded.published,
                    last_modified=excluded.last_modified,
                    description=excluded.description,
                    cvss_version=excluded.cvss_version,
                    cvss_score=excluded.cvss_score,
                    cvss_severity=excluded.cvss_severity,
                    cvss_vector=excluded.cvss_vector,
                    status=excluded.status,
                    raw_json=excluded.raw_json,
                    source_feed=excluded.source_feed,
                    imported_at=excluded.imported_at
                """,
                (
                    cve_id, record["published"], record["last_modified"],
                    record["description"], record["cvss_version"], record["cvss_score"],
                    record["cvss_severity"], record["cvss_vector"], record["status"],
                    raw_json, str(source_feed)[:40], time.time(),
                ),
            )
            connection.execute("DELETE FROM nvd_cpe_match WHERE cve_id=?", (cve_id,))
            for match in _iter_cpe_matches(cve.get("configurations") or []):
                criteria = str(match.get("criteria") or "")
                parts = _split_cpe(criteria)
                if not parts:
                    continue
                connection.execute(
                    """INSERT INTO nvd_cpe_match(
                        cve_id,criteria,part,vendor,product,version,vulnerable,
                        version_start_including,version_start_excluding,
                        version_end_including,version_end_excluding
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        cve_id, criteria, parts[2].lower(), parts[3].lower(),
                        parts[4].lower(), parts[5].lower(),
                        int(bool(match.get("vulnerable"))),
                        match.get("versionStartIncluding"), match.get("versionStartExcluding"),
                        match.get("versionEndIncluding"), match.get("versionEndExcluding"),
                    ),
                )
            imported += 1
        _set_meta(connection, f"nvd:{source_feed}", str(len(rows)))
        connection.commit()
        return imported
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def sync_nvd_feed(
    feed: str,
    *,
    path: str | Path | None = None,
    timeout: float = 120.0,
    force: bool = False,
) -> dict[str, Any]:
    """Download and import one official NVD 2.0 bulk feed (year/recent/modified)."""
    name = str(feed).strip().lower()
    if not FEED_RE.fullmatch(name):
        raise ValueError("feed must be a four-digit year, 'recent' or 'modified'")
    base = f"{NVD_BASE}nvdcve-2.0-{name}.json.gz"
    meta_url = f"{NVD_BASE}nvdcve-2.0-{name}.meta"
    remote_meta = ""
    try:
        remote_meta = requests.get(
            meta_url, timeout=(10, 20),
            headers={"User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0")},
        ).text[:20000]
    except requests.RequestException:
        remote_meta = ""
    remote_hash = ""
    for line in remote_meta.splitlines():
        if line.lower().startswith("sha256:"):
            remote_hash = line.split(":", 1)[1].strip().lower()
            break

    connection = _connect(path)
    try:
        existing = connection.execute(
            "SELECT value FROM local_intel_meta WHERE key=?", (f"nvd_sha256:{name}",)
        ).fetchone()
    finally:
        connection.close()
    if not force and remote_hash and existing and existing["value"] == remote_hash:
        return {"feed": name, "status": "unchanged", "imported": 0, "sha256": remote_hash}

    compressed = _download(base, timeout=timeout)
    payload = _decompress_json(compressed)
    imported = import_nvd_payload(payload, source_feed=name, path=path)
    connection = _connect(path)
    try:
        _set_meta(connection, f"nvd_sha256:{name}", remote_hash or "unknown")
        _set_meta(connection, f"nvd:{name}", str(imported))
        connection.commit()
    finally:
        connection.close()
    return {
        "feed": name, "status": "updated", "imported": imported,
        "sha256": remote_hash or None,
    }


def sync_nvd_recent(*, path: str | Path | None = None, timeout: float = 120.0) -> list[dict[str, Any]]:
    """Refresh NVD recent and modified deltas. Run once per day, not per asset."""
    results = []
    for feed in ("recent", "modified"):
        results.append(sync_nvd_feed(feed, path=path, timeout=timeout))
    return results


def sync_nvd_full(
    *,
    first_year: int = 2002,
    last_year: int | None = None,
    path: str | Path | None = None,
    timeout: float = 180.0,
) -> list[dict[str, Any]]:
    """Build a full local NVD mirror by importing yearly feeds sequentially."""
    end_year = int(last_year or time.gmtime().tm_year)
    start_year = max(2002, int(first_year))
    if end_year < start_year or end_year > time.gmtime().tm_year:
        raise ValueError("invalid NVD year range")
    results = []
    for year in range(start_year, end_year + 1):
        results.append(sync_nvd_feed(str(year), path=path, timeout=timeout))
    results.extend(sync_nvd_recent(path=path, timeout=timeout))
    return results


def sync_epss(*, path: str | Path | None = None, timeout: float = 120.0) -> dict[str, Any]:
    """Replace the local EPSS table from FIRST's daily full CSV snapshot."""
    compressed = _download(
        EPSS_CURRENT_CSV, timeout=timeout, max_bytes=128 * 1024 * 1024
    )
    connection = _connect(path)
    imported = 0
    score_date = ""
    model_version = ""
    try:
        connection.execute("BEGIN")
        connection.execute("DELETE FROM epss_score")
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as zipped:
            text_stream = io.TextIOWrapper(zipped, encoding="utf-8-sig", newline="")
            first_line = text_stream.readline().strip()
            if first_line.startswith("#"):
                date_match = re.search(r"score_date:([^,\s]+)", first_line)
                model_match = re.search(r"model_version:([^,\s]+)", first_line)
                score_date = date_match.group(1) if date_match else ""
                model_version = model_match.group(1) if model_match else ""
            else:
                text_stream.seek(0)
            reader = csv.DictReader(text_stream)
            if not {"cve", "epss", "percentile"}.issubset(set(reader.fieldnames or [])):
                raise ValueError("EPSS CSV is missing cve,epss,percentile columns")
            for row in reader:
                cve_id = str(row.get("cve") or "").strip().upper()
                if not CVE_RE.fullmatch(cve_id):
                    continue
                try:
                    score = float(row["epss"])
                    percentile = float(row["percentile"])
                except (TypeError, ValueError, KeyError):
                    continue
                if not 0 <= score <= 1 or not 0 <= percentile <= 1:
                    continue
                connection.execute(
                    """INSERT INTO epss_score(cve_id,score,percentile,score_date,model_version)
                       VALUES(?,?,?,?,?)""",
                    (cve_id, score, percentile, score_date, model_version),
                )
                imported += 1
        _set_meta(connection, "epss:score_date", score_date or "unknown")
        _set_meta(connection, "epss:model_version", model_version or "unknown")
        _set_meta(connection, "epss:rows", str(imported))
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return {
        "status": "updated", "scores": imported,
        "score_date": score_date or None, "model_version": model_version or None,
    }


def _version_key(value: str):
    # A practical natural-order key; vendor-specific version semantics can differ.
    return tuple((0, int(token)) if token.isdigit() else (1, token.lower())
                 for token in re.findall(r"[0-9]+|[A-Za-z]+", str(value)))


def _version_compare(left: str, right: str) -> int:
    a, b = _version_key(left), _version_key(right)
    return (a > b) - (a < b)


def _range_matches(version: str, row: sqlite3.Row) -> bool:
    if row["version_start_including"] and _version_compare(version, row["version_start_including"]) < 0:
        return False
    if row["version_start_excluding"] and _version_compare(version, row["version_start_excluding"]) <= 0:
        return False
    if row["version_end_including"] and _version_compare(version, row["version_end_including"]) > 0:
        return False
    if row["version_end_excluding"] and _version_compare(version, row["version_end_excluding"]) >= 0:
        return False
    return True


def _cpe_component_matches(pattern: str, actual: str) -> bool:
    if pattern in {"", "*"}:
        return True
    if pattern == "-":
        return actual == "-"
    return fnmatch.fnmatchcase(actual.lower(), pattern.lower())


def _record_from_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["cve_id"],
        "description": row["description"],
        "cvss_version": row["cvss_version"],
        "cvss_score": row["cvss_score"],
        "cvss_severity": row["cvss_severity"],
        "cvss_vector": row["cvss_vector"],
        "published": row["published"],
        "last_modified": row["last_modified"],
        "status": row["status"],
    }


def lookup_cpe(
    cpe: str,
    *,
    results_per_page: int | None = None,
    path: str | Path | None = None,
) -> dict[str, Any]:
    """Match a concrete CPE against the locally imported NVD applicability data."""
    parts = str(cpe or "").strip().split(":")
    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        raise ValueError("a well-formed CPE 2.3 name is required")
    if any(parts[index] in {"", "*"} for index in (2, 3, 4, 5)):
        raise ValueError("CPE part, vendor, product and version must be specified")
    connection = _connect(path)
    try:
        candidates = connection.execute(
            """SELECT * FROM nvd_cpe_match
               WHERE part IN (?, '*') AND vendor IN (?, '*') AND product IN (?, '*')
                 AND vulnerable=1""",
            (parts[2].lower(), parts[3].lower(), parts[4].lower()),
        ).fetchall()
        matched_ids = set()
        for row in candidates:
            criteria = _split_cpe(row["criteria"])
            if not criteria:
                continue
            if not all(
                _cpe_component_matches(criteria[index], parts[index])
                for index in range(2, 13)
            ):
                continue
            criterion_version = criteria[5]
            if criterion_version not in {"", "*", "-"} and criterion_version.lower() != parts[5].lower():
                continue
            if not _range_matches(parts[5], row):
                continue
            matched_ids.add(row["cve_id"])
        if not matched_ids:
            return {
                "cpe": cpe, "total_results": 0, "returned": 0,
                "truncated": False, "items": [],
                "data_source": "local_nvd_2.0",
                "database_ready": int(connection.execute("SELECT COUNT(*) FROM nvd_cve").fetchone()[0]) > 0,
            }
        rows = []
        ordered_ids = sorted(matched_ids)
        # Stay below SQLite's bind-variable ceiling without truncating the
        # complete local match set.
        for offset in range(0, len(ordered_ids), 500):
            chunk = ordered_ids[offset:offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows.extend(connection.execute(
                f"SELECT * FROM nvd_cve WHERE cve_id IN ({placeholders})",
                tuple(chunk),
            ).fetchall())
        rows.sort(key=lambda row: row["cve_id"])
        rows.sort(
            key=lambda row: row["last_modified"] or row["published"] or "",
            reverse=True,
        )
        cap = None if results_per_page is None else max(1, int(results_per_page))
        findings = [_record_from_row(row) for row in (rows if cap is None else rows[:cap])]
        return {
            "cpe": cpe, "total_results": len(rows), "returned": len(findings),
            "truncated": len(rows) > len(findings), "items": findings,
            "data_source": "local_nvd_2.0", "database_ready": True,
        }
    finally:
        connection.close()


def lookup(product: str, version: str = "", *, path: str | Path | None = None) -> list[dict[str, Any]]:
    """Search existing local NVD descriptions; never issue a remote keyword query."""
    terms = [part.strip() for part in (str(product), str(version)) if part.strip()]
    if not terms:
        raise ValueError("product or version must be specified")
    connection = _connect(path)
    try:
        clauses = " AND ".join("description LIKE ?" for _ in terms)
        rows = connection.execute(
            f"SELECT * FROM nvd_cve WHERE {clauses} ORDER BY COALESCE(last_modified,published) DESC",
            tuple("%" + term.replace("%", r"\%").replace("_", r"\_") + "%" for term in terms),
        ).fetchall()
        return [_record_from_row(row) for row in rows]
    finally:
        connection.close()


def lookup_many(cve_ids, *, path: str | Path | None = None) -> dict[str, Any]:
    """Read CVE details and EPSS scores from the local database only."""
    valid = []
    for value in cve_ids or []:
        cve_id = str(value or "").strip().upper()
        if CVE_RE.fullmatch(cve_id) and cve_id not in valid:
            valid.append(cve_id)
    result = {
        "items": [], "source_errors": [],
        "sources": ["local NVD 2.0 snapshot", "local FIRST EPSS daily CSV"],
        "database": str(database_path(path)),
    }
    if not valid:
        return result
    connection = _connect(path)
    try:
        for cve_id in valid:
            row = connection.execute(
                """SELECT n.*, e.score epss, e.percentile epss_percentile,
                          e.score_date epss_date, e.model_version epss_model_version
                   FROM nvd_cve n LEFT JOIN epss_score e USING(cve_id)
                   WHERE n.cve_id=?""",
                (cve_id,),
            ).fetchone()
            epss = connection.execute(
                "SELECT score,percentile,score_date,model_version FROM epss_score WHERE cve_id=?",
                (cve_id,),
            ).fetchone()
            item = {
                "cve": cve_id,
                "circl": None,
                "nvd": _record_from_row(row) if row else None,
                "epss": epss["score"] if epss else None,
                "epss_percentile": epss["percentile"] if epss else None,
                "epss_date": epss["score_date"] if epss else None,
                "epss_model_version": epss["model_version"] if epss else None,
                "github_advisories": [],
                "data_source": "local_snapshot",
            }
            result["items"].append(item)
        return result
    finally:
        connection.close()


__all__ = [
    "database_path", "status", "import_nvd_payload", "sync_nvd_feed",
    "sync_nvd_recent", "sync_nvd_full", "sync_epss", "lookup_cpe",
    "lookup", "lookup_many", "NVD_BASE", "EPSS_CURRENT_CSV",
]
