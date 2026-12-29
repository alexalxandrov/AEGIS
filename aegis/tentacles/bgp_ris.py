"""Resumable local index of public RIPE RIS MRT archives.

This collector reads public RIB/update archives, filters them to operator-supplied
prefixes, and stores route events locally. It never scans target hosts or calls a
per-IP enrichment API. Request batching is an I/O/memory detail, not a dataset cap.
"""
from __future__ import annotations

import ipaddress
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from .. import config

RIS_BASE = "https://data.ris.ripe.net"
FIELDS = ["timestamp", "elem_type", "peer_ip", "peer_asn", "prefix", "as_path"]
DEFAULT_BATCH_SIZE = 10_000


def database_path(path=None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "bgp_ris.sqlite3"))


def _connect(path=None) -> sqlite3.Connection:
    target = database_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=60)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=60000")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS bgp_archive_file (
            url TEXT PRIMARY KEY,
            collector TEXT NOT NULL,
            archive_type TEXT NOT NULL,
            archive_time REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            records_seen INTEGER NOT NULL DEFAULT 0,
            records_matched INTEGER NOT NULL DEFAULT 0,
            started_at REAL,
            completed_at REAL,
            last_error TEXT
        );
        CREATE TABLE IF NOT EXISTS bgp_ris_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            archive_url TEXT NOT NULL,
            event_time REAL NOT NULL,
            collector TEXT NOT NULL,
            archive_type TEXT NOT NULL,
            elem_type TEXT NOT NULL,
            peer_ip TEXT NOT NULL,
            peer_asn INTEGER,
            prefix TEXT NOT NULL,
            family INTEGER NOT NULL,
            prefix_len INTEGER NOT NULL,
            start_int TEXT NOT NULL,
            end_int TEXT NOT NULL,
            origin_asn INTEGER,
            as_path TEXT NOT NULL,
            UNIQUE(archive_url,event_time,elem_type,peer_ip,prefix,as_path)
        );
        CREATE INDEX IF NOT EXISTS ix_bgp_event_prefix_time
            ON bgp_ris_event(family,prefix_len,start_int,event_time);
        CREATE INDEX IF NOT EXISTS ix_bgp_event_peer_time
            ON bgp_ris_event(collector,peer_ip,event_time);
        CREATE TABLE IF NOT EXISTS bgp_ris_route (
            collector TEXT NOT NULL,
            peer_ip TEXT NOT NULL,
            prefix TEXT NOT NULL,
            family INTEGER NOT NULL,
            prefix_len INTEGER NOT NULL,
            start_int TEXT NOT NULL,
            end_int TEXT NOT NULL,
            origin_asn INTEGER,
            as_path TEXT NOT NULL,
            event_time REAL NOT NULL,
            archive_url TEXT NOT NULL,
            PRIMARY KEY(collector,peer_ip,prefix)
        );
        CREATE INDEX IF NOT EXISTS ix_bgp_route_ip
            ON bgp_ris_route(family,start_int,prefix_len);
        CREATE TABLE IF NOT EXISTS bgp_monitor_prefix (
            prefix TEXT PRIMARY KEY,
            added_at REAL NOT NULL
        );
    """)
    conn.commit()
    return conn


def _utc(value: str | datetime | None, default: datetime) -> datetime:
    if value is None:
        return default.astimezone(timezone.utc)
    if isinstance(value, datetime):
        parsed = value
    else:
        raw = str(value).strip()
        if len(raw) == 10:
            parsed = datetime.fromisoformat(raw)
        else:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _monitor_networks(prefixes: Iterable[str]) -> list[ipaddress._BaseNetwork]:
    result = []
    seen = set()
    for raw in prefixes:
        value = str(raw).strip()
        if not value:
            continue
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            address = ipaddress.ip_address(value)
            network = ipaddress.ip_network(
                f"{address}/{32 if address.version == 4 else 128}", strict=False
            )
        if str(network) not in seen:
            seen.add(str(network))
            result.append(network)
    if not result:
        raise ValueError("At least one valid --bgp-prefix is required")
    return result


def archive_urls(
    since: str | datetime,
    until: str | datetime,
    *,
    collectors: Iterable[str] = ("rrc00",),
    kinds: Iterable[str] = ("updates",),
) -> list[dict[str, Any]]:
    """Generate every RIPE RIS archive URL in the requested UTC window."""
    start = _utc(since, datetime.now(timezone.utc))
    end = _utc(until, datetime.now(timezone.utc))
    if end < start:
        raise ValueError("BGP end time must not precede start time")
    rrcs = []
    for raw in collectors:
        name = str(raw).strip().lower()
        if not re.fullmatch(r"rrc\d{2}", name):
            raise ValueError(f"Invalid RIPE RIS collector name: {raw!r}")
        if name not in rrcs:
            rrcs.append(name)
    selected = set(kinds)
    unknown = selected - {"updates", "ribs"}
    if not selected or unknown:
        raise ValueError(f"Unsupported BGP archive kinds: {sorted(unknown)}")
    result = []
    for rrc in rrcs:
        for kind in ("updates", "ribs"):
            if kind not in selected:
                continue
            if kind == "updates":
                current = start.replace(
                    minute=(start.minute // 5) * 5, second=0, microsecond=0
                )
                step = timedelta(minutes=5)
                file_type = "update"
            else:
                current = start.replace(
                    hour=(start.hour // 8) * 8, minute=0, second=0, microsecond=0
                )
                step = timedelta(hours=8)
                file_type = "bview"
            while current <= end:
                stamp = current.strftime("%Y%m%d.%H%M")
                month = current.strftime("%Y.%m")
                result.append({
                    "url": f"{RIS_BASE}/{rrc}/{month}/{file_type}.{stamp}.gz",
                    "collector": rrc,
                    "kind": kind,
                    "timestamp": current.timestamp(),
                })
                current += step
    result.sort(key=lambda item: (item["timestamp"], item["collector"], item["kind"]))
    return result


def _origin_asn(as_path: Any) -> int | None:
    """Return only an unambiguous final AS_SEQUENCE ASN."""
    if as_path is None:
        return None
    if isinstance(as_path, (list, tuple)):
        tokens = [str(item).strip() for item in as_path if str(item).strip()]
    else:
        tokens = re.findall(r"\{[^}]*\}|\([^)]*\)|\[[^]]*\]|[0-9]+", str(as_path))
    if not tokens:
        return None
    candidate = tokens[-1].strip()
    # AS_SET/confederation path segments do not identify a single origin.
    if candidate.startswith(("{", "(", "[")) or not candidate.isdigit():
        return None
    number = int(candidate)
    return number if 1 <= number <= 4_294_967_295 else None


def _normalise_element(row: Any, meta: dict[str, Any], networks):
    if isinstance(row, dict):
        values = [row.get(field) for field in FIELDS]
    else:
        values = list(row)
    if len(values) < len(FIELDS):
        return None
    timestamp, elem_type, peer_ip, peer_asn, prefix, as_path = values[:len(FIELDS)]
    try:
        event_time = float(timestamp)
        route = ipaddress.ip_network(str(prefix), strict=False)
    except (ValueError, TypeError, OverflowError):
        return None
    if not any(route.version == monitored.version and route.overlaps(monitored) for monitored in networks):
        return None
    kind = str(elem_type or "A").strip().lower()
    withdrawal = kind in {"w", "withdraw", "withdrawal"}
    try:
        peer_number = int(peer_asn) if peer_asn not in (None, "") else None
    except (ValueError, TypeError):
        peer_number = None
    peer = str(peer_ip or "unknown").strip()
    path_text = " ".join(str(as_path).split()) if as_path is not None else ""
    origin = None if withdrawal else _origin_asn(as_path)
    return (
        meta["url"], event_time, meta["collector"], meta["kind"],
        "withdraw" if withdrawal else "announce", peer, peer_number,
        str(route), route.version, route.prefixlen,
        str(int(route.network_address)).zfill(39),
        str(int(route.broadcast_address)).zfill(39),
        origin, path_text,
    )


def _write_batch(conn: sqlite3.Connection, batch: list[tuple]) -> None:
    if not batch:
        return
    conn.execute("BEGIN IMMEDIATE")
    conn.executemany(
        """INSERT OR IGNORE INTO bgp_ris_event(
               archive_url,event_time,collector,archive_type,elem_type,peer_ip,peer_asn,
               prefix,family,prefix_len,start_int,end_int,origin_asn,as_path
           ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        batch,
    )
    for row in batch:
        (
            url, event_time, collector, _kind, elem_type, peer, _peer_asn,
            prefix, family, prefix_len, start_int, end_int, origin, path_text,
        ) = row
        if elem_type == "withdraw":
            conn.execute(
                """DELETE FROM bgp_ris_route
                   WHERE collector=? AND peer_ip=? AND prefix=? AND event_time<=?""",
                (collector, peer, prefix, event_time),
            )
        else:
            conn.execute(
                """INSERT INTO bgp_ris_route(
                       collector,peer_ip,prefix,family,prefix_len,start_int,end_int,
                       origin_asn,as_path,event_time,archive_url
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(collector,peer_ip,prefix) DO UPDATE SET
                       family=excluded.family,prefix_len=excluded.prefix_len,
                       start_int=excluded.start_int,end_int=excluded.end_int,
                       origin_asn=excluded.origin_asn,as_path=excluded.as_path,
                       event_time=excluded.event_time,archive_url=excluded.archive_url
                   WHERE excluded.event_time>=bgp_ris_route.event_time""",
                (
                    collector, peer, prefix, family, prefix_len, start_int, end_int,
                    origin, path_text, event_time, url,
                ),
            )
    conn.commit()


def sync_archive(
    meta: dict[str, Any],
    prefixes: Iterable[str],
    *,
    path=None,
    cache_dir=None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    force: bool = False,
    parser_factory=None,
) -> dict[str, Any]:
    """Process one immutable MRT archive; reruns are idempotent and resumable."""
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    networks = _monitor_networks(prefixes)
    conn = _connect(path)
    url = str(meta["url"])
    cached = conn.execute(
        "SELECT status,records_seen,records_matched FROM bgp_archive_file WHERE url=?",
        (url,),
    ).fetchone()
    if cached and cached["status"] == "complete" and not force:
        conn.close()
        return {
            "url": url, "status": "cached",
            "records_seen": int(cached["records_seen"]),
            "records_matched": int(cached["records_matched"]),
        }
    conn.execute(
        """INSERT INTO bgp_archive_file(
               url,collector,archive_type,archive_time,status,started_at,last_error
           ) VALUES(?,?,?,?, 'processing',?,NULL)
           ON CONFLICT(url) DO UPDATE SET status='processing',started_at=excluded.started_at,last_error=NULL""",
        (url, meta["collector"], meta["kind"], meta["timestamp"], time.time()),
    )
    conn.commit()
    base = Path(cache_dir or (Path(config.DATA_DIR).expanduser() / "bgp_mrt"))
    base.mkdir(parents=True, exist_ok=True)
    if parser_factory is None:
        try:
            from pybgpkit_parser import RouteParser
        except ImportError as exc:
            conn.close()
            raise RuntimeError(
                "BGP MRT parsing requires pybgpkit-parser; install requirements-bgp.txt"
            ) from exc
        parser_factory = RouteParser

    seen = matched = 0
    batch = []
    try:
        parser = parser_factory(url=url, cache_dir=str(base))
        if hasattr(parser, "iter_tuple_batches"):
            iterator = parser.iter_tuple_batches(FIELDS, batch_size=batch_size)
        else:
            iterator = (
                [tuple(getattr(elem, field, None) for field in FIELDS)]
                for elem in parser
            )
        for group in iterator:
            for item in group:
                seen += 1
                row = _normalise_element(item, meta, networks)
                if row is None:
                    continue
                batch.append(row)
                matched += 1
                if len(batch) >= batch_size:
                    _write_batch(conn, batch)
                    batch.clear()
                    conn.execute(
                        """UPDATE bgp_archive_file SET records_seen=?,records_matched=?
                           WHERE url=?""",
                        (seen, matched, url),
                    )
                    conn.commit()
        _write_batch(conn, batch)
        conn.execute(
            """UPDATE bgp_archive_file
               SET status='complete',records_seen=?,records_matched=?,completed_at=?,last_error=NULL
               WHERE url=?""",
            (seen, matched, time.time(), url),
        )
        conn.commit()
        return {
            "url": url, "status": "complete",
            "records_seen": seen, "records_matched": matched,
        }
    except Exception as exc:
        conn.execute(
            """UPDATE bgp_archive_file SET status='failed',records_seen=?,
               records_matched=?,last_error=? WHERE url=?""",
            (seen, matched, f"{type(exc).__name__}: {str(exc)[:500]}", url),
        )
        conn.commit()
        raise
    finally:
        conn.close()


def sync_range(
    prefixes: Iterable[str],
    *,
    since: str | datetime | None = None,
    until: str | datetime | None = None,
    collectors: Iterable[str] = ("rrc00",),
    kinds: Iterable[str] = ("updates",),
    path=None,
    cache_dir=None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    force: bool = False,
    parser_factory=None,
) -> dict[str, Any]:
    """Synchronize every archive in a window; there is no total-file/row cap."""
    now = datetime.now(timezone.utc)
    end = _utc(until, now - timedelta(minutes=5))
    start = _utc(since, end - timedelta(hours=1))
    metadata = archive_urls(start, end, collectors=collectors, kinds=kinds)
    parsed_prefixes = [str(item) for item in _monitor_networks(prefixes)]
    conn = _connect(path)
    try:
        conn.executemany(
            "INSERT OR IGNORE INTO bgp_monitor_prefix(prefix,added_at) VALUES(?,?)",
            [(item, time.time()) for item in parsed_prefixes],
        )
        conn.commit()
    finally:
        conn.close()
    results, errors = [], []
    for item in metadata:
        try:
            results.append(sync_archive(
                item, parsed_prefixes, path=path, cache_dir=cache_dir,
                batch_size=batch_size, force=force, parser_factory=parser_factory,
            ))
        except Exception as exc:
            errors.append({
                "url": item["url"],
                "error": type(exc).__name__,
                "message": str(exc)[:500],
            })
    state = status(path)
    return {
        "status": "partial" if errors else "updated",
        "requested_archives": len(metadata),
        "processed_archives": sum(item["status"] == "complete" for item in results),
        "cached_archives": sum(item["status"] == "cached" for item in results),
        "events": state["events"],
        "routes_current": state["routes_current"],
        "results": results,
        "errors": errors,
    }


def status(path=None) -> dict[str, Any]:
    conn = _connect(path)
    try:
        files = conn.execute(
            "SELECT status,COUNT(*) AS count FROM bgp_archive_file GROUP BY status"
        ).fetchall()
        return {
            "database": str(database_path(path)),
            "events": int(conn.execute("SELECT COUNT(*) FROM bgp_ris_event").fetchone()[0]),
            "routes_current": int(conn.execute("SELECT COUNT(*) FROM bgp_ris_route").fetchone()[0]),
            "archives": {row["status"]: int(row["count"]) for row in files},
            "monitored_prefixes": [
                row["prefix"] for row in conn.execute(
                    "SELECT prefix FROM bgp_monitor_prefix ORDER BY prefix"
                )
            ],
        }
    finally:
        conn.close()


def correlate_assets(
    *,
    org_name: str = "Local",
    main_db_path=None,
    path=None,
) -> dict[str, int]:
    """Attach the latest observed RIS origin ASN to matching stored IP assets."""
    from .. import db, store

    main = db.connect(main_db_path)
    bgp = _connect(path)
    try:
        main.execute(
            "INSERT OR IGNORE INTO organization(name,created) VALUES(?,?)",
            (org_name, time.time()),
        )
        org_row = main.execute(
            "SELECT id FROM organization WHERE name=?", (org_name,)
        ).fetchone()
        org_id = int(org_row["id"])
        correlated = edges_added = 0
        for asset in main.execute(
            """SELECT id,value FROM asset WHERE org_id=? AND kind='ip'
               AND upper(coalesce(scope,'CANDIDATE'))<>'OUT_OF_SCOPE'
               ORDER BY id""",
            (org_id,),
        ).fetchall():
            try:
                address = ipaddress.ip_address(asset["value"])
            except ValueError:
                continue
            key = str(int(address)).zfill(39)
            routes = bgp.execute(
                """SELECT collector,prefix,prefix_len,origin_asn,as_path,event_time,archive_url
                   FROM bgp_ris_route
                   WHERE family=? AND start_int<=? AND end_int>=?
                   ORDER BY prefix_len DESC,event_time DESC""",
                (address.version, key, key),
            ).fetchall()
            if not routes:
                continue
            longest = max(int(row["prefix_len"]) for row in routes)
            for route in routes:
                if int(route["prefix_len"]) != longest or not route["origin_asn"]:
                    continue
                asn = int(route["origin_asn"])
                asn_value = f"AS{asn}"
                excluded_asn = main.execute(
                    """SELECT 1 FROM asset WHERE org_id=? AND kind='asn'
                       AND lower(value)=lower(?)
                       AND upper(coalesce(scope,'CANDIDATE'))='OUT_OF_SCOPE'
                       LIMIT 1""",
                    (org_id, asn_value),
                ).fetchone()
                if excluded_asn:
                    continue
                asn_id, _ = db.insert_asset(
                    main, org_id, "asn", asn_value, scope="THIRD_PARTY"
                )
                evidence = {
                    "prefix": route["prefix"],
                    "origin_asn": asn,
                    "peer_collector": route["collector"],
                    "route_time": route["event_time"],
                    "archive_url": route["archive_url"],
                    "as_path": route["as_path"],
                }
                inserted = db.insert_observation(
                    main, int(asset["id"]), "bgp_ris", "origin_asn",
                    evidence, source_class="passive", confidence=0.9,
                    evidence_ref=route["archive_url"],
                )
                observation = main.execute(
                    """SELECT id FROM observation WHERE asset_id=?
                       AND source='bgp_ris' AND key='origin_asn'
                       ORDER BY id DESC LIMIT 1""",
                    (asset["id"],),
                ).fetchone()
                if inserted and observation:
                    store.edge(
                        main, int(asset["id"]), asn_id, "bgp_origin_asn",
                        confidence=0.9, obs_ids=[int(observation["id"])],
                    )
                    edges_added += 1
                    correlated += 1
        main.commit()
        return {"ip_assets_checked": main.execute(
            """SELECT COUNT(*) FROM asset WHERE org_id=? AND kind='ip'
               AND upper(coalesce(scope,'CANDIDATE'))<>'OUT_OF_SCOPE'""",
            (org_id,),
        ).fetchone()[0], "correlations_added": correlated, "edges_added": edges_added}
    finally:
        main.close()
        bgp.close()


__all__ = [
    "RIS_BASE", "FIELDS", "DEFAULT_BATCH_SIZE", "database_path",
    "archive_urls", "sync_archive", "sync_range", "status",
    "correlate_assets",
]
