#!/usr/bin/env python3
"""Read-only forensic audit of malformed IP assets and graph/evidence references.

The database is opened with SQLite mode=ro and PRAGMA query_only=ON.
This tool never changes the AEGIS database.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any


ASSET_MATCH_KINDS = ("domain", "subdomain", "hostname", "fqdn", "url")
REFERENCE_COLUMNS = {"asset_id", "src", "dst", "source_asset_id", "target_asset_id", "parent_asset_id"}
GRAPH_TABLES = ("edge", "graph_edge_event", "graph_edge_history")


def open_readonly(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA trusted_schema=OFF")
    return conn


def table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [str(row["name"]) for row in conn.execute(f'PRAGMA table_info("{table}")')]


def table_names(conn: sqlite3.Connection) -> list[str]:
    return [
        str(row["name"])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]


def classify_ip(value: Any) -> dict[str, Any]:
    raw = str(value or "").strip()
    try:
        parsed = ipaddress.ip_address(raw)
    except ValueError:
        if "://" in raw or "/" in raw or raw.startswith(("http:", "https:")):
            reason = "url_or_path"
        else:
            try:
                ascii_name = raw.rstrip(".").encode("idna").decode("ascii")
                labels = ascii_name.split(".")
                valid = (
                    len(ascii_name) <= 253
                    and len(labels) >= 2
                    and all(
                        label and len(label) <= 63
                        and label[0].isalnum() and label[-1].isalnum()
                        and all(ch.isalnum() or ch == "-" for ch in label)
                        for label in labels
                    )
                )
                reason = "hostname_or_domain" if valid else "invalid_literal"
            except UnicodeError:
                reason = "invalid_literal"
        return {"valid_ip": False, "reason": reason, "canonical": None, "is_global": False}
    canonical = str(parsed)
    return {
        "valid_ip": True,
        "reason": "canonical_global_ip" if parsed.is_global else "non_global_ip",
        "canonical": canonical,
        "is_global": bool(parsed.is_global),
        "version": parsed.version,
        "canonical_form": raw == canonical,
    }


def safe_json_ids(value: Any) -> list[int]:
    if value is None:
        return []
    if isinstance(value, int):
        return [value]
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
    except (TypeError, ValueError, json.JSONDecodeError):
        return []
    if isinstance(parsed, int):
        return [parsed]
    if isinstance(parsed, list):
        result = []
        for item in parsed:
            try:
                result.append(int(item))
            except (TypeError, ValueError):
                continue
        return sorted(set(result))
    return []


def row_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def fetch_asset(conn: sqlite3.Connection, asset_id: int) -> dict[str, Any] | None:
    return row_dict(conn.execute("SELECT * FROM asset WHERE id=?", (asset_id,)).fetchone())


def observations_for_asset(conn: sqlite3.Connection, asset_id: int) -> list[dict[str, Any]]:
    if "observation" not in table_names(conn):
        return []
    cols = set(table_columns(conn, "observation"))
    wanted = [c for c in ("id", "asset_id", "source", "source_class", "key", "value",
                          "evidence_hash", "first_seen", "last_confirmed", "confidence",
                          "status", "raw_ref", "evidence_ref", "ttl") if c in cols]
    sql = f'SELECT {", ".join(wanted)} FROM observation WHERE asset_id=? ORDER BY id'
    return [dict(row) for row in conn.execute(sql, (asset_id,))]


def counterpart_assets(conn: sqlite3.Connection, asset: dict[str, Any]) -> list[dict[str, Any]]:
    kinds = ",".join("?" for _ in ASSET_MATCH_KINDS)
    rows = conn.execute(
        f"""SELECT id,org_id,kind,value,scope,first_seen,last_seen,is_alive
            FROM asset
            WHERE org_id=? AND LOWER(TRIM(value))=LOWER(TRIM(?))
              AND kind IN ({kinds}) AND id<>?
            ORDER BY id""",
        (asset["org_id"], asset["value"], *ASSET_MATCH_KINDS, asset["id"]),
    ).fetchall()
    return [dict(row) for row in rows]


def graph_references(conn: sqlite3.Connection, asset_id: int) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {}
    for table in GRAPH_TABLES:
        if table not in table_names(conn):
            continue
        cols = set(table_columns(conn, table))
        if not {"src", "dst"}.issubset(cols):
            continue
        rows = conn.execute(
            f'SELECT * FROM "{table}" WHERE src=? OR dst=? ORDER BY id',
            (asset_id, asset_id),
        ).fetchall()
        result[table] = [dict(row) for row in rows]
    return result


def enrich_graph_rows(conn: sqlite3.Connection, graph_rows: dict[str, list[dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
    """Attach endpoint asset records so graph references are interpretable."""
    for rows in graph_rows.values():
        for row in rows:
            for field, asset_id_key in (("src_asset", "src"), ("dst_asset", "dst")):
                endpoint_id = row.get(asset_id_key)
                if endpoint_id is not None:
                    endpoint = fetch_asset(conn, int(endpoint_id))
                    if endpoint is not None:
                        row[field] = {
                            key: endpoint.get(key)
                            for key in ("id", "org_id", "kind", "value", "scope",
                                        "first_seen", "last_seen", "is_alive")
                            if key in endpoint
                        }
    return graph_rows


def all_direct_references(conn: sqlite3.Connection, asset_id: int) -> list[dict[str, Any]]:
    found = []
    for table in table_names(conn):
        cols = table_columns(conn, table)
        for column in cols:
            if column not in REFERENCE_COLUMNS and not column.endswith("_asset_id"):
                continue
            if table == "asset" and column == "id":
                continue
            try:
                count = conn.execute(
                    f'SELECT COUNT(*) FROM "{table}" WHERE "{column}"=?', (asset_id,)
                ).fetchone()[0]
            except sqlite3.DatabaseError:
                continue
            if count:
                samples = conn.execute(
                    f'SELECT * FROM "{table}" WHERE "{column}"=? ORDER BY rowid LIMIT 5',
                    (asset_id,),
                ).fetchall()
                found.append({
                    "table": table,
                    "column": column,
                    "count": int(count),
                    "samples": [dict(row) for row in samples],
                })
    return found


def evidence_for_graph_rows(conn: sqlite3.Connection, graph_rows: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    if "observation" not in table_names(conn):
        return {"observation_table_present": False, "ids": [], "rows": []}
    ids: set[int] = set()
    for rows in graph_rows.values():
        for row in rows:
            for key in ("obs_ids", "evidence_obs"):
                if key in row:
                    ids.update(safe_json_ids(row.get(key)))
    if not ids:
        return {"observation_table_present": True, "ids": [], "rows": []}
    placeholders = ",".join("?" for _ in sorted(ids))
    rows = conn.execute(
        f"SELECT * FROM observation WHERE id IN ({placeholders}) ORDER BY id",
        tuple(sorted(ids)),
    ).fetchall()
    return {
        "observation_table_present": True,
        "ids": sorted(ids),
        "resolved_count": len(rows),
        "missing_ids": sorted(ids - {int(row["id"]) for row in rows}),
        "rows": [dict(row) for row in rows],
    }


def build_report(conn: sqlite3.Connection) -> dict[str, Any]:
    tables = table_names(conn)
    if "asset" not in tables:
        raise RuntimeError("Database has no asset table")
    asset_cols = set(table_columns(conn, "asset"))
    if not {"id", "org_id", "kind", "value"}.issubset(asset_cols):
        raise RuntimeError("asset table is missing required columns")

    all_ip_rows = conn.execute("SELECT * FROM asset WHERE LOWER(kind)='ip' ORDER BY org_id,id").fetchall()
    classified = []
    for row in all_ip_rows:
        asset = dict(row)
        classification = classify_ip(asset.get("value"))
        classified.append((asset, classification))

    invalid = [(a, c) for a, c in classified if not c["valid_ip"]]
    non_global = [(a, c) for a, c in classified if c["valid_ip"] and not c["is_global"]]
    valid_global = [(a, c) for a, c in classified if c["valid_ip"] and c["is_global"]]

    reason_counts: dict[str, int] = {}
    for _, classification in invalid + non_global:
        reason_counts[classification["reason"]] = reason_counts.get(classification["reason"], 0) + 1

    items = []
    for asset, classification in invalid:
        asset_id = int(asset["id"])
        observations = observations_for_asset(conn, asset_id)
        graph_rows = enrich_graph_rows(conn, graph_references(conn, asset_id))
        graph_counts = {
            table: len(rows) for table, rows in graph_rows.items()
        }
        edge_rows = graph_rows.get("edge", [])
        items.append({
            "asset": asset,
            "classification": classification,
            "matching_domain_assets": counterpart_assets(conn, asset),
            "observations": observations,
            "graph_reference_counts": graph_counts,
            "current_edges": edge_rows,
            "graph_events": graph_rows.get("graph_edge_event", []),
            "graph_history": graph_rows.get("graph_edge_history", []),
            "graph_evidence": evidence_for_graph_rows(conn, graph_rows),
            "all_direct_references": all_direct_references(conn, asset_id),
        })

    observation_summary = {}
    if "observation" in tables:
        observation_summary = {
            "total_observations": int(conn.execute("SELECT COUNT(*) FROM observation").fetchone()[0]),
            "observations_on_invalid_ip_assets": sum(
                len(observations_for_asset(conn, int(asset["id"]))) for asset, _ in invalid
            ),
            "invalid_ip_assets_with_observations": sum(
                bool(observations_for_asset(conn, int(asset["id"]))) for asset, _ in invalid
            ),
        }

    return {
        "report": "AEGIS IP Inventory Forensics",
        "read_only": True,
        "mutations_performed": False,
        "database_tables": tables,
        "schema": {table: table_columns(conn, table) for table in tables
                   if table in {"asset", "observation", "edge", "graph_edge_event",
                                "graph_edge_history", "finding", "seed", "change_event",
                                "scope_decision", "evidence"}},
        "summary": {
            "ip_assets_total": len(all_ip_rows),
            "valid_global_ip_assets": len(valid_global),
            "invalid_ip_assets": len(invalid),
            "non_global_ip_assets": len(non_global),
            "invalid_reason_counts": reason_counts,
            "invalid_assets_with_any_graph_reference": sum(
                any(item["graph_reference_counts"].values()) for item in items
            ),
            "current_edge_references_to_invalid_assets": sum(
                item["graph_reference_counts"].get("edge", 0) for item in items
            ),
            "event_references_to_invalid_assets": sum(
                item["graph_reference_counts"].get("graph_edge_event", 0) for item in items
            ),
            "history_references_to_invalid_assets": sum(
                item["graph_reference_counts"].get("graph_edge_history", 0) for item in items
            ),
            "invalid_assets_with_matching_domain_asset": sum(
                bool(item["matching_domain_assets"]) for item in items
            ),
            "invalid_assets_without_matching_domain_asset": sum(
                not item["matching_domain_assets"] for item in items
            ),
            "invalid_assets_with_observations": sum(bool(item["observations"]) for item in items),
            "invalid_assets_without_observations": sum(not item["observations"] for item in items),
        },
        "observation_summary": observation_summary,
        "invalid_assets": items,
        "non_global_assets": [
            {"asset": asset, "classification": classification}
            for asset, classification in non_global
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("data/aegis.db"),
                        help="SQLite database path (default: data/aegis.db)")
    parser.add_argument("--json-out", type=Path,
                        help="Optional path for a JSON report; database remains read-only")
    parser.add_argument("--compact", action="store_true",
                        help="Print summary only instead of full per-asset details")
    args = parser.parse_args()

    if not args.db.is_file():
        print(f"Database not found: {args.db}", file=sys.stderr)
        return 2

    conn = open_readonly(args.db)
    try:
        report = build_report(conn)
    finally:
        conn.close()

    output = report
    if args.compact:
        output = {
            key: report[key] for key in (
                "report", "read_only", "mutations_performed", "summary", "observation_summary"
            )
        }
    rendered = json.dumps(output, ensure_ascii=False, indent=2, default=str)
    print(rendered)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n",
                                 encoding="utf-8")
        print(f"\nJSON report written to: {args.json_out}")
    print("\nREAD_ONLY: no database mutations performed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
