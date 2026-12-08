#!/usr/bin/env python3
"""Conservative repair for AEGIS assets accidentally stored as kind='ip'.

Default mode is a read-only dry run. --apply creates a SQLite online-backup
first, then applies one transaction. It never deletes asset rows or observations.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sqlite3
import sys
import time
import uuid
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

DOMAIN_KINDS = ("domain", "subdomain", "hostname", "fqdn", "url")
DNS_KEYS = {"dns_a", "dns_aaaa", "dns_cname"}


def connect(path: Path, readonly: bool) -> sqlite3.Connection:
    if readonly:
        conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    else:
        conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    if readonly:
        conn.execute("PRAGMA query_only=ON")
    return conn


def names(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    )}


def columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(r["name"]) for r in conn.execute(f'PRAGMA table_info("{table}")')}


def normalized_host(value: Any) -> str | None:
    raw = str(value or "").strip().rstrip(".").lower()
    if not raw or "://" in raw or "/" in raw or "@" in raw or ":" in raw:
        return None
    try:
        ipaddress.ip_address(raw)
        return None
    except ValueError:
        pass
    try:
        ascii_name = raw.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = ascii_name.split(".")
    if len(ascii_name) > 253 or len(labels) < 2:
        return None
    for label in labels:
        if (not label or len(label) > 63 or not label[0].isalnum()
                or not label[-1].isalnum()
                or any(not (c.isalnum() or c == "-") for c in label)):
            return None
    return ascii_name


def classify_bad_ip(value: Any) -> str:
    raw = str(value or "").strip()
    try:
        ipaddress.ip_address(raw)
        return "valid_ip"
    except ValueError:
        pass
    parsed = urlsplit(raw)
    if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
        return "url"
    if normalized_host(raw):
        return "hostname"
    return "invalid"


def decode_values(raw: Any) -> list[str]:
    if raw is None:
        return []
    obj = raw
    if isinstance(raw, (str, bytes)):
        try:
            obj = json.loads(raw)
        except (ValueError, TypeError):
            obj = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    if isinstance(obj, list):
        return [str(x).strip() for x in obj if isinstance(x, (str, int, float))]
    if isinstance(obj, dict):
        return [str(x).strip() for x in obj.values() if isinstance(x, (str, int, float))]
    if isinstance(obj, str):
        return [obj.strip()]
    return []


def find_reference_columns(conn: sqlite3.Connection, table_names: set[str]) -> dict[str, set[str]]:
    refs: dict[str, set[str]] = defaultdict(set)
    conventional = {"asset_id", "src", "dst", "source_asset_id",
                    "target_asset_id", "parent_asset_id", "canonical_asset_id"}
    for table in table_names:
        try:
            for fk in conn.execute(f'PRAGMA foreign_key_list("{table}")'):
                if str(fk["table"]).lower() == "asset":
                    refs[table].add(str(fk["from"]))
        except sqlite3.DatabaseError:
            pass
        for col in columns(conn, table):
            if col in conventional or col.endswith("_asset_id"):
                refs[table].add(col)
    return refs


def make_plan(conn: sqlite3.Connection) -> dict[str, Any]:
    tables = names(conn)
    if not {"asset", "observation", "edge"}.issubset(tables):
        raise RuntimeError("Required tables asset, observation, edge are not all present")

    asset_cols = columns(conn, "asset")
    edge_cols = columns(conn, "edge")
    obs_cols = columns(conn, "observation")
    if not {"id", "org_id", "kind", "value"}.issubset(asset_cols):
        raise RuntimeError("Unsupported AEGIS asset schema")
    if not {"id", "src", "dst", "rel"}.issubset(edge_cols):
        raise RuntimeError("Unsupported AEGIS edge schema")
    if not {"id", "asset_id", "source", "key", "value"}.issubset(obs_cols):
        raise RuntimeError("Unsupported AEGIS observation schema")

    ip_rows = conn.execute(
        "SELECT * FROM asset WHERE LOWER(kind)='ip' ORDER BY org_id,id"
    ).fetchall()
    malformed = []
    for row in ip_rows:
        classification = classify_bad_ip(row["value"])
        if classification in {"hostname", "url", "invalid"}:
            malformed.append((dict(row), classification))

    asset_actions: list[dict[str, Any]] = []
    canonical_by_legacy: dict[int, int] = {}
    blockers: list[str] = []

    for asset, classification in malformed:
        aid = int(asset["id"])
        if classification == "hostname":
            host = normalized_host(asset["value"])
            matches = conn.execute(
                f"""SELECT id,kind,value,scope FROM asset
                    WHERE org_id=? AND id<>? AND LOWER(TRIM(value))=?
                    AND LOWER(kind) IN ({",".join("?" for _ in DOMAIN_KINDS)})
                    ORDER BY id""",
                (asset["org_id"], aid, host, *DOMAIN_KINDS),
            ).fetchall()
            if len(matches) > 1:
                blockers.append(f"asset {aid}: multiple same-org name counterparts")
                continue
            if matches:
                canonical = dict(matches[0])
                canonical_by_legacy[aid] = int(canonical["id"])
                asset_actions.append({
                    "asset_id": aid, "old_kind": asset["kind"], "old_value": asset["value"],
                    "new_kind": "legacy_dns_alias", "action": "merge_alias_to_existing_name",
                    "canonical_asset_id": int(canonical["id"]),
                })
            else:
                asset_actions.append({
                    "asset_id": aid, "old_kind": asset["kind"], "old_value": asset["value"],
                    "new_kind": "domain", "action": "retype_ip_as_domain",
                    "canonical_asset_id": aid,
                })
        elif classification == "url":
            asset_actions.append({
                "asset_id": aid, "old_kind": asset["kind"], "old_value": asset["value"],
                "new_kind": "url", "action": "retype_ip_as_url",
                "canonical_asset_id": aid,
            })
        else:
            blockers.append(f"asset {aid}: malformed value is neither a valid hostname nor URL")

    bad_ids = {int(a["asset_id"]) for a in asset_actions}
    source_bad = conn.execute(
        f"SELECT id,src FROM edge WHERE src IN ({','.join('?' for _ in bad_ids)})"
        if bad_ids else "SELECT id,src FROM edge WHERE 0",
        tuple(sorted(bad_ids)),
    ).fetchall()
    if source_bad:
        blockers.append(
            "malformed IP asset is used as an edge source; source-side graph migration needs manual review"
        )

    edge_rows = conn.execute("""
        SELECT e.*, s.org_id AS src_org_id, s.kind AS src_kind,
               s.value AS src_value, d.kind AS dst_kind, d.value AS dst_value
        FROM edge e
        LEFT JOIN asset s ON s.id=e.src
        LEFT JOIN asset d ON d.id=e.dst
        ORDER BY e.id
    """).fetchall()

    source_domain_ids = {
        int(e["src"]) for e in edge_rows
        if e["dst"] is not None and int(e["dst"]) in bad_ids and e["src"] is not None
    }
    observations: dict[int, list[dict[str, Any]]] = defaultdict(list)
    if source_domain_ids:
        marks = ",".join("?" for _ in source_domain_ids)
        for row in conn.execute(
            f"SELECT id,asset_id,source,key,value FROM observation WHERE asset_id IN ({marks})",
            tuple(sorted(source_domain_ids)),
        ):
            observations[int(row["asset_id"])].append(dict(row))

    edge_actions: list[dict[str, Any]] = []
    for edge in edge_rows:
        dst = edge["dst"]
        src = edge["src"]
        if dst is None or int(dst) not in bad_ids:
            continue
        legacy_id = int(dst)
        source_id = int(src) if src is not None else None
        target = normalized_host(edge["dst_value"])
        cname_obs = None
        other_dns_obs = None

        for obs in observations.get(source_id, []):
            if str(obs["source"] or "").lower() != "dns":
                continue
            key = str(obs["key"] or "").lower()
            if key not in DNS_KEYS:
                continue
            values = {normalized_host(v) for v in decode_values(obs["value"])}
            values.discard(None)
            if target and target in values:
                if key == "dns_cname":
                    cname_obs = int(obs["id"])
                    break
                if key in {"dns_a", "dns_aaaa"} and other_dns_obs is None:
                    other_dns_obs = int(obs["id"])

        evidence_id = cname_obs or other_dns_obs
        if cname_obs is not None:
            new_rel = "cname_to"
            evidence_kind = "dns_CNAME"
        elif other_dns_obs is not None:
            new_rel = "dns_name_answer"
            evidence_kind = "dns_A_or_AAAA"
        else:
            new_rel = "legacy_unverified_dns_reference"
            evidence_kind = None
            blockers.append(
                f"edge {edge['id']}: no exact source DNS observation matches {edge['dst_value']!r}"
            )

        new_dst = canonical_by_legacy.get(legacy_id, legacy_id)
        edge_actions.append({
            "edge_id": int(edge["id"]),
            "legacy_asset_id": legacy_id,
            "old_src": int(src) if src is not None else None,
            "old_dst": legacy_id,
            "new_src": int(src) if src is not None else None,
            "new_dst": new_dst,
            "old_rel": str(edge["rel"]),
            "new_rel": new_rel,
            "evidence_obs_id": evidence_id,
            "evidence_kind": evidence_kind,
        })

    refs = find_reference_columns(conn, tables)
    for aid in canonical_by_legacy:
        for table, ref_cols in refs.items():
            if table == "edge":
                continue
            for col in ref_cols:
                try:
                    count = conn.execute(
                        f'SELECT COUNT(*) FROM "{table}" WHERE "{col}"=?', (aid,)
                    ).fetchone()[0]
                except sqlite3.DatabaseError:
                    continue
                if count:
                    blockers.append(
                        f"{table}.{col} references merged alias {aid}: {count}; manual review required"
                    )

    for item in edge_actions:
        collision = conn.execute(
            """SELECT id FROM edge
               WHERE src IS ? AND dst=? AND rel=? AND id<>? LIMIT 1""",
            (item["new_src"], item["new_dst"], item["new_rel"], item["edge_id"]),
        ).fetchone()
        if collision:
            blockers.append(
                f"edge {item['edge_id']}: remap/relation would collide with edge {collision['id']}"
            )

    return {
        "database": str(Path(conn.execute("PRAGMA database_list").fetchone()["file"]).resolve()),
        "ip_assets_total": len(ip_rows),
        "malformed_assets": len(malformed),
        "asset_actions": asset_actions,
        "edge_actions": edge_actions,
        "summary": {
            "hostname_assets_retyped": sum(x["action"] == "retype_ip_as_domain" for x in asset_actions),
            "duplicate_aliases_preserved_as_tombstones": sum(x["action"] == "merge_alias_to_existing_name" for x in asset_actions),
            "url_assets_retyped": sum(x["action"] == "retype_ip_as_url" for x in asset_actions),
            "edges_reclassified_as_cname": sum(x["new_rel"] == "cname_to" for x in edge_actions),
            "edges_reclassified_as_dns_name_answer": sum(x["new_rel"] == "dns_name_answer" for x in edge_actions),
            "edges_without_exact_dns_evidence": sum(x["new_rel"] == "legacy_unverified_dns_reference" for x in edge_actions),
            "edge_evidence_links_to_add": sum(x["evidence_obs_id"] is not None for x in edge_actions),
        },
        "blockers": blockers,
        "read_only": True,
    }


def create_backup(db_path: Path, backup_dir: Path) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = backup_dir / f"aegis-pre-ip-inventory-repair-{stamp}.sqlite3"
    if dest.exists():
        raise FileExistsError(dest)
    source = connect(db_path, readonly=True)
    target = sqlite3.connect(dest)
    try:
        source.backup(target)
        check = target.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            raise RuntimeError(f"Backup integrity check failed: {check}")
        target.commit()
    finally:
        target.close()
        source.close()
    print(f"BACKUP={dest}")
    print(f"BACKUP_SHA256={hashlib.sha256(dest.read_bytes()).hexdigest()}")
    return dest


def apply_plan(db_path: Path, plan: dict[str, Any], backup_dir: Path) -> dict[str, Any]:
    if plan["blockers"]:
        raise RuntimeError("Migration blocked:\n- " + "\n- ".join(plan["blockers"]))

    conn = connect(db_path, readonly=False)
    repair_id = str(uuid.uuid4())
    changed_assets = changed_edges = 0
    try:
        # Acquire the SQLite writer reservation before backing up. This prevents
        # another writer from changing the database between the backup snapshot
        # and the migration transaction. No writes have occurred at this point.
        conn.execute("BEGIN IMMEDIATE")
        current = make_plan(conn)
        if current["asset_actions"] != plan["asset_actions"] or current["edge_actions"] != plan["edge_actions"]:
            raise RuntimeError("Database changed after dry-run; refusing stale migration plan")
        backup = create_backup(db_path, backup_dir)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS ip_inventory_repair_log (
                id INTEGER PRIMARY KEY,
                repair_id TEXT NOT NULL,
                created_at REAL NOT NULL,
                object_type TEXT NOT NULL,
                object_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                before_json TEXT NOT NULL,
                after_json TEXT NOT NULL
            )
        """)
        now = time.time()
        asset_cols = columns(conn, "asset")
        edge_cols = columns(conn, "edge")

        for action in current["asset_actions"]:
            row = conn.execute("SELECT * FROM asset WHERE id=?", (action["asset_id"],)).fetchone()
            before = dict(row)
            updates = {"kind": action["new_kind"]}
            if action["action"] == "merge_alias_to_existing_name" and "is_alive" in asset_cols:
                updates["is_alive"] = 0
            set_clause = ", ".join(f'"{k}"=?' for k in updates)
            conn.execute(
                f"UPDATE asset SET {set_clause} WHERE id=?",
                (*updates.values(), action["asset_id"]),
            )
            after = dict(conn.execute("SELECT * FROM asset WHERE id=?", (action["asset_id"],)).fetchone())
            conn.execute("""
                INSERT INTO ip_inventory_repair_log
                (repair_id,created_at,object_type,object_id,action,before_json,after_json)
                VALUES(?,?,?,?,?,?,?)
            """, (repair_id, now, "asset", action["asset_id"], action["action"],
                  json.dumps(before, ensure_ascii=False, default=str),
                  json.dumps(after, ensure_ascii=False, default=str)))
            changed_assets += 1

        for action in current["edge_actions"]:
            row = conn.execute("SELECT * FROM edge WHERE id=?", (action["edge_id"],)).fetchone()
            before = dict(row)
            updates = {"rel": action["new_rel"]}
            if action["new_dst"] != action["old_dst"]:
                updates["dst"] = action["new_dst"]
            if action["evidence_obs_id"] is not None:
                if "evidence_obs" in edge_cols and row["evidence_obs"] is None:
                    updates["evidence_obs"] = action["evidence_obs_id"]
                elif "obs_ids" in edge_cols:
                    try:
                        old_ids = json.loads(row["obs_ids"] or "[]")
                    except (ValueError, TypeError):
                        old_ids = []
                    merged = sorted(
                        {int(x) for x in old_ids if str(x).isdigit()} |
                        {action["evidence_obs_id"]}
                    )
                    updates["obs_ids"] = json.dumps(merged, separators=(",", ":"))
            set_clause = ", ".join(f'"{k}"=?' for k in updates)
            conn.execute(
                f"UPDATE edge SET {set_clause} WHERE id=?",
                (*updates.values(), action["edge_id"]),
            )
            after = dict(conn.execute("SELECT * FROM edge WHERE id=?", (action["edge_id"],)).fetchone())
            conn.execute("""
                INSERT INTO ip_inventory_repair_log
                (repair_id,created_at,object_type,object_id,action,before_json,after_json)
                VALUES(?,?,?,?,?,?,?)
            """, (repair_id, now, "edge", action["edge_id"], "reclassify_dns_edge",
                  json.dumps(before, ensure_ascii=False, default=str),
                  json.dumps(after, ensure_ascii=False, default=str)))
            changed_edges += 1

        remaining = conn.execute("SELECT id,value FROM asset WHERE LOWER(kind)='ip'").fetchall()
        invalid_remaining = []
        for row in remaining:
            try:
                ipaddress.ip_address(str(row["value"]).strip())
            except ValueError:
                invalid_remaining.append(int(row["id"]))
        if invalid_remaining:
            raise RuntimeError(f"Invalid IP assets remain: {invalid_remaining[:20]}")
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise RuntimeError("Foreign-key check failed")
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"Integrity check failed: {integrity}")

        conn.commit()
        return {
            "repair_id": repair_id,
            "backup": str(backup),
            "assets_changed": changed_assets,
            "edges_changed": changed_edges,
            "integrity": integrity,
            "remaining_ip_assets": conn.execute(
                "SELECT COUNT(*) FROM asset WHERE LOWER(kind)='ip'"
            ).fetchone()[0],
            "observations": conn.execute("SELECT COUNT(*) FROM observation").fetchone()[0],
            "edges": conn.execute("SELECT COUNT(*) FROM edge").fetchone()[0],
            "log_rows": conn.execute(
                "SELECT COUNT(*) FROM ip_inventory_repair_log WHERE repair_id=?",
                (repair_id,),
            ).fetchone()[0],
            "committed": True,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("data/aegis.db"))
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--apply", action="store_true",
                        help="Create a verified backup and apply one migration transaction")
    parser.add_argument("--backup-dir", type=Path, default=Path("data/backups"))
    args = parser.parse_args()

    if not args.db.is_file():
        print(f"Database not found: {args.db}", file=sys.stderr)
        return 2

    conn = connect(args.db, readonly=True)
    try:
        plan = make_plan(conn)
    finally:
        conn.close()

    plan["read_only"] = not args.apply
    plan["applied"] = False
    if args.apply and not plan["blockers"]:
        result = apply_plan(args.db, plan, args.backup_dir)
        plan["applied"] = True
        plan["apply_result"] = result

    rendered = json.dumps(plan, ensure_ascii=False, indent=2, default=str)
    print(rendered)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
        print(f"JSON_REPORT={args.json_out}")
    if plan["blockers"]:
        print("MIGRATION_BLOCKED")
        return 3
    print("DRY_RUN_ONLY" if not args.apply else "MIGRATION_COMMITTED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
