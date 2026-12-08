from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "tools" / "repair_ip_inventory.py"
SPEC = importlib.util.spec_from_file_location("repair_ip_inventory", MODULE)
assert SPEC and SPEC.loader
repair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(repair)


def make_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript("""
        PRAGMA foreign_keys=ON;
        CREATE TABLE asset (
            id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, kind TEXT NOT NULL,
            value TEXT NOT NULL, scope TEXT, is_alive INTEGER DEFAULT 1,
            UNIQUE(org_id,kind,value)
        );
        CREATE TABLE observation (
            id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL REFERENCES asset(id),
            source TEXT, key TEXT, value TEXT
        );
        CREATE TABLE edge (
            id INTEGER PRIMARY KEY, src INTEGER NOT NULL REFERENCES asset(id),
            dst INTEGER NOT NULL REFERENCES asset(id), rel TEXT NOT NULL,
            evidence_obs INTEGER, UNIQUE(src,dst,rel)
        );
        INSERT INTO asset VALUES
            (1,1,'domain','source.example.org','VERIFIED',1),
            (2,1,'ip','alias.example.org','CANDIDATE',1),
            (3,1,'ip','duplicate.example.org','CANDIDATE',1),
            (4,1,'domain','duplicate.example.org','VERIFIED',1);
        INSERT INTO observation VALUES
            (10,1,'dns','dns_A','["192.0.2.10","alias.example.org"]'),
            (11,1,'dns','dns_CNAME','["alias.example.org"]'),
            (12,1,'dns','dns_AAAA','["2001:db8::10","duplicate.example.org"]'),
            (13,1,'dns','dns_CNAME','["duplicate.example.org"]');
        INSERT INTO edge VALUES
            (20,1,2,'resolves_to',NULL),
            (21,1,3,'resolves_to',NULL);
    """)
    conn.commit()
    conn.close()


def test_dry_run_is_read_only_and_classifies_evidence(tmp_path: Path) -> None:
    db = tmp_path / "aegis.db"
    make_db(db)
    before = db.read_bytes()
    conn = repair.connect(db, readonly=True)
    try:
        plan = repair.make_plan(conn)
        assert len(plan["asset_actions"]) == 2
        assert plan["summary"]["hostname_assets_retyped"] == 1
        assert plan["summary"]["duplicate_aliases_preserved_as_tombstones"] == 1
        assert plan["summary"]["edges_reclassified_as_cname"] == 2
        assert plan["blockers"] == []
    finally:
        conn.close()
    assert db.read_bytes() == before


def test_apply_preserves_rows_and_repoints_duplicate_alias(tmp_path: Path) -> None:
    db = tmp_path / "aegis.db"
    backup_dir = tmp_path / "backups"
    make_db(db)
    conn = repair.connect(db, readonly=True)
    try:
        plan = repair.make_plan(conn)
    finally:
        conn.close()

    result = repair.apply_plan(db, plan, backup_dir)
    assert result["committed"] is True
    assert result["integrity"] == "ok"
    assert result["assets_changed"] == 2
    assert result["edges_changed"] == 2

    conn = repair.connect(db, readonly=True)
    try:
        assets = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM asset")}
        assert len(assets) == 4
        assert assets[2]["kind"] == "domain"
        assert assets[3]["kind"] == "legacy_dns_alias"
        assert assets[3]["is_alive"] == 0
        edges = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM edge")}
        assert edges[20]["rel"] == "cname_to"
        assert edges[20]["evidence_obs"] == 11
        assert edges[21]["dst"] == 4
        assert edges[21]["rel"] == "cname_to"
        assert edges[21]["evidence_obs"] == 13
        assert conn.execute("SELECT COUNT(*) FROM observation").fetchone()[0] == 4
        assert conn.execute("SELECT COUNT(*) FROM ip_inventory_repair_log").fetchone()[0] == 4
    finally:
        conn.close()
    assert Path(result["backup"]).is_file()


def test_unmatched_edge_blocks_apply(tmp_path: Path) -> None:
    db = tmp_path / "aegis.db"
    make_db(db)
    conn = sqlite3.connect(db)
    conn.execute("UPDATE observation SET value='[]' WHERE id IN (10,11)")
    conn.commit()
    conn.close()

    conn = repair.connect(db, readonly=True)
    try:
        plan = repair.make_plan(conn)
    finally:
        conn.close()
    assert plan["blockers"]
