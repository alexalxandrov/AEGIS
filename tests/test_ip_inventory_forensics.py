from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "ip_inventory_forensics.py"
SPEC = importlib.util.spec_from_file_location("ip_inventory_forensics", MODULE_PATH)
assert SPEC and SPEC.loader
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


def make_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE asset (
            id INTEGER PRIMARY KEY, org_id INTEGER, kind TEXT, value TEXT,
            scope TEXT, first_seen REAL, last_seen REAL, is_alive INTEGER
        );
        CREATE TABLE observation (
            id INTEGER PRIMARY KEY, asset_id INTEGER, source TEXT, source_class TEXT,
            key TEXT, value TEXT, evidence_hash TEXT, first_seen REAL,
            last_confirmed REAL, confidence REAL, status TEXT, raw_ref TEXT,
            evidence_ref TEXT, ttl REAL
        );
        CREATE TABLE edge (
            id INTEGER PRIMARY KEY, src INTEGER, dst INTEGER, rel TEXT,
            first_seen REAL, last_seen REAL, confidence REAL, obs_ids TEXT
        );
        CREATE TABLE graph_edge_event (
            id INTEGER PRIMARY KEY, src INTEGER, dst INTEGER, rel TEXT,
            observed_at REAL, active INTEGER, confidence REAL, obs_ids TEXT
        );
        CREATE TABLE graph_edge_history (
            id INTEGER PRIMARY KEY, src INTEGER, dst INTEGER, rel TEXT,
            first_seen REAL, last_seen REAL
        );
        INSERT INTO asset VALUES
            (1, 1, 'domain', 'example.org', 'VERIFIED', 1, 2, 1),
            (2, 1, 'ip', 'example.org', 'CANDIDATE', 1, 2, 1),
            (3, 1, 'ip', '8.8.8.8', 'THIRD_PARTY', 1, 2, 1),
            (4, 1, 'ip', '192.168.1.1', 'THIRD_PARTY', 1, 2, 1);
        INSERT INTO observation VALUES
            (10, 2, 'dns', 'dns', 'A', 'example.org', 'hash', 1, 2, .8, 'active', NULL, NULL, 60);
        INSERT INTO edge VALUES
            (20, 1, 2, 'resolves_to', 1, 2, .8, '[10]');
        INSERT INTO graph_edge_event VALUES
            (30, 1, 2, 'resolves_to', 2, 1, .8, '[10]');
    """)
    conn.commit()
    conn.close()


def test_report_classifies_bad_ip_and_follows_graph_evidence(tmp_path: Path) -> None:
    db_path = tmp_path / "aegis.db"
    make_db(db_path)

    conn = audit.open_readonly(db_path)
    try:
        report = audit.build_report(conn)
        assert conn.execute("PRAGMA query_only").fetchone()[0] == 1
        summary = report["summary"]
        assert summary["ip_assets_total"] == 3
        assert summary["valid_global_ip_assets"] == 1
        assert summary["invalid_ip_assets"] == 1
        assert summary["non_global_ip_assets"] == 1
        bad = report["invalid_assets"][0]
        assert bad["asset"]["id"] == 2
        assert bad["matching_domain_assets"][0]["id"] == 1
        assert bad["graph_reference_counts"]["edge"] == 1
        assert bad["graph_reference_counts"]["graph_edge_event"] == 1
        assert bad["graph_evidence"]["ids"] == [10]
        assert bad["graph_evidence"]["resolved_count"] == 1
        assert bad["current_edges"][0]["src_asset"]["value"] == "example.org"
        assert bad["current_edges"][0]["dst_asset"]["value"] == "example.org"
    finally:
        conn.close()


def test_database_connection_rejects_mutation(tmp_path: Path) -> None:
    db_path = tmp_path / "aegis.db"
    make_db(db_path)
    conn = audit.open_readonly(db_path)
    try:
        try:
            conn.execute("UPDATE asset SET kind='domain' WHERE id=2")
        except sqlite3.OperationalError:
            pass
        else:
            raise AssertionError("read-only database accepted a mutation")
    finally:
        conn.close()
