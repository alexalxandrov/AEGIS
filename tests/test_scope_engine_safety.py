"""Regression tests for data-preserving migrations and informational scope labels."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest

from aegis import db, scope
from aegis.engine import AEGISEngine
from aegis.tentacles.base import BaseTentacle


class PassiveProbe(BaseTentacle):
    name = "test_passive_probe"

    def run(self, target):
        return {"status": "observed", "target": target}


class ActiveProbe(BaseTentacle):
    name = "test_active_probe"
    mode = "active"
    requires_scope = True
    called = False

    def run(self, target):
        type(self).called = True
        return {"status": "probed"}


class ScopeEngineSafetyTests(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        self.engine = AEGISEngine(self.path, org_name="SafetyTests")
        self.engine.register_tentacle(PassiveProbe.name, PassiveProbe)
        self.engine.register_tentacle(ActiveProbe.name, ActiveProbe)
        ActiveProbe.called = False

    def tearDown(self):
        self.engine.db.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(self.path + suffix)
            except FileNotFoundError:
                pass

    def test_new_asset_is_candidate_and_passive_probe_runs(self):
        asset_id = self.engine.get_or_create_asset_id("passive.example")
        row = self.engine.db.execute(
            "SELECT scope FROM asset WHERE id=?", (asset_id,)
        ).fetchone()
        self.assertEqual(row["scope"], scope.CANDIDATE)
        self.assertTrue(self.engine.run_step({
            "tentacle": PassiveProbe.name, "target": "passive.example"
        }))
        self.assertEqual(
            self.engine.db.execute("SELECT COUNT(*) FROM observation").fetchone()[0], 2
        )

    def test_active_probe_requires_verified_scope_and_logs_denial(self):
        asset_id = self.engine.get_or_create_asset_id("198.51.100.10")
        row = self.engine.db.execute(
            "SELECT scope FROM asset WHERE id=?", (asset_id,)
        ).fetchone()
        self.assertEqual(row["scope"], scope.CANDIDATE)
        self.assertFalse(self.engine.run_step({
            "tentacle": ActiveProbe.name, "target": "198.51.100.10"
        }))
        self.assertFalse(ActiveProbe.called)
        denied = self.engine.db.execute(
            "SELECT allowed,reason FROM action_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(denied["allowed"], 0)
        self.assertIn("CANDIDATE", denied["reason"])

        scope.set_scope(self.engine.db, asset_id, scope.VERIFIED)
        self.engine.db.commit()
        self.assertTrue(self.engine.run_step({
            "tentacle": ActiveProbe.name, "target": "198.51.100.10"
        }))
        self.assertTrue(ActiveProbe.called)
        allowed = self.engine.db.execute(
            "SELECT allowed FROM action_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(allowed["allowed"], 1)

    def test_subtakeover_requires_verified_cname_destination_before_http(self):
        from unittest.mock import patch

        root_id = self.engine.get_or_create_asset_id("alias.example")
        destination_id = self.engine.get_or_create_asset_id("provider.example")
        scope.set_scope(
            self.engine.db, root_id, scope.VERIFIED,
            ai_decision="test", method="operator",
        )
        self.engine.db.commit()

        with patch(
            "aegis.tentacles.subtakeover.DNS.resolve",
            return_value={"values": ["provider.example"]},
        ), patch.object(
            self.engine.registered["subtakeover"], "_status",
            return_value=404,
        ) as status:
            self.assertTrue(self.engine.run_step({
                "tentacle": "subtakeover", "target": "alias.example"
            }))
            status.assert_not_called()

        denied = self.engine.db.execute(
            "SELECT action,target,allowed FROM action_log "
            "WHERE action='subtakeover_cname_target' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(denied)
        self.assertEqual(denied["allowed"], 0)

        scope.set_scope(
            self.engine.db, destination_id, scope.VERIFIED,
            ai_decision="test", method="operator",
        )
        self.engine.db.commit()
        with patch(
            "aegis.tentacles.subtakeover.DNS.resolve",
            return_value={"values": ["provider.example"]},
        ), patch.object(
            self.engine.registered["subtakeover"], "_status",
            side_effect=[404, 200],
        ) as status:
            self.assertTrue(self.engine.run_step({
                "tentacle": "subtakeover", "target": "alias.example"
            }))
            self.assertEqual(status.call_count, 2)
            self.assertTrue(all(call.args[0].startswith(("https://", "http://")) for call in status.call_args_list))

    def test_out_of_scope_blocks_passive_collection(self):
        asset_id = self.engine.get_or_create_asset_id("passive-out.example")
        scope.set_scope(self.engine.db, asset_id, scope.OUT_OF_SCOPE)
        self.engine.db.commit()
        self.assertFalse(self.engine.run_step({
            "tentacle": PassiveProbe.name, "target": "passive-out.example"
        }))
        self.assertEqual(
            self.engine.db.execute(
                "SELECT COUNT(*) FROM observation WHERE source=?",
                (PassiveProbe.name,),
            ).fetchone()[0],
            0,
        )
        denied = self.engine.db.execute(
            "SELECT action,target,allowed,reason FROM action_log "
            "WHERE action=? ORDER BY id DESC LIMIT 1",
            (f"tentacle:{PassiveProbe.name}",),
        ).fetchone()
        self.assertIsNotNone(denied)
        self.assertEqual(denied["allowed"], 0)
        self.assertEqual(denied["target"], "passive-out.example")

    def test_out_of_scope_label_blocks_operator_selected_probe(self):
        asset_id = self.engine.get_or_create_asset_id("out.example")
        scope.set_scope(self.engine.db, asset_id, scope.OUT_OF_SCOPE)
        self.engine.db.commit()
        self.assertFalse(self.engine.run_step({
            "tentacle": ActiveProbe.name, "target": "out.example"
        }))
        self.assertFalse(ActiveProbe.called)
        self.assertEqual(
            self.engine.db.execute(
                "SELECT allowed FROM action_log ORDER BY id DESC LIMIT 1"
            ).fetchone()["allowed"],
            0,
        )


class LegacyOrganizationSchemaTests(unittest.TestCase):
    def test_migration_adds_created_to_legacy_organization_table(self):
        fd, path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        try:
            legacy = sqlite3.connect(path)
            legacy.execute("""
                CREATE TABLE organization (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE
                )
            """)
            legacy.execute("INSERT INTO organization(name) VALUES('legacy-org')")
            legacy.commit()
            legacy.close()

            connection = db.connect(path)
            try:
                row = connection.execute(
                    "SELECT id,name,created FROM organization WHERE name='legacy-org'"
                ).fetchone()
                self.assertIsNotNone(row["created"])
                connection.execute("INSERT INTO organization(name) VALUES('new-org')")
                connection.commit()
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM organization"
                    ).fetchone()[0],
                    2,
                )
            finally:
                connection.close()
        finally:
            for suffix in ("", "-wal", "-shm", ".pre-v2.bak"):
                try:
                    os.unlink(path + suffix)
                except FileNotFoundError:
                    pass


class LegacyDatabaseMigrationTests(unittest.TestCase):
    def test_legacy_unique_observation_and_finding_rows_are_preserved(self):
        fd, path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        try:
            legacy = sqlite3.connect(path)
            legacy.executescript("""
                CREATE TABLE asset (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    org_id INTEGER, kind TEXT NOT NULL, value TEXT NOT NULL,
                    scope TEXT, UNIQUE(org_id,kind,value)
                );
                CREATE TABLE observation (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    asset_id INTEGER NOT NULL, source TEXT NOT NULL,
                    key TEXT NOT NULL, value TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(asset_id,source,key)
                );
                CREATE TABLE finding (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    asset_id INTEGER NOT NULL, type TEXT NOT NULL,
                    description TEXT, confidence REAL, evidence TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                INSERT INTO asset(org_id,kind,value,scope)
                    VALUES(1,'domain','legacy.example','candidate');
                INSERT INTO observation(asset_id,source,key,value)
                    VALUES(1,'dns','A','192.0.2.1');
                INSERT INTO finding(asset_id,type,description,confidence,evidence)
                    VALUES(1,'legacy_check','legacy finding',0.7,'source output');
            """)
            legacy.commit()
            legacy.close()

            conn = db.connect(path)
            backup_path = path + ".pre-v2.bak"
            self.assertTrue(os.path.exists(backup_path))
            backup = sqlite3.connect(backup_path)
            try:
                self.assertEqual(
                    backup.execute("SELECT value FROM observation WHERE id=1").fetchone()[0],
                    "192.0.2.1",
                )
            finally:
                backup.close()
            old = conn.execute(
                "SELECT id,value FROM observation WHERE asset_id=1"
            ).fetchone()
            self.assertEqual(old["value"], "192.0.2.1")
            self.assertEqual(
                conn.execute("SELECT text FROM finding WHERE id=1").fetchone()["text"],
                "legacy finding",
            )
            self.assertTrue(db.insert_observation(conn, 1, "dns", "A", "192.0.2.2"))
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM observation WHERE asset_id=1 AND source='dns' AND key='A'"
                ).fetchone()[0],
                2,
            )
            self.assertEqual(
                conn.execute("SELECT scope FROM asset WHERE id=1").fetchone()["scope"],
                "CANDIDATE",
            )
            conn.close()
        finally:
            for suffix in ("", "-wal", "-shm", ".pre-v2.bak"):
                try:
                    os.unlink(path + suffix)
                except FileNotFoundError:
                    pass

    def test_legacy_organization_without_created_column_is_rebuilt(self):
        fd, path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        try:
            legacy = sqlite3.connect(path)
            legacy.executescript("""
                CREATE TABLE organization (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE
                );
                INSERT INTO organization(id,name) VALUES(7,'legacy organization');
            """)
            legacy.commit()
            legacy.close()

            conn = db.connect(path)
            row = conn.execute(
                "SELECT id,name,created FROM organization WHERE id=7"
            ).fetchone()
            self.assertEqual(row["name"], "legacy organization")
            self.assertIsNotNone(row["created"])
            conn.execute("INSERT INTO organization(name) VALUES('new organization')")
            conn.commit()
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM organization").fetchone()[0], 2
            )
            conn.close()
            self.assertTrue(os.path.exists(path + ".pre-v2.bak"))
        finally:
            for suffix in ("", "-wal", "-shm", ".pre-v2.bak"):
                try:
                    os.unlink(path + suffix)
                except FileNotFoundError:
                    pass


if __name__ == "__main__":
    unittest.main()
