# tests/test_engine.py
import os
import tempfile
import sqlite3
import json
import unittest

from aegis.engine import AEGISEngine
from aegis.tentacles.base import BaseTentacle


class DummyTentacle(BaseTentacle):
    name = "dummy"
    def run(self, target):
        return {"dummy_key": f"processed {target}"}


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.engine = AEGISEngine(self.db_path)
        self.engine.register_tentacle("dummy", DummyTentacle)

    def tearDown(self):
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_run_step(self):
        step = {"tentacle": "dummy", "target": "test.example"}
        self.engine.run_step(step)
        conn = sqlite3.connect(self.db_path)
        cur = conn.execute("SELECT key, value FROM observation")
        rows = cur.fetchall()
        self.assertEqual(len(rows), 1)
        key, value = rows[0]
        self.assertEqual(key, "dummy_key")
        self.assertEqual(value, "processed test.example")

    def test_failed_collector_keeps_target_asset_in_inventory(self):
        class FailingTentacle(BaseTentacle):
            name = "failing"
            def run(self, target):
                raise RuntimeError("controlled collector failure")

        self.engine.register_tentacle("failing", FailingTentacle)
        self.assertFalse(self.engine.run_step({
            "tentacle": "failing", "target": "kept.example"
        }))
        row = self.engine.db.execute(
            "SELECT value FROM asset WHERE value='kept.example'"
        ).fetchone()
        self.assertIsNotNone(row)

    def test_reported_collector_error_is_not_counted_as_success(self):
        class UnavailableTentacle(BaseTentacle):
            name = "unavailable"
            def run(self, target):
                return {"scan_status": "unavailable", "error": "scanner missing"}

        self.engine.register_tentacle("unavailable", UnavailableTentacle)
        self.assertFalse(self.engine.run_step({
            "tentacle": "unavailable", "target": "unavailable.example"
        }))
        row = self.engine.db.execute(
            "SELECT value FROM observation WHERE source='unavailable' AND key='error'"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["value"], "scanner missing")

    def test_legacy_active_flag_requires_verified_scope(self):
        class LegacyActiveTentacle(BaseTentacle):
            name = "legacy_active_flag"
            active = True
            called = False

            def run(self, target):
                type(self).called = True
                return {"legacy_active": True}

        self.engine.register_tentacle(
            LegacyActiveTentacle.name, LegacyActiveTentacle
        )
        LegacyActiveTentacle.called = False
        self.assertFalse(self.engine.run_step({
            "tentacle": LegacyActiveTentacle.name,
            "target": "legacy-active.example",
        }))
        self.assertFalse(LegacyActiveTentacle.called)
        self.assertEqual(
            self.engine.db.execute(
                "SELECT allowed FROM action_log ORDER BY id DESC LIMIT 1"
            ).fetchone()["allowed"],
            0,
        )

        asset_id = self.engine.get_or_create_asset_id("legacy-active.example")
        from aegis import scope
        scope.set_scope(
            self.engine.db, asset_id, scope.VERIFIED,
            ai_decision="legacy_active_test", method="test",
        )
        self.engine.db.commit()
        self.assertTrue(self.engine.run_step({
            "tentacle": LegacyActiveTentacle.name,
            "target": "legacy-active.example",
        }))
        self.assertTrue(LegacyActiveTentacle.called)

    def test_add_finding_keeps_only_observations_from_its_asset(self):
        first_asset = self.engine.get_or_create_asset_id("one.example")
        second_asset = self.engine.get_or_create_asset_id("two.example")
        first_observation = self.engine.db.execute(
            "INSERT INTO observation(asset_id,source,key,value) VALUES(?,?,?,?)",
            (first_asset, "test", "proof", "first"),
        ).lastrowid
        foreign_observation = self.engine.db.execute(
            "INSERT INTO observation(asset_id,source,key,value) VALUES(?,?,?,?)",
            (second_asset, "test", "proof", "second"),
        ).lastrowid
        self.engine.db.commit()

        finding_id = self.engine.add_finding(
            first_asset,
            "TEST",
            "evidence validation",
            json.dumps([first_observation, foreign_observation, 999999, "bad", True, float(first_observation)]),
            confidence=0.8,
        )
        stored = self.engine.db.execute(
            "SELECT obs_ids,identity_key,classification,proof_class,confidence "
            "FROM finding WHERE id=?", (finding_id,)
        ).fetchone()
        self.assertEqual(json.loads(stored["obs_ids"]), [first_observation])
        self.assertTrue(stored["identity_key"])
        self.assertEqual(stored["classification"], "unclassified")
        self.assertEqual(stored["proof_class"], "unclassified")
        self.assertEqual(stored["confidence"], 0.8)

        # Repeated evidence is idempotent and the engine path writes the same
        # append-only audit event stream as findings produced by scan diffs.
        repeated_id = self.engine.add_finding(
            first_asset, "TEST", "evidence validation",
            json.dumps([first_observation]), confidence=0.7,
        )
        self.assertEqual(repeated_id, finding_id)
        events = self.engine.db.execute(
            "SELECT event_type FROM finding_event WHERE finding_id=? ORDER BY id",
            (finding_id,),
        ).fetchall()
        self.assertEqual([row["event_type"] for row in events], ["created"])

        second_observation = self.engine.db.execute(
            "INSERT INTO observation(asset_id,source,key,value) VALUES(?,?,?,?)",
            (first_asset, "test", "proof_update", "new evidence"),
        ).lastrowid
        self.engine.db.commit()
        updated_id = self.engine.add_finding(
            first_asset, "TEST", "evidence validation",
            json.dumps([second_observation]),
        )
        self.assertEqual(updated_id, finding_id)
        updated = self.engine.db.execute(
            "SELECT obs_ids,occurrence_count FROM finding WHERE id=?",
            (finding_id,),
        ).fetchone()
        self.assertEqual(json.loads(updated["obs_ids"]), [second_observation])
        self.assertEqual(updated["occurrence_count"], 1)
        events = self.engine.db.execute(
            "SELECT event_type FROM finding_event WHERE finding_id=? ORDER BY id",
            (finding_id,),
        ).fetchall()
        self.assertEqual(
            [row["event_type"] for row in events],
            ["created", "evidence_updated"],
        )

        self.engine.db.execute(
            "UPDATE finding SET state='resolved' WHERE id=?", (finding_id,)
        )
        third_observation = self.engine.db.execute(
            "INSERT INTO observation(asset_id,source,key,value) VALUES(?,?,?,?)",
            (first_asset, "test", "proof_recurrence", "recurring evidence"),
        ).lastrowid
        self.engine.db.commit()
        reopened_id = self.engine.add_finding(
            first_asset, "TEST", "evidence validation",
            json.dumps([third_observation]),
        )
        self.assertEqual(reopened_id, finding_id)
        reopened = self.engine.db.execute(
            "SELECT state,occurrence_count FROM finding WHERE id=?",
            (finding_id,),
        ).fetchone()
        self.assertEqual(reopened["state"], "open")
        self.assertEqual(reopened["occurrence_count"], 2)

    def test_add_finding_supports_stable_per_instance_identity(self):
        asset_id = self.engine.get_or_create_asset_id("multi-instance.example")
        observation_id = self.engine.db.execute(
            "INSERT INTO observation(asset_id,source,key,value) VALUES(?,?,?,?)",
            (asset_id, "test", "service", "present"),
        ).lastrowid
        self.engine.db.commit()

        first = self.engine.add_finding(
            asset_id, "SERVICE_EXPOSURE", "Service exposure",
            json.dumps([observation_id]), identity={"port": 443, "proto": "tcp"},
        )
        repeated = self.engine.add_finding(
            asset_id, "SERVICE_EXPOSURE", "Service exposure",
            json.dumps([observation_id]), identity={"proto": "tcp", "port": 443},
        )
        second = self.engine.add_finding(
            asset_id, "SERVICE_EXPOSURE", "Service exposure",
            json.dumps([observation_id]), identity={"port": 8443, "proto": "tcp"},
        )
        self.assertEqual(repeated, first)
        self.assertNotEqual(second, first)
        rows = self.engine.db.execute(
            "SELECT id,identity_key FROM finding WHERE asset_id=? AND kind='SERVICE_EXPOSURE' ORDER BY id",
            (asset_id,),
        ).fetchall()
        self.assertEqual([row["id"] for row in rows], [first, second])
        self.assertNotEqual(rows[0]["identity_key"], rows[1]["identity_key"])

    def test_add_finding_requires_verified_same_asset_evidence(self):
        asset_id = self.engine.get_or_create_asset_id("no-evidence.example")
        with self.assertRaisesRegex(ValueError, "at least one valid observation"):
            self.engine.add_finding(asset_id, "TEST", "unbacked finding")
        self.assertEqual(
            self.engine.db.execute(
                "SELECT COUNT(*) FROM finding WHERE asset_id=?", (asset_id,)
            ).fetchone()[0],
            0,
        )

    def test_add_finding_rejects_asset_from_another_organization(self):
        cursor = self.engine.db.execute(
            "INSERT INTO organization(name,created) VALUES('Other organization',1)"
        )
        other_org_id = int(cursor.lastrowid)
        from aegis import store
        foreign_asset, _ = store.upsert_asset(
            self.engine.db, other_org_id, "domain", "foreign-org.example"
        )
        self.engine.db.commit()
        with self.assertRaisesRegex(ValueError, "belong to this engine organization"):
            self.engine.add_finding(foreign_asset, "TEST", "cross-organization");


    def test_default_plan(self):
        # Create a simple plan file
        plan = {"name": "test", "steps": [{"tentacle": "dummy", "target": "example.com"}]}
        plan_fd, plan_path = tempfile.mkstemp(suffix=".json")
        with open(plan_path, "w") as f:
            json.dump(plan, f)
        os.close(plan_fd)
        self.engine.run_plan(plan_path)
        os.unlink(plan_path)
        conn = sqlite3.connect(self.db_path)
        cur = conn.execute("SELECT key, value FROM observation")
        rows = cur.fetchall()
        self.assertEqual(len(rows), 1)
        key, value = rows[0]
        self.assertEqual(key, "dummy_key")
        self.assertEqual(value, "processed example.com")


if __name__ == "__main__":
    unittest.main()
