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

    def test_passive_tentacle_is_blocked_for_out_of_scope_asset(self):
        from aegis import scope

        class PassiveTentacle(BaseTentacle):
            name = "passive_out_of_scope"
            called = False

            def run(self, target):
                type(self).called = True
                return {"passive_key": "must not run"}

        self.engine.register_tentacle(PassiveTentacle.name, PassiveTentacle)
        asset_id = self.engine.get_or_create_asset_id("blocked.example")
        scope.set_scope(
            self.engine.db, asset_id, scope.OUT_OF_SCOPE,
            ai_decision="passive_scope_test", method="test",
        )
        self.engine.db.commit()
        PassiveTentacle.called = False

        self.assertFalse(self.engine.run_step({
            "tentacle": PassiveTentacle.name,
            "target": "blocked.example",
        }))
        self.assertFalse(PassiveTentacle.called)
        self.assertEqual(
            self.engine.db.execute(
                "SELECT COUNT(*) FROM observation WHERE asset_id=?",
                (asset_id,),
            ).fetchone()[0],
            0,
        )
        denied = self.engine.db.execute(
            "SELECT action,allowed,reason FROM action_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(denied["action"], f"tentacle:{PassiveTentacle.name}")
        self.assertEqual(denied["allowed"], 0)
        self.assertIn("passive collection denied", denied["reason"])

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

    def test_tentacle_evidence_metadata_updates_asset_confidence(self):
        class ClassifiedTentacle(BaseTentacle):
            name = "classified_confidence"
            evidence_class = "dns_resolution"
            evidence_confidence = 0.75
            attribution_confidence = 0.3

            def run(self, target):
                return {"a_records": ["192.0.2.20"]}

        self.engine.register_tentacle(
            ClassifiedTentacle.name, ClassifiedTentacle
        )
        self.assertTrue(self.engine.run_step({
            "tentacle": ClassifiedTentacle.name,
            "target": "classified.example",
        }))
        row = self.engine.db.execute(
            """SELECT a.existence_conf,a.attribution_conf,o.evidence_class,
                      o.confidence,o.attribution_confidence
               FROM asset a JOIN observation o ON o.asset_id=a.id
               WHERE a.value='classified.example'"""
        ).fetchone()
        self.assertEqual(row["evidence_class"], "dns_resolution")
        self.assertEqual(row["confidence"], 0.75)
        self.assertEqual(row["attribution_confidence"], 0.3)
        self.assertEqual(row["existence_conf"], 0.75)
        self.assertEqual(row["attribution_conf"], 0.3)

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
        )
        stored = self.engine.db.execute(
            "SELECT obs_ids FROM finding WHERE id=?", (finding_id,)
        ).fetchone()["obs_ids"]
        self.assertEqual(json.loads(stored), [first_observation])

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
