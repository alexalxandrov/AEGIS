from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch

from aegis import db, scope
from aegis.engine import AEGISEngine
from aegis.tentacles.base import BaseTentacle
import starter


class FakePassive(BaseTentacle):
    name = "starter_test_passive"
    mode = "passive"

    def run(self, target):
        return {"self_test": target}


class FakeActive(BaseTentacle):
    name = "starter_test_active"
    mode = "active"
    requires_scope = True
    called_targets: list[str] = []

    def run(self, target):
        type(self).called_targets.append(target)
        return {"active_self_test": target}


class StarterDoctorTests(unittest.TestCase):
    def test_doctor_runs_without_importing_or_calling_ai(self):
        with tempfile.TemporaryDirectory(prefix="aegis-doctor-test-") as tmp, \
             patch.dict(os.environ, {"AEGIS_DATA": tmp}), \
             patch("starter.sources.check_source", return_value=(True, "fixture ok")), \
             patch("starter.AEGISEngine", side_effect=AssertionError("doctor must not run scans")):
            report = starter.doctor(network=True)

        self.assertIn(report["status"], {"ok", "degraded"})
        self.assertIn("database:integrity", {item["name"] for item in report["checks"]})
        self.assertIn("database:schema", {item["name"] for item in report["checks"]})
        self.assertGreater(len(report["sources"]), 0)

    def test_doctor_can_skip_external_network_checks(self):
        with tempfile.TemporaryDirectory(prefix="aegis-doctor-offline-") as tmp, \
             patch.dict(os.environ, {"AEGIS_DATA": tmp}), \
             patch("starter.sources.check_source") as source_check:
            report = starter.doctor(network=False)
        source_check.assert_not_called()
        self.assertEqual(report["status"], "degraded")
        self.assertTrue(any(item["name"] == "sources:network" for item in report["checks"]))


class StarterScopeTests(unittest.TestCase):
    def test_multiple_targets_require_verified_scope_for_active_probes(self):
        old_data_dir, old_db_path = starter.config.DATA_DIR, starter.config.DB_PATH
        FakeActive.called_targets.clear()
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-starter-test-") as tmp:
                with patch.dict(os.environ, {"AEGIS_DATA": tmp}), \
                     patch.object(starter, "PASSIVE_TENTACLES", (FakePassive,)), \
                     patch.object(starter, "ACTIVE_TENTACLES", (FakeActive,)), \
                     patch.object(
                         starter, "AEGISEngine",
                         type(
                             "TestEngine",
                             (AEGISEngine,),
                             {
                                 "__init__": lambda self, *args, **kwargs: (
                                     AEGISEngine.__init__(self, *args, **kwargs),
                                     self.register_tentacle(FakePassive.name, FakePassive),
                                     self.register_tentacle(FakeActive.name, FakeActive),
                                 )[-1]
                             },
                         ),
                     ):
                    targets = ["127.0.0.1", "1.1.1.1", "8.8.8.8"]
                    with contextlib.redirect_stdout(io.StringIO()):
                        passive = starter.main(targets, active=False, no_llm=True)
                    self.assertEqual(FakeActive.called_targets, [])
                    self.assertEqual(passive["active_succeeded"], 0)

                    with contextlib.redirect_stdout(io.StringIO()):
                        candidate_run = starter.main(targets, active=True, no_llm=True)
                    self.assertEqual(FakeActive.called_targets, [])
                    self.assertEqual(candidate_run["active_succeeded"], 0)
                    self.assertEqual(candidate_run["active_denied_or_failed"], 3)

                    connection = db.connect(os.path.join(tmp, "aegis.db"))
                    try:
                        candidate_rows = {
                            row["value"]: row["scope"]
                            for row in connection.execute("SELECT value,scope FROM asset")
                        }
                        self.assertEqual(candidate_rows["127.0.0.1"], scope.CANDIDATE)
                        self.assertEqual(candidate_rows["1.1.1.1"], scope.CANDIDATE)
                        self.assertEqual(candidate_rows["8.8.8.8"], scope.CANDIDATE)
                        self.assertEqual(
                            connection.execute("SELECT COUNT(*) FROM action_log WHERE allowed=0").fetchone()[0],
                            3,
                        )
                        for target in targets:
                            asset = connection.execute(
                                "SELECT id FROM asset WHERE value=?", (target,)
                            ).fetchone()
                            scope.set_scope(connection, asset["id"], scope.VERIFIED)
                        connection.commit()
                    finally:
                        connection.close()

                    with contextlib.redirect_stdout(io.StringIO()):
                        verified_run = starter.main(targets, active=True, no_llm=True)
                    self.assertEqual(FakeActive.called_targets, targets)
                    self.assertEqual(verified_run["active_succeeded"], 3)
                    self.assertEqual(verified_run["active_denied_or_failed"], 0)

                    connection = db.connect(os.path.join(tmp, "aegis.db"))
                    try:
                        verified_rows = {
                            row["value"]: row["scope"]
                            for row in connection.execute("SELECT value,scope FROM asset")
                        }
                        self.assertTrue(all(verified_rows[target] == scope.VERIFIED for target in targets))
                        self.assertEqual(
                            connection.execute("SELECT COUNT(*) FROM action_log WHERE allowed=0").fetchone()[0],
                            3,
                        )
                        self.assertEqual(
                            connection.execute("SELECT COUNT(*) FROM action_log WHERE allowed=1").fetchone()[0],
                            3,
                        )
                    finally:
                        connection.close()
        finally:
            starter.config.DATA_DIR = old_data_dir
            starter.config.DB_PATH = old_db_path


if __name__ == "__main__":
    unittest.main()
