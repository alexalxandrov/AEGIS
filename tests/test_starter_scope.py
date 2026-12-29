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
    def test_starter_uses_shared_durable_profile_and_scope_mode(self):
        old_data_dir, old_db_path = starter.config.DATA_DIR, starter.config.DB_PATH
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-starter-test-") as tmp:
                with patch.dict(os.environ, {"AEGIS_DATA": tmp}):
                    with patch("starter.jobs.execute_run") as execute_run:
                        with contextlib.redirect_stdout(io.StringIO()):
                            targets = ["127.0.0.1", "1.1.1.1", "8.8.8.8"]
                            passive = starter.main(targets, active=False, no_llm=True)

                        self.assertEqual(passive["mode"], "passive")
                        self.assertEqual(passive["sources"], starter.jobs.default_sources("passive"))
                        self.assertNotIn("http_tls", passive["sources"])
                        self.assertNotIn("network_scan", passive["sources"])
                        self.assertEqual(execute_run.call_args.args, (passive["scan_run_id"],))

                        connection = db.connect(os.path.join(tmp, "aegis.db"))
                        try:
                            candidate_rows = {
                                row["value"]: row["scope"]
                                for row in connection.execute("SELECT value,scope FROM asset")
                            }
                            self.assertEqual(candidate_rows, {target: scope.CANDIDATE for target in targets})
                            passive_record = starter.jobs.get_run(connection, passive["scan_run_id"])
                            self.assertEqual(passive_record["mode"], "passive")
                            self.assertEqual(passive_record["sources"], starter.jobs.default_sources("passive"))
                            for target in targets:
                                asset = connection.execute(
                                    "SELECT id FROM asset WHERE value=?", (target,)
                                ).fetchone()
                                scope.set_scope(
                                    connection, asset["id"], scope.VERIFIED,
                                    ai_decision="starter_scope_test", method="test",
                                )
                            connection.commit()
                        finally:
                            connection.close()

                        execute_run.reset_mock()
                        with contextlib.redirect_stdout(io.StringIO()):
                            active = starter.main(targets, active=True, no_llm=True)
                        self.assertEqual(active["mode"], "active")
                        self.assertEqual(active["sources"], starter.jobs.default_sources("active"))
                        self.assertIn("http_tls", active["sources"])
                        self.assertIn("network_scan", active["sources"])
                        self.assertEqual(execute_run.call_args.args, (active["scan_run_id"],))

                        connection = db.connect(os.path.join(tmp, "aegis.db"))
                        try:
                            active_record = starter.jobs.get_run(connection, active["scan_run_id"])
                            self.assertEqual(active_record["mode"], "active")
                            self.assertEqual(active_record["sources"], starter.jobs.default_sources("active"))
                            verified_rows = {
                                row["value"]: row["scope"]
                                for row in connection.execute("SELECT value,scope FROM asset")
                            }
                            self.assertTrue(all(verified_rows[target] == scope.VERIFIED for target in targets))
                        finally:
                            connection.close()
                        self.assertEqual(execute_run.call_count, 1)
        finally:
            starter.config.DATA_DIR = old_data_dir
            starter.config.DB_PATH = old_db_path


if __name__ == "__main__":
    unittest.main()
