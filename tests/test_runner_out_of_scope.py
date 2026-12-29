from __future__ import annotations

import unittest
from unittest.mock import patch

from aegis import db, runner, scope


class RunnerOutOfScopeTests(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        self.conn.execute(
            "INSERT INTO organization(name,created) VALUES(?,?)",
            ("runner-scope-tests", 1.0),
        )
        self.org_id = self.conn.execute(
            "SELECT id FROM organization WHERE name=?", ("runner-scope-tests",)
        ).fetchone()["id"]
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def test_out_of_scope_domain_is_not_passively_collected(self):
        db.insert_asset(self.conn, self.org_id, "domain", "blocked.example", scope.OUT_OF_SCOPE)
        db.insert_asset(self.conn, self.org_id, "domain", "candidate.example", scope.CANDIDATE)
        self.conn.commit()
        with patch.object(
            runner, "_run_source_checks",
            return_value={"obs_new": 0, "assets_new": 0, "source_errors": []},
        ) as collect:
            runner.run_org(self.conn, "runner-scope-tests", enabled_sources=set())
        self.assertEqual(collect.call_count, 1)
        self.assertEqual(collect.call_args.args[2], "candidate.example")

    def test_out_of_scope_ip_is_excluded_from_local_passive_intelligence(self):
        db.insert_asset(self.conn, self.org_id, "ip", "192.0.2.10", scope.OUT_OF_SCOPE)
        db.insert_asset(self.conn, self.org_id, "ip", "192.0.2.11", scope.CANDIDATE)
        self.conn.commit()
        with patch.object(runner.collectors, "local_ip_asn_mappings", return_value=[]) as lookup:
            runner.run_org(
                self.conn, "runner-scope-tests", real_sources=True,
                enabled_sources={"local_ip2asn"},
            )
        lookup.assert_called_once_with(["192.0.2.11"])


if __name__ == "__main__":
    unittest.main()
