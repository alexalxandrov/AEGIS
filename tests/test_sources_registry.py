from __future__ import annotations

import unittest
from unittest.mock import patch

from aegis import db, sources


class SourceRegistryHealthTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")

    def tearDown(self):
        self.connection.close()

    def test_metadata_refresh_preserves_health_and_does_not_network(self):
        sources.ensure_registry(self.connection)
        self.connection.execute(
            "UPDATE source_registry SET available=1,last_ok=123.0,last_error=NULL WHERE name='RDAP'"
        )
        self.connection.commit()
        with patch("aegis.sources.check_source", side_effect=AssertionError("network check called")):
            rows = sources.refresh(self.connection, network=False)
        rdap = next(row for row in rows if row["name"] == "RDAP")
        self.assertEqual(rdap["available"], 1)
        self.assertEqual(rdap["last_ok"], 123.0)

    def test_network_refresh_checks_only_registry_sources(self):
        with patch("aegis.sources.check_source", return_value=(True, "mock ok")) as check:
            rows = sources.refresh(self.connection, network=True)
        self.assertEqual(check.call_count, len(sources.REGISTRY))
        self.assertTrue(all(row["available"] == 1 for row in rows))
        self.assertTrue(
            self.connection.execute("SELECT COUNT(*) FROM source_health").fetchone()[0]
            >= len(sources.REGISTRY)
        )

    def test_active_source_checks_only_local_dependencies(self):
        active_rows = [row for row in sources.REGISTRY if row["mode"] == "active"]
        with patch(
            "aegis.sources._http_check",
            side_effect=AssertionError("active source attempted an HTTP health probe"),
        ), patch(
            "aegis.sources.urllib.request.urlopen",
            side_effect=AssertionError("active source attempted a target request"),
        ):
            results = [sources.check_source(row) for row in active_rows]
        self.assertEqual(len(results), len(active_rows))
        for ok, message in results:
            self.assertTrue(message)
            self.assertNotIn("target-probed", message)


if __name__ == "__main__":
    unittest.main()
