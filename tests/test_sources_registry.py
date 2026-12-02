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
        passive_count = sum(1 for item in sources.REGISTRY if item["mode"] == "passive")
        self.assertEqual(check.call_count, passive_count)
        self.assertTrue(all(row["available"] == 1 for row in rows if row["mode"] == "passive"))
        active_rows = [row for row in rows if row["mode"] == "active"]
        self.assertTrue(all(row["available"] == 0 for row in active_rows))
        self.assertTrue(
            self.connection.execute("SELECT COUNT(*) FROM source_health").fetchone()[0]
            >= passive_count
        )

    def test_active_sources_are_never_health_probed(self):
        active = next(row for row in sources.REGISTRY if row["mode"] == "active")
        ok, message = sources.check_source(active)
        self.assertFalse(ok)
        self.assertIn("not target-probed", message)


if __name__ == "__main__":
    unittest.main()
