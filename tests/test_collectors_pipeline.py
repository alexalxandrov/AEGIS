from __future__ import annotations

import unittest
from unittest.mock import patch

from aegis import db, runner, scope


class PassiveCollectorPipelineTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")
        self.connection.execute(
            "INSERT INTO organization(name,created) VALUES('Pipeline test',1)"
        )
        self.connection.execute(
            "INSERT INTO seed(org_id,kind,value,verified,created) VALUES(1,'domain','example.com',0,1)"
        )
        self.connection.commit()

    def tearDown(self):
        self.connection.close()

    def test_real_source_path_builds_graph_and_is_idempotent(self):
        def ct_names(domain):
            if domain == "example.com":
                return [{
                    "key": "ct_certificates",
                    "value": [{"id": 1, "issuer_name": "Test CA"}],
                    "asset_value": "www.example.com",
                }]
            return []

        def dns_records(domain):
            return [
                {"key": "dns_mx", "value": ["10 mail.example.com"]},
                {"key": "dns_txt", "value": ['"v=spf1 -all"']},
            ]

        def registration(domain):
            return [{
                "key": "rdap",
                "value": {
                    "registered": "2020-01-01T00:00:00Z",
                    "status": ["active"],
                    "ns": ["ns1.example.net"],
                },
            }]

        def ip_intel(ip):
            return [
                {"key": "bgp", "value": {"prefix": "192.0.2.0/24", "asns": []}},
                {"key": "internetdb", "value": {"ports": [443], "vulns": []}},
            ]

        with patch("aegis.collectors.certificate_names", side_effect=ct_names), \
             patch("aegis.collectors.dns_records", side_effect=dns_records), \
             patch("aegis.collectors.domain_registration", side_effect=registration), \
             patch("aegis.collectors.ip_intelligence", side_effect=ip_intel), \
             patch("aegis.runner.cached_dns", return_value={"values": ["192.0.2.10"]}), \
             patch("aegis.runner.email_tentacle.check", return_value={
                 "spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject", "dkim": []
             }), \
             patch("aegis.runner.ti.query_domain", return_value=None), \
             patch("aegis.runner.passive_dns.lookup", return_value=[]):
            first = runner.run_org(
                self.connection, "Pipeline test", real_sources=True, wb=False, limit=50
            )
            second = runner.run_org(
                self.connection, "Pipeline test", real_sources=True, wb=False, limit=50
            )
            third = runner.run_org(
                self.connection, "Pipeline test", real_sources=True, wb=False, limit=50
            )

        self.assertGreater(first["assets_new"], 0)
        self.assertEqual(third["assets_new"], 0)
        self.assertEqual(third["obs_new"], 0)

        assets = {
            (row["kind"], row["value"]): row["scope"]
            for row in self.connection.execute("SELECT kind,value,scope FROM asset")
        }
        self.assertEqual(assets[("domain", "example.com")], scope.CANDIDATE)
        self.assertEqual(assets[("domain", "www.example.com")], scope.CANDIDATE)
        self.assertEqual(assets[("ip", "192.0.2.10")], scope.THIRD_PARTY)

        edge_types = {
            row["rel"] for row in self.connection.execute("SELECT rel FROM edge")
        }
        self.assertIn("certificate_name", edge_types)
        self.assertIn("resolves_to", edge_types)

        sources = {
            row["source"] for row in self.connection.execute(
                "SELECT DISTINCT source FROM observation"
            )
        }
        self.assertTrue({"ct", "rdap", "dns_A", "dns", "email", "intel"}.issubset(sources))

        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(
                self.connection,
                self.connection.execute(
                    "SELECT id FROM asset WHERE value='www.example.com'"
                ).fetchone()["id"],
                "test",
                "active_probe",
            )
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(
                self.connection,
                self.connection.execute(
                    "SELECT id FROM asset WHERE value='192.0.2.10'"
                ).fetchone()["id"],
                "test",
                "active_probe",
            )


if __name__ == "__main__":
    unittest.main()
