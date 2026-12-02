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

        for value in ("www.example.com", "192.0.2.10"):
            asset_id = self.connection.execute(
                "SELECT id FROM asset WHERE value=?", (value,)
            ).fetchone()["id"]
            self.assertEqual(
                scope.require_active(self.connection, asset_id, "test", "active_probe"),
                value,
            )


    def test_aaaa_records_create_ipv6_assets_and_edges(self):
        with patch("aegis.collectors.dns_tentacle.resolve", return_value={
            "values": ["2001:db8::10"]
        }):
            items = __import__("aegis.collectors", fromlist=["dns_records"]).dns_records("example.com")
        aaaa = [item for item in items if item.get("key") == "dns_aaaa"]
        self.assertTrue(any(item.get("asset_value") == "2001:db8::10" for item in aaaa))

        asset_id, _ = runner._insert_asset(
            self.connection, 1, "domain", "example.com", scope=scope.CANDIDATE
        )
        with patch("aegis.runner.cached_dns", return_value={"values": []}), \
             patch("aegis.runner.email_tentacle.check", return_value={}), \
             patch("aegis.runner.ti.query_domain", return_value=None), \
             patch("aegis.runner.passive_dns.lookup", return_value=[]):
            runner._run_source_checks(
                self.connection, asset_id, "example.com",
                None, lambda _conn, _asset: aaaa, None, None, None, None, None,
                False, False, None, enabled_sources={"dns"},
            )
        ip = self.connection.execute(
            "SELECT id,kind,value FROM asset WHERE value='2001:db8::10'"
        ).fetchone()
        self.assertIsNotNone(ip)
        self.assertEqual((ip["kind"], ip["value"]), ("ip", "2001:db8::10"))
        self.assertIsNotNone(self.connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel='resolves_to'",
            (asset_id, ip["id"]),
        ).fetchone())


    def test_dns_brute_is_only_run_when_explicitly_selected(self):
        runner._dns_cache.clear()
        runner._email_cache.clear()
        with patch("aegis.runner.wordlist.WORDS", ["www"]), \
             patch("aegis.runner.dns.resolve", return_value={"values": ["192.0.2.44"]}) as resolve:
            passive = runner.run_org(
                self.connection, "Pipeline test", allow_active=False,
                enabled_sources={"dns_brute"}
            )
            self.assertEqual(resolve.call_count, 0)
            active = runner.probe_org(
                self.connection, "Pipeline test", brute=True,
                enabled_sources={"dns_brute"}
            )
        self.assertEqual(resolve.call_count, 1)
        self.assertGreaterEqual(active["assets_new"], 1)
        discovered = self.connection.execute(
            "SELECT id FROM asset WHERE kind='domain' AND value='www.example.com'"
        ).fetchone()
        self.assertIsNotNone(discovered)
        self.assertIsNotNone(self.connection.execute(
            "SELECT 1 FROM edge WHERE rel='has_subdomain'"
        ).fetchone())


if __name__ == "__main__":
    unittest.main()
