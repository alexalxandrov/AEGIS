from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from aegis import collectors, db, runner, scope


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

        with patch("aegis.collectors.certificate_names", side_effect=ct_names), \
             patch("aegis.collectors.dns_records", side_effect=dns_records), \
             patch("aegis.runner.cached_dns", return_value={"values": ["192.0.2.10"]}), \
             patch("aegis.runner._dns_cache_info", return_value={
                 "cache_hit": False, "cache_age_seconds": 0.0,
                 "observed_at": 100.0,
             }), \
             patch("aegis.runner.email_tentacle.check", return_value={
                 "spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject", "dkim": []
             }), \
             patch("aegis.runner.ti.query_domain", return_value=None), \
             patch("aegis.runner.passive_dns.lookup", return_value=[]):
            legacy_sources = {"crt.sh", "dns", "email_policy"}
            first = runner.run_org(
                self.connection, "Pipeline test", real_sources=True, wb=False,
                limit=50, enabled_sources=legacy_sources,
            )
            second = runner.run_org(
                self.connection, "Pipeline test", real_sources=True, wb=False,
                limit=50, enabled_sources=legacy_sources,
            )
            third = runner.run_org(
                self.connection, "Pipeline test", real_sources=True, wb=False,
                limit=50, enabled_sources=legacy_sources,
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

        ct_edge = self.connection.execute(
            """SELECT obs_ids FROM edge
               WHERE rel='certificate_name' LIMIT 1"""
        ).fetchone()
        self.assertIsNotNone(ct_edge)
        ct_evidence_ids = json.loads(ct_edge["obs_ids"] or "[]")
        self.assertTrue(ct_evidence_ids)
        self.assertEqual(
            self.connection.execute(
                "SELECT source FROM observation WHERE id=?",
                (ct_evidence_ids[0],),
            ).fetchone()["source"],
            "ct",
        )

        dns_edge = self.connection.execute(
            """SELECT obs_ids FROM edge
               WHERE rel='resolves_to' LIMIT 1"""
        ).fetchone()
        self.assertIsNotNone(dns_edge)
        dns_evidence_ids = json.loads(dns_edge["obs_ids"] or "[]")
        self.assertTrue(dns_evidence_ids)
        self.assertEqual(
            self.connection.execute(
                "SELECT source FROM observation WHERE id=?",
                (dns_evidence_ids[0],),
            ).fetchone()["source"],
            "dns_A",
        )

        sources = {
            row["source"] for row in self.connection.execute(
                "SELECT DISTINCT source FROM observation"
            )
        }
        self.assertTrue({"ct", "dns_A", "dns", "email"}.issubset(sources))

        for value in ("www.example.com", "192.0.2.10"):
            asset_id = self.connection.execute(
                "SELECT id FROM asset WHERE value=?", (value,)
            ).fetchone()["id"]
            with self.assertRaises(scope.ScopeDenied):
                scope.require_active(self.connection, asset_id, "test", "active_probe")
            scope.set_scope(self.connection, asset_id, scope.VERIFIED)
            self.connection.commit()
            self.assertEqual(
                scope.require_active(self.connection, asset_id, "test", "active_probe"),
                value,
            )


    def test_crawler_stores_only_head_metadata_and_requires_verified_scope(self):
        asset_id, _ = runner._insert_asset(
            self.connection, 1, "domain", "example.com", scope=scope.CANDIDATE
        )
        crawler_payload = {
            "crawler_pages_count": 1,
            "crawler_content_downloaded": False,
            "crawler_page_body_bytes": 0,
            "crawler_mode": "head_only",
            "crawler_page_1_url": "https://example.com/",
            "crawler_page_1_status": 200,
            "crawler_page_1_metadata": {
                "method": "HEAD",
                "status_code": 200,
                "content-type": "text/html",
                "content-length": "1234",
            },
        }
        calls = []

        def fake_crawler(_connection, _asset):
            calls.append(True)
            return crawler_payload

        with patch("aegis.runner.ti.query_domain", return_value=None), patch(
            "aegis.runner.passive_dns.lookup", return_value=[]
        ):
            denied = runner.probe_org(
                self.connection,
                "Pipeline test",
                crawler_fn=fake_crawler,
                enabled_sources={"crawler"},
            )
            self.assertEqual(calls, [])
            self.assertGreaterEqual(denied.get("active_scope_denied", 0), 1)

            scope.set_scope(
                self.connection, asset_id, scope.VERIFIED,
                ai_decision="crawler_test", method="test",
            )
            self.connection.commit()
            result = runner.probe_org(
                self.connection,
                "Pipeline test",
                crawler_fn=fake_crawler,
                enabled_sources={"crawler"},
            )

        self.assertEqual(len(calls), 1)
        self.assertEqual(result["source_errors"], [])
        row = self.connection.execute(
            "SELECT value FROM observation WHERE asset_id=? AND source='crawler' AND key LIKE 'head:%'",
            (asset_id,),
        ).fetchone()
        self.assertIsNotNone(row)
        saved = json.loads(row["value"])
        self.assertEqual(saved["method"], "HEAD")
        self.assertEqual(saved["status"], 200)
        self.assertNotIn("body", saved)
        self.assertNotIn("html", saved)
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM finding WHERE kind='CRAWL_PAGE'"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM evidence").fetchone()[0],
            0,
        )

    def test_collectors_report_ct_failures_instead_of_empty_success(self):
        with patch(
            "aegis.collectors.ct.cached_rows",
            side_effect=TimeoutError("CT endpoint timed out"),
        ):
            ct_result = collectors.certificate_names("example.com")
        self.assertEqual(ct_result, [])
        self.assertEqual(ct_result.source_errors[0]["source"], "crt.sh")
        self.assertEqual(ct_result.source_errors[0]["error"], "TimeoutError")

    def test_dns_record_collector_uses_configured_resolver_list(self):
        resolvers = ("1.1.1.1", "8.8.8.8")
        with patch("aegis.collectors.config.DNS_RESOLVERS", resolvers), patch(
            "aegis.collectors.dns_tentacle.resolve",
            return_value={"values": ["192.0.2.20"], "ttl": 45, "errors": {}},
        ) as resolve:
            records = collectors.dns_records("example.com")
        self.assertEqual(resolve.call_args_list[0].args, ("example.com", "A", resolvers))
        a_records = [item for item in records if item["key"] == "dns_a"]
        self.assertTrue(a_records)
        self.assertTrue(all(item["ttl"] == 45 for item in a_records))

    def test_dns_records_distinguishes_no_answer_from_transport_failure(self):
        with patch("aegis.collectors.dns_tentacle.resolve", return_value={
            "values": [], "errors": {"system": "no_answer"}
        }):
            no_answer = collectors.dns_records("example.com")
        self.assertEqual(no_answer.source_errors, [])

        with patch("aegis.collectors.dns_tentacle.resolve", return_value={
            "values": [], "errors": {"system": "timeout"}
        }):
            timeout = collectors.dns_records("example.com")
        self.assertTrue(timeout.source_errors)
        self.assertTrue(all(item["source"] == "dns" for item in timeout.source_errors))

    def test_runner_aggregates_partial_source_errors_without_aborting(self):
        asset_id, _ = runner._insert_asset(
            self.connection, 1, "domain", "example.com", scope=scope.CANDIDATE
        )
        partial_ct = collectors.CollectorItems(
            [{"key": "ct_certificates", "value": [{"id": 1}], "asset_value": "www.example.com"}],
            [{"source": "crt.sh", "error": "TimeoutError", "message": "another CT page timed out"}],
        )
        with patch("aegis.collectors.certificate_names", return_value=partial_ct) as ct_mock, patch("aegis.runner.ti.query_domain", return_value=None), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            result = runner.run_org(
                self.connection,
                "Pipeline test",
                real_sources=True,
                enabled_sources={"crt.sh"},
            )
        self.assertIn("www.example.com", {
            row["value"] for row in self.connection.execute("SELECT value FROM asset")
        })
        self.assertEqual(result["source_errors"][0]["source"], "crt.sh")
        self.assertEqual(result["source_errors"][0]["error"], "TimeoutError")

    def test_runner_keeps_empty_collector_failures_visible(self):
        empty_failure = collectors.CollectorItems(
            [],
            [{"source": "crt.sh", "error": "HTTPError", "message": "503 service unavailable"}],
        )
        with patch("aegis.collectors.certificate_names", return_value=empty_failure), patch("aegis.runner.ti.query_domain", return_value=None), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            result = runner.run_org(
                self.connection,
                "Pipeline test",
                real_sources=True,
                enabled_sources={"crt.sh"},
            )
        self.assertEqual(len(result["source_errors"]), 1)
        self.assertEqual(result["source_errors"][0]["source"], "crt.sh")
        self.assertEqual(result["source_errors"][0]["error"], "HTTPError")

    def test_government_kev_creates_cve_graph_with_source_observation(self):
        payload = {
            "kev": [{"cve": "CVE-2024-12345", "vendor": "Example"}],
            "advisories": [{
                "source": "NSA", "title": "Public advisory",
                "url": "https://www.nsa.gov/advisories/example",
                "published": "", "summary": "",
            }],
            "source_errors": [],
        }
        response = collectors.CollectorItems([
            {"key": "public_advisories", "value": payload}
        ])
        with patch("aegis.collectors.public_government_advisories", return_value=response) as lookup, patch(
            "aegis.runner.ti.query_domain", return_value=None
        ), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            first = runner.run_org(
                self.connection, "Pipeline test", real_sources=True,
                enabled_sources={"gov_advisories"},
            )
            second = runner.run_org(
                self.connection, "Pipeline test", real_sources=True,
                enabled_sources={"gov_advisories"},
            )

        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(first["source_errors"], [])
        self.assertEqual(second["source_errors"], [])
        cve = self.connection.execute(
            "SELECT id FROM asset WHERE kind='cve_hint' AND value='CVE-2024-12345'"
        ).fetchone()
        self.assertIsNotNone(cve)
        edge = self.connection.execute(
            """SELECT obs_ids FROM edge
               WHERE src=(SELECT id FROM asset WHERE kind='intel_feed')
                 AND dst=? AND rel='cisa_kev_listed'""",
            (cve["id"],),
        ).fetchone()
        self.assertIsNotNone(edge)
        evidence_id = json.loads(edge["obs_ids"])[0]
        evidence = self.connection.execute(
            "SELECT source,key FROM observation WHERE id=?", (evidence_id,)
        ).fetchone()
        self.assertEqual((evidence["source"], evidence["key"]),
                         ("gov_advisories", "public_advisories"))

    def test_nvd_enrichment_links_cves_to_cpe_and_observation(self):
        cpe = "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
        cpe_asset_id, _ = runner._insert_asset(
            self.connection, 1, "cpe_hint", cpe, scope=scope.THIRD_PARTY
        )
        result_payload = {
            "cpe": cpe,
            "total_results": 1,
            "returned": 1,
            "truncated": False,
            "items": [{"id": "CVE-2024-12345", "cvss_score": 9.8}],
        }
        response = collectors.CollectorItems([
            {"key": "cves", "value": result_payload}
        ])
        with patch("aegis.collectors.cpe_vulnerabilities", return_value=response) as lookup, patch(
            "aegis.runner.ti.query_domain", return_value=None
        ), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            result = runner.run_org(
                self.connection,
                "Pipeline test",
                real_sources=True,
                enabled_sources={"nvd"},
            )

        lookup.assert_called_once_with(cpe)
        self.assertEqual(result["source_errors"], [])
        cve_asset = self.connection.execute(
            "SELECT id,kind,value FROM asset WHERE kind='cve_hint' AND value='CVE-2024-12345'"
        ).fetchone()
        self.assertIsNotNone(cve_asset)
        edge = self.connection.execute(
            "SELECT obs_ids FROM edge WHERE src=? AND dst=? AND rel='nvd_cve_match'",
            (cpe_asset_id, cve_asset["id"]),
        ).fetchone()
        self.assertIsNotNone(edge)
        evidence_id = json.loads(edge["obs_ids"])[0]
        evidence = self.connection.execute(
            "SELECT asset_id,source,key FROM observation WHERE id=?", (evidence_id,)
        ).fetchone()
        self.assertEqual((evidence["asset_id"], evidence["source"], evidence["key"]),
                         (cpe_asset_id, "nvd", "cves"))

    def test_nvd_is_skipped_when_no_cpe_hints_exist(self):
        with patch("aegis.collectors.cpe_vulnerabilities") as lookup, patch(
            "aegis.runner.ti.query_domain", return_value=None
        ), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            result = runner.run_org(
                self.connection,
                "Pipeline test",
                real_sources=True,
                enabled_sources={"nvd"},
            )
        lookup.assert_not_called()
        self.assertEqual(result["source_skipped"], ["nvd"])

    def test_nvd_results_are_cached_for_twenty_four_hours(self):
        cpe = "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
        runner._insert_asset(self.connection, 1, "cpe_hint", cpe, scope=scope.THIRD_PARTY)
        response = collectors.CollectorItems([
            {"key": "cves", "value": {"cpe": cpe, "items": []}}
        ])
        with patch("aegis.collectors.cpe_vulnerabilities", return_value=response) as lookup, patch(
            "aegis.runner.ti.query_domain", return_value=None
        ), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            first = runner.run_org(
                self.connection, "Pipeline test", real_sources=True, enabled_sources={"nvd"}
            )
            second = runner.run_org(
                self.connection, "Pipeline test", real_sources=True, enabled_sources={"nvd"}
            )
        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(first["nvd_checked"], 1)
        self.assertEqual(second["nvd_cached"], 1)

    def test_public_ip_reverse_dns_adds_evidence_linked_hostname(self):
        runner._insert_asset(
            self.connection, 1, "ip", "8.8.8.8", scope=scope.THIRD_PARTY
        )

        def fake_cached_dns(name, record_type, resolvers):
            if record_type == "PTR" and name == "8.8.8.8.in-addr.arpa":
                return {"values": ["dns.google."], "errors": {}}
            return {"values": [], "errors": {}}

        with patch("aegis.runner.cached_dns", side_effect=fake_cached_dns), patch(
            "aegis.collectors.dns_records", return_value=[]
        ), patch("aegis.runner.ti.query_domain", return_value=None), patch(
            "aegis.runner.passive_dns.lookup", return_value=[]
        ):
            result = runner.run_org(
                self.connection,
                "Pipeline test",
                real_sources=True,
                enabled_sources={"dns"},
            )

        hostname = self.connection.execute(
            "SELECT id,scope FROM asset WHERE kind='domain' AND value='dns.google'"
        ).fetchone()
        self.assertIsNotNone(hostname)
        self.assertEqual(hostname["scope"], scope.THIRD_PARTY)
        edge = self.connection.execute(
            """SELECT obs_ids FROM edge
               WHERE src=(SELECT id FROM asset WHERE value='8.8.8.8')
                 AND dst=? AND rel='reverse_resolves_to'""",
            (hostname["id"],),
        ).fetchone()
        self.assertIsNotNone(edge)
        evidence_id = json.loads(edge["obs_ids"])[0]
        evidence = self.connection.execute(
            "SELECT asset_id,source,key,value FROM observation WHERE id=?",
            (evidence_id,),
        ).fetchone()
        source_ip = self.connection.execute(
            "SELECT id FROM asset WHERE value='8.8.8.8'"
        ).fetchone()
        self.assertEqual(evidence["asset_id"], source_ip["id"])
        self.assertEqual((evidence["source"], evidence["key"]), ("dns", "dns_PTR"))
        self.assertEqual(json.loads(evidence["value"]), ["dns.google"])
        self.assertEqual(result["source_errors"], [])

    def test_reverse_dns_skips_private_and_special_purpose_ips(self):
        for ip in ("192.168.1.10", "192.0.2.10", "127.0.0.1"):
            runner._insert_asset(
                self.connection, 1, "ip", ip, scope=scope.THIRD_PARTY
            )
        queried = []

        def fake_cached_dns(name, record_type, resolvers):
            queried.append((name, record_type))
            return {"values": [], "errors": {}}

        with patch("aegis.runner.cached_dns", side_effect=fake_cached_dns), patch(
            "aegis.collectors.dns_records", return_value=[]
        ), patch("aegis.runner.ti.query_domain", return_value=None), patch(
            "aegis.runner.passive_dns.lookup", return_value=[]
        ):
            runner.run_org(
                self.connection,
                "Pipeline test",
                real_sources=True,
                enabled_sources={"dns"},
            )
        self.assertFalse(any(record_type == "PTR" for _, record_type in queried))

    def test_aaaa_records_create_ipv6_assets_and_edges(self):
        with patch("aegis.collectors.dns_tentacle.resolve", return_value={
            "values": ["2001:db8::10"], "ttl": 75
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
        evidence = self.connection.execute(
            """SELECT ttl FROM observation
               WHERE asset_id=? AND source='dns_AAAA' AND key='2001:db8::10'""",
            (asset_id,),
        ).fetchone()
        self.assertIsNotNone(evidence)
        self.assertEqual(evidence["ttl"], 75)


    def test_primary_dns_rrset_observation_ttl_and_cache_hit_freshness(self):
        asset_id, _ = runner._insert_asset(
            self.connection, 1, "domain", "ttl-primary.example",
            scope=scope.CANDIDATE,
        )
        resolver_results = {
            "A": {
                "values": ["192.0.2.30"],
                "ttl": 75,
                "agree": True,
                "per_resolver": {
                    "192.0.2.53": ["192.0.2.30"],
                    "192.0.2.54": ["192.0.2.30"],
                },
                "errors": {},
            },
            "AAAA": {
                "values": ["2001:db8::30"],
                "ttl": 45,
                "agree": True,
                "per_resolver": {
                    "192.0.2.53": ["2001:db8::30"],
                    "192.0.2.54": ["2001:db8::30"],
                },
                "errors": {},
            },
        }

        def cached_result(_name, record_type, _resolvers):
            return resolver_results[record_type]

        fresh_info = {
            "cache_hit": False, "cache_age_seconds": 0.0, "observed_at": 100.0,
        }
        with patch("aegis.runner.config.DNS_RESOLVERS", ("192.0.2.53", "192.0.2.54")), patch(
            "aegis.runner.cached_dns", side_effect=cached_result
        ), patch(
            "aegis.runner._dns_cache_info",
            side_effect=[fresh_info, fresh_info],
        ):
            runner._run_source_checks(
                self.connection, asset_id, "ttl-primary.example",
                None, None, None, None, None, None, None,
                False, False, None, enabled_sources={"dns"},
            )

        rows = self.connection.execute(
            """SELECT source,key,ttl,last_confirmed FROM observation
               WHERE asset_id=? AND source IN ('dns_A','dns_AAAA')
               ORDER BY source,key""",
            (asset_id,),
        ).fetchall()
        self.assertEqual(
            {(row["source"], row["key"], row["ttl"]) for row in rows},
            {
                ("dns_A", "192.0.2.30", 75.0),
                ("dns_AAAA", "2001:db8::30", 45.0),
            },
        )
        self.connection.execute(
            """UPDATE observation SET last_confirmed=1000
               WHERE asset_id=? AND source IN ('dns_A','dns_AAAA')""",
            (asset_id,),
        )
        self.connection.commit()

        cached_info = {
            "cache_hit": True, "cache_age_seconds": 30.0, "observed_at": 100.0,
        }
        with patch("aegis.runner.config.DNS_RESOLVERS", ("192.0.2.53", "192.0.2.54")), patch(
            "aegis.runner.cached_dns", side_effect=cached_result
        ), patch(
            "aegis.runner._dns_cache_info",
            side_effect=[cached_info, cached_info],
        ):
            runner._run_source_checks(
                self.connection, asset_id, "ttl-primary.example",
                None, None, None, None, None, None, None,
                False, False, None, enabled_sources={"dns"},
            )

        after = self.connection.execute(
            """SELECT source,key,ttl,last_confirmed FROM observation
               WHERE asset_id=? AND source IN ('dns_A','dns_AAAA')
               ORDER BY source,key""",
            (asset_id,),
        ).fetchall()
        self.assertEqual(
            {(row["source"], row["key"], row["ttl"]) for row in after},
            {
                ("dns_A", "192.0.2.30", 75.0),
                ("dns_AAAA", "2001:db8::30", 45.0),
            },
        )
        self.assertTrue(all(float(row["last_confirmed"]) == 1000.0 for row in after))

    def test_email_policy_execution_records_only_the_domain_asset_scope(self):
        selected_asset, _ = runner._insert_asset(
            self.connection, 1, "domain", "email-ledger.example",
            scope=scope.CANDIDATE,
        )
        other_asset, _ = runner._insert_asset(
            self.connection, 1, "domain", "other-email.example",
            scope=scope.CANDIDATE,
        )
        self.connection.commit()

        result = runner.run_org(
            self.connection,
            "Pipeline test",
            email_fn=lambda name: {
                "spf": "v=spf1 -all",
                "dmarc": {"status": "missing"},
                "_ttls": {"spf": 120, "dmarc": None},
                "_evaluations": {
                    "spf": {
                        "coverage_complete": True,
                        "outcome": "negative",
                        "policy_present": True,
                        "negative_proof": "spf_policy_present_consensus",
                    },
                    "dmarc": {
                        "coverage_complete": True,
                        "outcome": "positive",
                        "policy_present": False,
                        "negative_proof": None,
                    },
                },
            },
            enabled_sources={"email_policy"},
            asset_ids=[selected_asset],
        )
        self.assertEqual(
            result["source_asset_ids"]["email_policy"],
            [selected_asset],
        )
        self.assertNotIn(other_asset, result["source_asset_ids"]["email_policy"])
        policy_results = result["source_asset_results"]["domain_email_policy"][
            str(selected_asset)
        ]
        self.assertEqual(
            {key: value["outcome"] for key, value in policy_results.items()},
            {"spf": "negative", "dmarc": "positive"},
        )
        rows = self.connection.execute(
            """SELECT asset_id,source,key FROM observation
               WHERE source='email' ORDER BY key"""
        ).fetchall()
        self.assertEqual(
            {(row["asset_id"], row["source"], row["key"]) for row in rows},
            {
                (selected_asset, "email", "spf"),
                (selected_asset, "email", "dmarc"),
            },
        )
        ttl_rows = {
            row["key"]: row["ttl"]
            for row in self.connection.execute(
                "SELECT key,ttl FROM observation WHERE source='email'"
            )
        }
        self.assertEqual(ttl_rows, {"spf": 120.0, "dmarc": None})

    def test_dns_cache_provenance_is_isolated_per_worker_thread(self):
        from threading import Thread

        runner._dns_cache.clear()
        runner._dns_cache_metadata.clear()
        resolvers = ("192.0.2.53",)
        answer = {"values": ["192.0.2.10"], "errors": {}}
        with patch("aegis.runner.dns.resolve", return_value=answer) as resolve:
            original = runner.cached_dns("thread.example", "A", resolvers)
            main_info = runner._dns_cache_info("thread.example", "A", resolvers)
            results = []

            def cached_worker():
                cached = runner.cached_dns("thread.example", "A", resolvers)
                results.append((
                    cached is original,
                    runner._dns_cache_info("thread.example", "A", resolvers),
                ))

            worker = Thread(target=cached_worker)
            worker.start()
            worker.join(timeout=5)

        self.assertFalse(worker.is_alive())
        self.assertEqual(resolve.call_count, 1)
        self.assertTrue(results[0][0])
        self.assertTrue(results[0][1]["cache_hit"])
        self.assertFalse(main_info["cache_hit"])
        self.assertEqual(main_info["observed_at"], runner._dns_cache_info(
            "thread.example", "A", resolvers
        )["observed_at"])

    def test_dns_a_result_is_classified_per_asset_with_cache_provenance(self):
        resolvers = ("192.0.2.53", "192.0.2.54")
        negative_result = {
            "agree": True,
            "values": [],
            "per_resolver": {
                resolver: [] for resolver in resolvers
            },
            "errors": {
                resolver: "nxdomain" for resolver in resolvers
            },
        }
        runner._dns_cache.clear()
        runner._dns_cache_metadata.clear()
        with patch("aegis.runner.config.DNS_RESOLVERS", resolvers), patch(
            "aegis.runner.cached_dns", return_value=negative_result
        ), patch(
            "aegis.runner._dns_cache_info",
            return_value={
                "cache_hit": False,
                "cache_age_seconds": 0.0,
                "observed_at": 100.0,
            },
        ), patch("aegis.runner.email_tentacle.check", return_value={}), patch(
            "aegis.runner.ti.query_domain", return_value=None
        ), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            stats = runner.run_org(
                self.connection,
                "Pipeline test",
                allow_active=False,
                enabled_sources={"dns"},
            )
        seed = self.connection.execute(
            "SELECT id FROM asset WHERE org_id=1 AND kind='domain' AND value='example.com'"
        ).fetchone()
        self.assertIsNotNone(seed)
        asset_id = int(seed["id"])
        self.assertEqual(
            stats["source_asset_ids"]["dns_A_authority"],
            [asset_id],
        )
        result = stats["source_asset_results"]["domain_dns_A_rrset"][str(asset_id)]
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["outcome"], "negative")
        self.assertEqual(result["negative_proof"], "nxdomain_consensus")
        self.assertFalse(result["cache_hit"])
        self.assertEqual(result["observed_at"], 100.0)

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
            seed_asset = self.connection.execute(
                "SELECT id FROM asset WHERE org_id=1 AND kind='domain' AND value='example.com'"
            ).fetchone()
            scope.set_scope(self.connection, seed_asset["id"], scope.VERIFIED)
            self.connection.commit()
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
