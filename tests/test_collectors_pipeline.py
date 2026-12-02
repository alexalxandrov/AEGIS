from __future__ import annotations

import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from aegis import collectors, db, runner, scope
from aegis.tentacles import pd_tools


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

        def ip_intel(ip, sources=None):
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
            legacy_sources = {"crt.sh", "dns", "email_policy", "rdap", "ripestat", "internetdb"}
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


    def test_collectors_report_ct_and_rdap_failures_instead_of_empty_success(self):
        with patch(
            "aegis.collectors.ct.fetch_json",
            side_effect=TimeoutError("CT endpoint timed out"),
        ):
            ct_result = collectors.certificate_names("example.com")
        self.assertEqual(ct_result, [])
        self.assertEqual(ct_result.source_errors[0]["source"], "crt.sh")
        self.assertEqual(ct_result.source_errors[0]["error"], "TimeoutError")

        with patch(
            "aegis.collectors.ct.fetch_json",
            side_effect=ConnectionError("RDAP unavailable"),
        ):
            rdap_result = collectors.domain_registration("example.com")
        self.assertEqual(rdap_result, [])
        self.assertEqual(rdap_result.source_errors[0]["source"], "rdap")

    def test_ip_intelligence_keeps_partial_success_and_source_errors(self):
        def fetch(url):
            if "stat.ripe.net" in url:
                raise TimeoutError("RIPEstat timed out")
            if "internetdb.shodan.io" in url:
                return {"ports": [443], "cpes": [], "hostnames": [], "tags": [], "vulns": []}
            raise AssertionError(url)

        with patch("aegis.collectors.ct.fetch_json", side_effect=fetch):
            result = collectors.ip_intelligence("192.0.2.10")
        self.assertEqual([item["key"] for item in result], ["internetdb"])
        self.assertEqual(result[0]["value"]["ports"], [443])
        self.assertEqual([item["source"] for item in result.source_errors], ["ripestat"])

    def test_ipinfo_can_be_selected_independently_without_other_ip_sources(self):
        payload = {
            "ip": "8.8.8.8", "hostname": "dns.google",
            "asn": "AS15169", "org": "AS15169 Google LLC",
            "country": "US", "source": "ipinfo_legacy_public",
        }
        with patch(
            "aegis.collectors.ipinfo_tentacle.lookup", return_value=payload
        ) as lookup, patch("aegis.collectors.ct.fetch_json") as fetch:
            result = collectors.ip_intelligence("8.8.8.8", sources={"ipinfo"})

        lookup.assert_called_once_with("8.8.8.8")
        fetch.assert_not_called()
        self.assertEqual([item["key"] for item in result], ["ipinfo"])
        self.assertEqual(result[0]["value"]["asn"], "AS15169")
        self.assertEqual(result.source_errors, [])

    def test_dns_record_collector_uses_configured_resolver_list(self):
        resolvers = ("1.1.1.1", "8.8.8.8")
        with patch("aegis.collectors.config.DNS_RESOLVERS", resolvers), patch(
            "aegis.collectors.dns_tentacle.resolve",
            return_value={"values": ["192.0.2.20"], "errors": {}},
        ) as resolve:
            collectors.dns_records("example.com")
        self.assertEqual(resolve.call_args_list[0].args, ("example.com", "A", resolvers))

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

    def test_ip_intelligence_partial_errors_reach_run_stats(self):
        runner._insert_asset(
            self.connection, 1, "ip", "192.0.2.22", scope=scope.THIRD_PARTY
        )
        partial = collectors.CollectorItems(
            [{"key": "internetdb", "value": {"ports": [443], "vulns": []}}],
            [{"source": "ripestat", "error": "Timeout", "message": "RIPEstat timed out"}],
        )
        with patch("aegis.collectors.ip_intelligence", return_value=partial), patch("aegis.runner.ti.query_domain", return_value=None), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            result = runner.run_org(
                self.connection,
                "Pipeline test",
                real_sources=True,
                enabled_sources={"ripestat", "internetdb"},
            )
        self.assertEqual(result["source_errors"][0]["source"], "ripestat")
        observation = self.connection.execute(
            "SELECT value FROM observation WHERE asset_id=(SELECT id FROM asset WHERE value='192.0.2.22') AND key='internetdb'"
        ).fetchone()
        self.assertIsNotNone(observation)
        self.assertIn("443", observation["value"])

    def test_whois_enrichment_persists_registration_and_nameserver_edge(self):
        registration = {
            "registrar": "Example Registrar",
            "creation_date": "2020-01-01T00:00:00",
            "name_servers": ["NS1.EXAMPLE.NET"],
        }
        response = collectors.CollectorItems([
            {"key": "registration", "value": registration}
        ])
        with patch("aegis.collectors.domain_whois", return_value=response) as lookup, patch(
            "aegis.runner.ti.query_domain", return_value=None
        ), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            first = runner.run_org(
                self.connection, "Pipeline test", real_sources=True,
                enabled_sources={"whois"},
            )
            second = runner.run_org(
                self.connection, "Pipeline test", real_sources=True,
                enabled_sources={"whois"},
            )

        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(first["source_errors"], [])
        self.assertEqual(second["source_errors"], [])
        ns = self.connection.execute(
            "SELECT id,scope FROM asset WHERE kind='domain' AND value='ns1.example.net'"
        ).fetchone()
        self.assertIsNotNone(ns)
        self.assertEqual(ns["scope"], scope.THIRD_PARTY)
        edge = self.connection.execute(
            """SELECT obs_ids FROM edge
               WHERE src=(SELECT id FROM asset WHERE value='example.com')
                 AND dst=? AND rel='registered_nameserver'""",
            (ns["id"],),
        ).fetchone()
        self.assertIsNotNone(edge)
        evidence_id = json.loads(edge["obs_ids"])[0]
        evidence = self.connection.execute(
            "SELECT source,key FROM observation WHERE id=?", (evidence_id,)
        ).fetchone()
        self.assertEqual((evidence["source"], evidence["key"]), ("whois", "registration"))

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

    def test_ip_intelligence_expands_graph_with_observation_provenance(self):
        ip_asset_id, _ = runner._insert_asset(
            self.connection, 1, "ip", "198.51.100.10", scope=scope.THIRD_PARTY
        )
        payloads = [
            {
                "key": "bgp",
                "value": {
                    "prefix": "198.51.100.0/24",
                    "asns": [{"asn": 64501, "holder": "Example Network"}],
                },
            },
            {
                "key": "internetdb",
                "value": {
                    "ports": [443],
                    "hostnames": [
                        "portal.example.net", "https://bad.example.net",
                        "localhost", "127.0.0.1",
                    ],
                    "vulns": ["CVE-2024-12345", "not-a-cve"],
                    "cpes": [
                        "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
                        "https://invalid.example/cpe",
                    ],
                },
            },
        ]
        with patch("aegis.collectors.ip_intelligence", return_value=payloads), patch("aegis.runner.ti.query_domain", return_value=None), patch("aegis.runner.passive_dns.lookup", return_value=[]):
            result = runner.run_org(
                self.connection,
                "Pipeline test",
                real_sources=True,
                enabled_sources={"ripestat", "internetdb"},
            )

        self.assertEqual(result["source_errors"], [])
        assets = {
            (row["kind"], row["value"])
            for row in self.connection.execute("SELECT kind,value FROM asset")
        }
        self.assertIn(("cidr", "198.51.100.0/24"), assets)
        self.assertIn(("asn", "as64501"), assets)
        self.assertIn(("domain", "portal.example.net"), assets)
        self.assertIn(("cve_hint", "CVE-2024-12345"), assets)
        self.assertTrue(any(kind == "cpe_hint" for kind, _ in assets))
        self.assertNotIn(("domain", "bad.example.net"), assets)
        self.assertNotIn(("domain", "localhost"), assets)
        self.assertNotIn(("domain", "127.0.0.1"), assets)

        expected_relations = {
            "announced_prefix", "origin_asn", "observed_hostname",
            "internetdb_vulnerability_hint", "internetdb_cpe_hint",
        }
        edges = self.connection.execute(
            "SELECT rel,obs_ids FROM edge WHERE src=?", (ip_asset_id,)
        ).fetchall()
        self.assertTrue(expected_relations.issubset({row["rel"] for row in edges}))
        for edge in edges:
            if edge["rel"] not in expected_relations:
                continue
            evidence_ids = json.loads(edge["obs_ids"] or "[]")
            self.assertTrue(evidence_ids)
            evidence = self.connection.execute(
                "SELECT asset_id,source FROM observation WHERE id=?", (evidence_ids[0],)
            ).fetchone()
            self.assertEqual(evidence["asset_id"], ip_asset_id)
            self.assertEqual(evidence["source"], "intel")

    def test_amass_runs_passive_and_imports_only_seed_domain_names(self):
        commands = []

        def fake_amass(command, **kwargs):
            commands.append(command)
            output_path = Path(command[command.index("-json") + 1])
            records = [
                {"name": "www.example.com", "sources": ["crtsh"]},
                {"name": "api.example.com", "sources": ["certspotter"]},
                {"name": "evil.example.net", "sources": ["other"]},
                {"name": "http://bad.example.com"},
                {"name": "127.0.0.1"},
            ]
            output_path.write_text(
                "\n".join(json.dumps(record) for record in records),
                encoding="utf-8",
            )
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch("aegis.tentacles.pd_tools.available", return_value=True), patch(
            "aegis.tentacles.pd_tools.subprocess.run", side_effect=fake_amass
        ):
            result = pd_tools.enrich_amass(self.connection, 1, "Pipeline test")

        self.assertEqual(result, {"assets_new": 2, "source_errors": []})
        self.assertEqual(len(commands), 1)
        self.assertIn("--passive", commands[0])
        self.assertIn("-d", commands[0])
        self.assertIn("example.com", commands[0])
        self.assertNotIn("-brute", commands[0])
        self.assertNotIn("-active", commands[0])

        names = {
            row["value"] for row in self.connection.execute(
                "SELECT value FROM asset WHERE kind='domain'"
            )
        }
        self.assertTrue({"example.com", "www.example.com", "api.example.com"}.issubset(names))
        self.assertNotIn("evil.example.net", names)
        self.assertNotIn("bad.example.com", names)
        self.assertNotIn("127.0.0.1", names)

        edges = self.connection.execute(
            "SELECT dst,obs_ids FROM edge WHERE rel='has_subdomain'"
        ).fetchall()
        self.assertEqual(len(edges), 2)
        for edge in edges:
            evidence_id = json.loads(edge["obs_ids"])[0]
            evidence = self.connection.execute(
                "SELECT source FROM observation WHERE id=?", (evidence_id,)
            ).fetchone()
            self.assertEqual(evidence["source"], "amass")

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
