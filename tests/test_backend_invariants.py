from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from contextlib import ExitStack
from unittest.mock import patch

from aegis import db, diff, graph, jobs, runner, risk_engine, scope, store


class SourceSelectionTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")
        self.connection.execute(
            "INSERT INTO organization(name,created) VALUES('Source selection',1)"
        )
        self.connection.execute(
            "INSERT INTO seed(org_id,kind,value,verified,created) VALUES(1,'domain','example.com',0,1)"
        )
        self.connection.commit()

    def tearDown(self):
        self.connection.close()

    def test_runner_executes_only_the_explicitly_selected_source(self):
        ct_result = [{
            "key": "ct_certificates",
            "value": [{"id": "fixture-cert", "issuer_name": "Test CA"}],
            "asset_value": "www.example.com",
        }]
        with ExitStack() as stack:
            ct_lookup = stack.enter_context(
                patch("aegis.collectors.certificate_names", return_value=ct_result)
            )
            for target, message in (
                ("aegis.collectors.dns_records", "DNS records collector called"),
                ("aegis.runner.cached_dns", "DNS A lookup called"),
                ("aegis.runner.email_tentacle.check", "Email policy called"),
                ("aegis.runner.ti.query_domain", "Threat intel called"),
                ("aegis.runner.passive_dns.lookup", "Passive DNS called"),
            ):
                stack.enter_context(patch(target, side_effect=AssertionError(message)))
            result = runner.run_org(
                self.connection,
                "Source selection",
                real_sources=True,
                enabled_sources={"crt.sh"},
            )

        self.assertEqual(ct_lookup.call_count, 1)
        self.assertGreaterEqual(result["obs_new"], 1)
        observations = self.connection.execute(
            "SELECT source,key FROM observation ORDER BY id"
        ).fetchall()
        self.assertEqual(
            [(row["source"], row["key"]) for row in observations],
            [("ct", "ct_certificates")],
        )
        self.assertIsNotNone(self.connection.execute(
            "SELECT 1 FROM asset WHERE kind='domain' AND value='www.example.com'"
        ).fetchone())

    def test_runner_reports_source_specific_failures(self):
        def fail_ct(_connection, _asset):
            raise RuntimeError("local CT mirror unavailable")

        result = runner.run_org(
            self.connection,
            "Source selection",
            ct_fn=fail_ct,
            enabled_sources={"crt.sh"},
        )
        self.assertEqual(result["source_errors"][0]["source"], "crt.sh")
        self.assertEqual(result["source_errors"][0]["error"], "RuntimeError")

    def test_network_scan_only_runs_in_active_selected_mode(self):
        _, _ = store.upsert_asset(self.connection, 1, "ip", "192.0.2.10")
        with patch(
            "aegis.tentacles.network_scan.run_network_scan",
            side_effect=[
                [],
                [{"host": "192.0.2.10", "port": "443", "protocol": "tcp"}],
            ],
        ) as scan:
            passive = runner.run_org(
                self.connection, "Source selection",
                allow_active=False, enabled_sources={"network_scan"},
            )
            self.assertEqual(scan.call_count, 0)
            # Active network work is allowed only after an explicit VERIFIED
            # scope decision for both the seed domain and discovered IP.
            for kind, value in (("domain", "example.com"), ("ip", "192.0.2.10")):
                asset = self.connection.execute(
                    "SELECT id FROM asset WHERE org_id=1 AND kind=? AND value=?",
                    (kind, value),
                ).fetchone()
                self.assertIsNotNone(asset)
                scope.set_scope(self.connection, asset["id"], scope.VERIFIED)
            self.connection.commit()
            active = runner.run_org(
                self.connection, "Source selection",
                allow_active=True, enabled_sources={"network_scan"},
            )
        self.assertEqual(scan.call_count, 2)
        self.assertGreaterEqual(active["obs_new"], 1)
        self.assertEqual(active["source_errors"], [])
        self.assertEqual(passive["source_errors"], [])

    def test_verified_ip_scan_reconciles_exposes_service_only_on_success(self):
        domain_id, _ = store.upsert_asset(self.connection, 1, "domain", "example.com")
        ip_id, _ = store.upsert_asset(self.connection, 1, "ip", "192.0.2.10")
        scope.set_scope(self.connection, domain_id, scope.VERIFIED)
        scope.set_scope(self.connection, ip_id, scope.VERIFIED)
        self.connection.commit()

        open_port = {"host": "192.0.2.10", "port": "443", "protocol": "tcp"}
        with patch(
            "aegis.tentacles.network_scan.run_network_scan",
            side_effect=[[], [open_port]],
        ):
            first = runner.run_org(
                self.connection, "Source selection",
                allow_active=True, enabled_sources={"network_scan"},
            )
        self.assertEqual(first["service_edges_added"], 1)
        service_id = self.connection.execute(
            "SELECT id FROM asset WHERE kind='service' AND value='tcp://192.0.2.10:443'"
        ).fetchone()["id"]
        edge = self.connection.execute(
            """SELECT obs_ids FROM edge
               WHERE src=? AND dst=? AND rel='exposes_service'""",
            (ip_id, service_id),
        ).fetchone()
        self.assertIsNotNone(edge)
        first_evidence = self.connection.execute(
            """SELECT id FROM observation
               WHERE asset_id=? AND source='network_scan' AND key='ports'
               ORDER BY id DESC LIMIT 1""",
            (ip_id,),
        ).fetchone()
        self.assertIn(first_evidence["id"], __import__("json").loads(edge["obs_ids"]))

        # A failed scan is not an authoritative empty snapshot: keep the edge.
        with patch(
            "aegis.tentacles.network_scan.run_network_scan",
            side_effect=[[], RuntimeError("scanner timeout")],
        ):
            failed = runner.run_org(
                self.connection, "Source selection",
                allow_active=True, enabled_sources={"network_scan"},
            )
        self.assertTrue(any(
            item.get("source") == "network_scan"
            for item in failed["source_errors"]
        ))
        self.assertIsNotNone(self.connection.execute(
            """SELECT 1 FROM edge
               WHERE src=? AND dst=? AND rel='exposes_service'""",
            (ip_id, service_id),
        ).fetchone())

        # A completed empty TCP snapshot is authoritative and closes the edge.
        with patch(
            "aegis.tentacles.network_scan.run_network_scan",
            side_effect=[[], []],
        ):
            empty = runner.run_org(
                self.connection, "Source selection",
                allow_active=True, enabled_sources={"network_scan"},
            )
        self.assertEqual(empty["service_edges_removed"], 1)
        self.assertIsNone(self.connection.execute(
            """SELECT 1 FROM edge
               WHERE src=? AND dst=? AND rel='exposes_service'""",
            (ip_id, service_id),
        ).fetchone())
        empty_evidence = self.connection.execute(
            """SELECT id FROM observation
               WHERE asset_id=? AND source='network_scan' AND key='ports'
               ORDER BY id DESC LIMIT 1""",
            (ip_id,),
        ).fetchone()
        removal = self.connection.execute(
            """SELECT obs_ids FROM graph_edge_event
               WHERE src=? AND dst=? AND rel='exposes_service' AND active=0
               ORDER BY observed_at DESC,id DESC LIMIT 1""",
            (ip_id, service_id),
        ).fetchone()
        self.assertIsNotNone(removal)
        self.assertIn(empty_evidence["id"], __import__("json").loads(removal["obs_ids"]))


class ScopeIndependentRiskTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")
        self.connection.execute(
            "INSERT INTO organization(name,created) VALUES('Risk organization',1)"
        )
        self.connection.commit()

    def tearDown(self):
        self.connection.close()

    def _finding(self, value: str, label: str):
        asset_id = self.connection.execute(
            """INSERT INTO asset(org_id,kind,value,scope,existence_conf,attribution_conf,first_seen,last_seen)
               VALUES(1,'domain',?,?,?,?,1,1)""",
            (value, label, 0.5, 0.7),
        ).lastrowid
        observation_id = self.connection.execute(
            """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
               VALUES(?,'test','marker','observed',1,1)""",
            (asset_id,),
        ).lastrowid
        evidence = [observation_id]
        finding_id = self.connection.execute(
            """INSERT INTO finding(asset_id,kind,severity,state,text,obs_ids,created)
               VALUES(?,'TEST_FINDING','high','open','test',?,1)""",
            (asset_id, __import__("json").dumps(evidence)),
        ).lastrowid
        return asset_id, finding_id, observation_id

    def test_scope_labels_do_not_change_finding_scores_or_org_risk(self):
        findings = [
            self._finding("verified.example", scope.VERIFIED),
            self._finding("candidate.example", scope.CANDIDATE),
            self._finding("vendor.example", scope.THIRD_PARTY),
            self._finding("excluded.example", scope.OUT_OF_SCOPE),
        ]
        assessments = [risk_engine.assess_finding(self.connection, finding_id) for _, finding_id, _ in findings]
        self.assertEqual(len({item["score"] for item in assessments}), 1)
        for item in assessments:
            factor_names = {factor["name"] for factor in item["factors"]}
            self.assertFalse({"verified_asset", "third_party", "out_of_scope", "externally_relevant"} & factor_names)
            self.assertEqual(len(item["obs_ids"]), 1)
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM risk_assessment WHERE finding_id IS NOT NULL").fetchone()[0],
            4,
        )
        total, top = diff.risk(self.connection, 1)
        self.assertEqual(total, 80)
        self.assertEqual({name for name, _ in top}, {
            "verified.example", "candidate.example", "vendor.example", "excluded.example"
        })

    def test_boolean_observation_reference_is_not_evidence(self):
        _, finding_id, _ = self._finding("boolean.example", scope.CANDIDATE)
        self.connection.execute(
            "UPDATE finding SET obs_ids='[true]' WHERE id=?", (finding_id,)
        )
        assessment = risk_engine.assess_finding(self.connection, finding_id)
        self.assertEqual(assessment["obs_ids"], [])
        self.assertIn(
            "no_direct_observations",
            {factor["name"] for factor in assessment["factors"]},
        )

    def test_reassessing_a_finding_appends_a_historical_snapshot(self):
        asset_id, finding_id, _ = self._finding("reassess.example", scope.CANDIDATE)
        first = risk_engine.assess_finding(self.connection, finding_id)
        self.connection.execute(
            "UPDATE asset SET existence_conf=1,attribution_conf=1 WHERE id=?",
            (asset_id,),
        )
        second = risk_engine.assess_finding(self.connection, finding_id)
        rows = self.connection.execute(
            "SELECT score FROM risk_assessment WHERE finding_id=? ORDER BY id",
            (finding_id,),
        ).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["score"], first["score"])
        self.assertEqual(rows[1]["score"], second["score"])
        self.assertGreater(second["score"], first["score"])

    def test_foreign_observation_cannot_be_used_as_finding_evidence(self):
        _, first_finding, _ = self._finding("first.example", scope.CANDIDATE)
        _, _, foreign_observation = self._finding("second.example", scope.THIRD_PARTY)
        self.connection.execute(
            "UPDATE finding SET obs_ids=? WHERE id=?",
            (__import__("json").dumps([foreign_observation]), first_finding),
        )
        assessment = risk_engine.assess_finding(self.connection, first_finding)
        self.assertEqual(assessment["obs_ids"], [])
        factor_names = {factor["name"] for factor in assessment["factors"]}
        self.assertIn("no_direct_observations", factor_names)

class AssetLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")
        self.connection.execute(
            "INSERT INTO organization(name,created) VALUES('Asset lifecycle',1)"
        )
        self.connection.commit()

    def tearDown(self):
        self.connection.close()

    def test_asset_presence_and_related_edges_reconstruct_across_lifecycle(self):
        domain_id, created = store.upsert_asset(
            self.connection, 1, "domain", "Example.COM.", observed_at=100
        )
        ip_id, ip_created = store.upsert_asset(
            self.connection, 1, "ip", "192.0.2.44", observed_at=100
        )
        self.assertTrue(created)
        self.assertTrue(ip_created)
        store.edge(
            self.connection, domain_id, ip_id, "resolves_to",
            confidence=0.9, obs_ids=[7], observed_at=120,
        )

        history = graph.Graph(self.connection)
        self.assertEqual(
            {row["id"] for row in history.assets_at(150, org_id=1)},
            {domain_id, ip_id},
        )
        self.assertEqual(len(history.edges_at(150)), 1)

        self.assertTrue(store.mark_asset_disappeared(
            self.connection, domain_id,
            reason="authoritative complete inventory no longer contains the asset",
            observed_at=200,
        ))
        self.assertFalse(store.mark_asset_disappeared(
            self.connection, domain_id, reason="duplicate absence", observed_at=210
        ))
        at_199 = history.assets_at(199, org_id=1)
        at_200 = history.assets_at(200, org_id=1)
        self.assertEqual({row["id"] for row in at_199}, {domain_id, ip_id})
        self.assertEqual({row["id"] for row in at_200}, {ip_id})
        self.assertEqual(len(history.edges_at(199)), 1)
        self.assertEqual(history.edges_at(200), [])
        self.assertIsNone(self.connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel='resolves_to'",
            (domain_id, ip_id),
        ).fetchone())

        # A delayed positive result from before the disappearance must not
        # revive the current inventory row or resurrect historical edges.
        stale_id, _ = store.upsert_asset(
            self.connection, 1, "domain", "example.com", observed_at=150
        )
        self.assertEqual(stale_id, domain_id)
        self.assertEqual(
            self.connection.execute(
                "SELECT is_alive FROM asset WHERE id=?", (domain_id,)
            ).fetchone()["is_alive"],
            0,
        )
        self.assertEqual(
            {row["id"] for row in history.assets_at(200, org_id=1)},
            {ip_id},
        )

        asset_id, was_created = store.upsert_asset(
            self.connection, 1, "domain", "example.com", observed_at=300
        )
        self.assertEqual(asset_id, domain_id)
        self.assertFalse(was_created)
        self.assertEqual(
            {row["id"] for row in history.assets_at(299, org_id=1)},
            {ip_id},
        )
        reappeared = history.assets_at(300, org_id=1)
        self.assertEqual({row["id"] for row in reappeared}, {domain_id, ip_id})
        # Relationships do not silently return with a reappearing node.
        self.assertEqual(history.edges_at(300), [])

        store.edge(
            self.connection, domain_id, ip_id, "resolves_to",
            confidence=0.95, obs_ids=[8], observed_at=310,
        )
        self.assertEqual(history.edges_at(309), [])
        self.assertEqual(len(history.edges_at(310)), 1)
        lifecycle = self.connection.execute(
            """SELECT event_type,active,observed_at FROM graph_asset_event
               WHERE asset_id=? ORDER BY observed_at,id""",
            (domain_id,),
        ).fetchall()
        self.assertEqual(
            [(row["event_type"], row["active"]) for row in lifecycle],
            [("created", 1), ("disappeared", 0), ("reappeared", 1)],
        )

    def test_upsert_does_not_infer_disappearance_from_missing_source_result(self):
        asset_id, _ = store.upsert_asset(
            self.connection, 1, "domain", "quiet.example", observed_at=100
        )
        # A later positive sighting advances last_seen; an unmentioned asset
        # is otherwise untouched and is not automatically marked absent.
        store.upsert_asset(
            self.connection, 1, "domain", "quiet.example", observed_at=500
        )
        current = self.connection.execute(
            "SELECT is_alive,last_seen FROM asset WHERE id=?", (asset_id,)
        ).fetchone()
        self.assertEqual(current["is_alive"], 1)
        self.assertEqual(current["last_seen"], 500)
        events = self.connection.execute(
            "SELECT event_type FROM graph_asset_event WHERE asset_id=?",
            (asset_id,),
        ).fetchall()
        self.assertEqual(
            [row["event_type"] for row in events],
            ["created", "observed"],
        )
        self.assertEqual(
            len(graph.Graph(self.connection).assets_at(400, org_id=1)),
            1,
        )

    def test_as_of_asset_nodes_do_not_leak_future_scope_or_last_seen(self):
        asset_id, _ = store.upsert_asset(
            self.connection, 1, "domain", "scope-history.example",
            observed_at=100,
        )
        with patch("aegis.scope.time.time", return_value=200):
            scope.set_scope(
                self.connection, asset_id, scope.VERIFIED,
                method="operator", note="verified in temporal fixture",
            )
        store.upsert_asset(
            self.connection, 1, "domain", "scope-history.example",
            observed_at=300,
        )

        history = graph.Graph(self.connection)
        before_scope_change = history.assets_at(150, org_id=1)[0]
        after_scope_change = history.assets_at(250, org_id=1)[0]
        after_positive_observation = history.assets_at(350, org_id=1)[0]

        self.assertEqual(before_scope_change["scope"], scope.CANDIDATE)
        self.assertEqual(before_scope_change["last_seen"], 100)
        self.assertEqual(after_scope_change["scope"], scope.VERIFIED)
        self.assertEqual(after_scope_change["last_seen"], 100)
        self.assertEqual(after_positive_observation["scope"], scope.VERIFIED)
        self.assertEqual(after_positive_observation["last_seen"], 300)

    def test_operator_retirement_is_distinct_from_disappearance(self):
        asset_id, _ = store.upsert_asset(
            self.connection, 1, "domain", "retired.example", observed_at=100
        )
        peer_id, _ = store.upsert_asset(
            self.connection, 1, "ip", "192.0.2.88", observed_at=100
        )
        store.edge(
            self.connection, asset_id, peer_id, "resolves_to", observed_at=120
        )

        self.assertTrue(store.retire_asset(
            self.connection, asset_id,
            reason="Operator confirmed service retirement",
            observed_at=150,
        ))
        history = graph.Graph(self.connection)
        self.assertEqual(
            {row["id"] for row in history.assets_at(149, org_id=1)},
            {asset_id, peer_id},
        )
        self.assertEqual(
            {row["id"] for row in history.assets_at(150, org_id=1)},
            {peer_id},
        )
        event = self.connection.execute(
            """SELECT event_type,active,reason FROM graph_asset_event
               WHERE asset_id=? ORDER BY observed_at DESC,id DESC LIMIT 1""",
            (asset_id,),
        ).fetchone()
        self.assertEqual(event["event_type"], "retired")
        self.assertEqual(event["active"], 0)
        self.assertIn("Operator confirmed", event["reason"])
        self.assertEqual(history.edges_at(150), [])

    def test_temporal_graph_diff_merges_asset_and_edge_events_with_keyset_paging(self):
        domain_id, _ = store.upsert_asset(
            self.connection, 1, "domain", "diff.example", observed_at=100
        )
        ip_id, _ = store.upsert_asset(
            self.connection, 1, "ip", "192.0.2.99", observed_at=100
        )
        store.edge(
            self.connection, domain_id, ip_id, "resolves_to",
            obs_ids=[41], observed_at=120,
        )
        self.connection.execute(
            "INSERT INTO organization(name,created) VALUES('Other graph org',1)"
        )
        store.upsert_asset(
            self.connection, 2, "domain", "foreign.example", observed_at=130
        )
        self.assertTrue(store.mark_asset_disappeared(
            self.connection, domain_id,
            reason="authoritative temporal diff fixture",
            observed_at=200,
        ))

        history = graph.Graph(self.connection)
        first = history.events_between(1, 99, 200, limit=2)
        self.assertEqual(len(first["items"]), 2)
        self.assertTrue(first["has_more"])
        self.assertTrue(first["next_cursor"])

        pages = [first]
        while pages[-1]["has_more"]:
            pages.append(history.events_between(
                1, 99, 200, limit=2, cursor=pages[-1]["next_cursor"]
            ))
        items = [item for page in pages for item in page["items"]]
        self.assertEqual(
            [item["event_name"] for item in items],
            ["created", "created", "edge_added", "disappeared", "edge_removed"],
        )
        self.assertEqual(
            [(item["observed_at"], item["entity_type"], item["event_id"]) for item in items],
            sorted(
                (item["observed_at"], item["entity_type"], item["event_id"])
                for item in items
            ),
        )
        self.assertEqual(
            len({(item["entity_type"], item["event_id"]) for item in items}),
            len(items),
        )
        edge_added = next(item for item in items if item["event_name"] == "edge_added")
        self.assertEqual((edge_added["src"], edge_added["dst"]), (domain_id, ip_id))
        self.assertEqual(edge_added["obs_ids"], [41])
        self.assertNotIn("foreign.example", {
            item.get("asset_value") for item in items
        })

        with self.assertRaises(ValueError):
            history.events_between(1, 99, 200, cursor="not-a-valid-cursor")
        with self.assertRaises(ValueError):
            history.events_between(1, 200, 100)

    def test_legacy_asset_backfill_marks_unknown_timing_as_lower_precision(self):
        self.connection.execute(
            """INSERT INTO asset(
                   org_id,kind,value,scope,first_seen,last_seen,is_alive
               ) VALUES(1,'domain','legacy.example','CANDIDATE',100,150,1)"""
        )
        dead_id = self.connection.execute(
            """INSERT INTO asset(
                   org_id,kind,value,scope,first_seen,last_seen,is_alive
               ) VALUES(1,'domain','legacy-dead.example','CANDIDATE',110,140,0)"""
        ).lastrowid
        self.connection.commit()

        with patch("aegis.graph.time.time", return_value=200):
            history = graph.Graph(self.connection)

        active = history.assets_at(199, org_id=1)
        self.assertEqual(
            {item["value"] for item in active},
            {"legacy.example", "legacy-dead.example"},
        )
        self.assertEqual(
            {item["history_precision"] for item in active},
            {"legacy_backfill"},
        )
        self.assertNotIn(dead_id, {
            item["id"] for item in history.assets_at(200, org_id=1)
        })
        dead_snapshot = self.connection.execute(
            """SELECT event_type,history_precision,reason
               FROM graph_asset_event WHERE asset_id=?
               ORDER BY observed_at DESC,id DESC LIMIT 1""",
            (dead_id,),
        ).fetchone()
        self.assertEqual(dead_snapshot["event_type"], "disappeared")
        self.assertEqual(dead_snapshot["history_precision"], "legacy_state_snapshot")
        self.assertIn("exact disappearance time is unavailable", dead_snapshot["reason"])


class TemporalGraphTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")
        self.connection.execute("INSERT INTO organization(name,created) VALUES('Graph test',1)")
        self.src = db.insert_asset(self.connection, 1, "domain", "example.com")[0]
        self.dst = db.insert_asset(self.connection, 1, "ip", "192.0.2.1")[0]
        self.connection.commit()

    def tearDown(self):
        self.connection.close()

    def test_as_of_graph_reconstructs_edge_removal(self):
        history = graph.Graph(self.connection)
        history.add_edge(self.src, self.dst, "resolves_to", confidence=0.9, obs_ids=[17], observed_at=100.0)
        self.assertEqual(history.edges_at(99.0), [])
        before_removal = history.edges_at(150.0)
        self.assertEqual(len(before_removal), 1)
        self.assertEqual(before_removal[0]["confidence"], 0.9)
        self.assertEqual(before_removal[0]["obs_ids"], [17])
        history.remove_edge(self.src, self.dst, "resolves_to", observed_at=200.0)
        self.assertEqual(len(history.edges_at(150.0)), 1)
        self.assertEqual(history.edges_at(200.0), [])

    def test_store_edge_updates_current_graph_and_event_history(self):
        store.edge(self.connection, self.src, self.dst, "resolves_to", confidence=0.8, obs_ids=[21])
        current = self.connection.execute(
            "SELECT confidence,obs_ids FROM edge WHERE src=? AND dst=? AND rel='resolves_to'",
            (self.src, self.dst),
        ).fetchone()
        self.assertEqual(current["confidence"], 0.8)
        self.assertEqual(__import__("json").loads(current["obs_ids"]), [21])
        events = graph.Graph(self.connection).edges_at(10**12)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["src"], self.src)

class ScanSourceSelectionTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")
        self.connection.execute("INSERT INTO organization(name,created) VALUES('Job test',1)")
        self.connection.commit()

    def tearDown(self):
        self.connection.close()

    def test_empty_explicit_source_selection_is_not_replaced_by_defaults(self):
        with self.assertRaises(ValueError):
            jobs.create_run(self.connection, 1, mode="passive", source_names=[])
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM scan_run").fetchone()[0], 0)

    def test_active_defaults_include_network_scan_only_for_active_modes(self):
        passive = jobs._default_sources("passive")
        self.assertNotIn("network_scan", passive)
        self.assertNotIn("amass", passive)
        self.assertTrue({"nvd", "gov_advisories", "local_ip2asn", "local_rir_stats", "local_geoip", "sslbl_cert", "vuln_intel", "osv_packages", "public_feeds"}.issubset(passive))
        self.assertIn("network_scan", jobs._default_sources("active"))
        self.assertIn("network_scan", jobs._default_sources("full"))

    def test_brute_force_requires_an_active_mode(self):
        with self.assertRaises(ValueError):
            jobs.create_run(self.connection, 1, mode="passive", brute=True)


    def test_restart_recovery_preserves_queued_runs_and_interrupts_running(self):
        queued_run = self.connection.execute(
            "INSERT INTO scan_run(org_id,mode,status,created) VALUES(1,'passive','queued',1)"
        ).lastrowid
        running_run = self.connection.execute(
            "INSERT INTO scan_run(org_id,mode,status,created) VALUES(1,'passive','running',1)"
        ).lastrowid
        self.connection.execute(
            "INSERT INTO scan_task(run_id,source,status) VALUES(?, 'dns', 'queued')",
            (queued_run,),
        )
        self.connection.execute(
            "INSERT INTO scan_task(run_id,source,status) VALUES(?, 'crt.sh', 'running')",
            (running_run,),
        )
        self.connection.execute(
            "INSERT INTO task(kind,payload,status,run_id,created) VALUES('scan','{}','queued',?,1)",
            (queued_run,),
        )
        self.connection.execute(
            "INSERT INTO task(kind,payload,status,run_id,created) VALUES('scan','{}','running',?,1)",
            (running_run,),
        )
        jobs.mark_stale_on_boot(self.connection)
        queued = self.connection.execute(
            "SELECT status FROM scan_run WHERE id=?", (queued_run,)
        ).fetchone()["status"]
        interrupted = self.connection.execute(
            "SELECT status FROM scan_run WHERE id=?", (running_run,)
        ).fetchone()["status"]
        self.assertEqual(queued, "queued")
        self.assertEqual(interrupted, "interrupted")
        self.assertEqual(
            self.connection.execute(
                "SELECT status FROM scan_task WHERE run_id=?", (queued_run,)
            ).fetchone()["status"],
            "queued",
        )
        self.assertEqual(
            self.connection.execute(
                "SELECT status FROM scan_task WHERE run_id=?", (running_run,)
            ).fetchone()["status"],
            "failed",
        )


class ScanWorkerExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-worker-test-")
        self.path = Path(self.temp.name) / "worker.sqlite"
        self.connection = db.connect(self.path)
        self.connection.execute(
            "INSERT INTO organization(name,created) VALUES('Worker test',1)"
        )
        self.connection.commit()

    def tearDown(self):
        try:
            self.connection.close()
        except Exception:
            pass
        self.temp.cleanup()

    def _execute(self, run_id):
        with ExitStack() as stack:
            stack.enter_context(
                patch("aegis.jobs._conn", side_effect=lambda: db.connect(self.path))
            )
            stack.enter_context(patch("aegis.jobs.diff.compute", return_value=[]))
            stack.enter_context(patch("aegis.jobs.diff.save", return_value=[]))
            jobs.execute_run(run_id)

    def test_passive_worker_claims_its_own_task_and_completes(self):
        # An older unscoped task must not be stolen by this run's worker.
        global_task_id = db.enqueue(self.connection, "maintenance", {"keep": True})
        run_id = jobs.create_run(
            self.connection, 1, mode="passive", source_names=["crt.sh"]
        )
        self.connection.close()

        with patch(
            "aegis.jobs.runner.run_org",
            return_value={"source_errors": [], "obs_new": 0, "assets_new": 0},
        ):
            self._execute(run_id)

        check = db.connect(self.path)
        try:
            run = check.execute(
                "SELECT status,error FROM scan_run WHERE id=?", (run_id,)
            ).fetchone()
            task = check.execute(
                "SELECT status,attempts,run_id FROM task WHERE run_id=? AND kind='scan'",
                (run_id,),
            ).fetchone()
            unrelated = check.execute(
                "SELECT status,attempts FROM task WHERE id=?", (global_task_id,)
            ).fetchone()
            source_task = check.execute(
                "SELECT status,finished FROM scan_task WHERE run_id=? AND source='crt.sh'",
                (run_id,),
            ).fetchone()
            self.assertEqual(run["status"], "done", run["error"])
            self.assertEqual((task["status"], task["attempts"], task["run_id"]), ("done", 1, run_id))
            self.assertEqual((unrelated["status"], unrelated["attempts"]), ("queued", 0))
            self.assertEqual(source_task["status"], "done")
            self.assertIsNotNone(source_task["finished"])
            progress = check.execute(
                "SELECT progress_done,progress_total FROM scan_run WHERE id=?", (run_id,)
            ).fetchone()
            self.assertEqual((progress["progress_done"], progress["progress_total"]), (1, 1))
        finally:
            check.close()


    def test_cancelled_worker_finalizes_remaining_source_tasks(self):
        run_id = jobs.create_run(
            self.connection, 1, mode="passive", source_names=["crt.sh", "dns"]
        )
        self.connection.close()
        with patch("aegis.jobs._cancelled", return_value=True):
            self._execute(run_id)

        check = db.connect(self.path)
        try:
            run = check.execute(
                "SELECT status,progress_done,progress_total FROM scan_run WHERE id=?",
                (run_id,),
            ).fetchone()
            statuses = [
                row["status"] for row in check.execute(
                    "SELECT status FROM scan_task WHERE run_id=? ORDER BY source", (run_id,)
                )
            ]
            task = check.execute(
                "SELECT status FROM task WHERE run_id=? AND kind='scan'", (run_id,)
            ).fetchone()
            self.assertEqual(run["status"], "cancelled")
            self.assertEqual(statuses, ["cancelled", "cancelled"])
            self.assertEqual((run["progress_done"], run["progress_total"]), (2, 2))
            self.assertEqual(task["status"], "cancelled")
        finally:
            check.close()

    def test_nvd_source_is_skipped_when_runner_has_no_cpe_assets(self):
        run_id = jobs.create_run(
            self.connection, 1, mode="passive", source_names=["nvd"]
        )
        self.connection.close()
        with patch(
            "aegis.jobs.runner.run_org",
            return_value={
                "source_errors": [],
                "source_skipped": ["nvd"],
                "obs_new": 0,
                "assets_new": 0,
            },
        ) as runner_call:
            self._execute(run_id)

        self.assertEqual(runner_call.call_args.kwargs["enabled_sources"], {"nvd"})
        check = db.connect(self.path)
        try:
            task = check.execute(
                "SELECT status,message FROM scan_task WHERE run_id=? AND source='nvd'",
                (run_id,),
            ).fetchone()
            run = check.execute(
                "SELECT status FROM scan_run WHERE id=?", (run_id,)
            ).fetchone()
            self.assertEqual(run["status"], "done")
            self.assertEqual(task["status"], "skipped")
            self.assertEqual(task["message"], "no matching CPE assets")
        finally:
            check.close()

    def test_local_geoip_is_dispatched_only_for_explicit_source_selection(self):
        run_id = jobs.create_run(
            self.connection, 1, mode="passive", source_names=["local_geoip"]
        )
        self.connection.close()
        with patch(
            "aegis.jobs.runner.run_org",
            return_value={"source_errors": [], "obs_new": 0, "assets_new": 0},
        ) as runner_call:
            self._execute(run_id)

        self.assertEqual(runner_call.call_args.kwargs["enabled_sources"], {"local_geoip"})
        check = db.connect(self.path)
        try:
            run = check.execute(
                "SELECT status FROM scan_run WHERE id=?", (run_id,)
            ).fetchone()
            task = check.execute(
                "SELECT status,message FROM scan_task WHERE run_id=? AND source='local_geoip'",
                (run_id,),
            ).fetchone()
            self.assertEqual(run["status"], "done")
            self.assertEqual(task["status"], "done")
        finally:
            check.close()

    def test_brute_flag_selects_and_executes_dns_brute_in_active_phase(self):
        run_id = jobs.create_run(
            self.connection,
            1,
            mode="active",
            source_names=["crt.sh"],
            brute=True,
        )
        self.connection.close()
        with patch(
            "aegis.jobs.runner.run_org",
            return_value={"source_errors": [], "obs_new": 0, "assets_new": 0},
        ) as passive, patch(
            "aegis.jobs.runner.probe_org",
            return_value={"source_errors": [], "obs_new": 0, "assets_new": 0},
        ) as active:
            self._execute(run_id)

        self.assertIn("dns_brute", passive.call_args.kwargs["enabled_sources"])
        self.assertTrue(active.call_args.kwargs["brute"])
        self.assertEqual(active.call_args.kwargs["enabled_sources"], {"dns_brute"})




if __name__ == "__main__":
    unittest.main()