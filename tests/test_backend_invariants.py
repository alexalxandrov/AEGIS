from __future__ import annotations

import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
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

    def test_org_risk_aggregates_the_same_live_per_finding_scores(self):
        shared_asset, first_finding, _ = self._finding(
            "shared.example", scope.CANDIDATE
        )
        second_finding = self.connection.execute(
            """INSERT INTO finding(asset_id,kind,severity,state,text,obs_ids,created)
               SELECT asset_id,'SECOND_FINDING','high','open','second finding',obs_ids,2
               FROM finding WHERE id=?""",
            (first_finding,),
        ).lastrowid
        _, other_finding, _ = self._finding("other.example", scope.THIRD_PARTY)

        first = risk_engine.evaluate_finding(self.connection, first_finding)
        second = risk_engine.evaluate_finding(self.connection, second_finding)
        other = risk_engine.evaluate_finding(self.connection, other_finding)
        overview = risk_engine.org_overview(self.connection, 1)

        by_asset = {name: score for name, score in overview["top_assets"]}
        self.assertEqual(by_asset["shared.example"], min(100, first["score"] + second["score"]))
        self.assertEqual(by_asset["other.example"], other["score"])
        self.assertEqual(overview["score"], min(
            100, by_asset["shared.example"] + by_asset["other.example"]
        ))
        self.assertEqual(overview["open_findings"], 3)
        self.assertEqual(overview["scoring_model"], "canonical_per_finding_sum_capped_per_asset_top_5")
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM risk_assessment").fetchone()[0],
            0,
        )

    def test_risk_evaluation_is_read_only_and_persisted_assessment_uses_same_score(self):
        _, finding_id, _ = self._finding("pure.example", scope.VERIFIED)
        evaluated = risk_engine.evaluate_finding(self.connection, finding_id)
        self.assertIsNotNone(evaluated)
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM risk_assessment").fetchone()[0],
            0,
        )

        overview = risk_engine.org_overview(self.connection, 1)
        self.assertEqual(overview["top_assets"][0][1], evaluated["score"])
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM risk_assessment").fetchone()[0],
            0,
        )

        persisted = risk_engine.assess_finding(self.connection, finding_id)
        self.assertEqual(persisted["score"], evaluated["score"])
        self.assertEqual(
            self.connection.execute(
                "SELECT score FROM risk_assessment WHERE finding_id=?",
                (finding_id,),
            ).fetchone()["score"],
            evaluated["score"],
        )

    def test_diff_save_persists_initial_risk_assessment_atomically(self):
        asset_id, temporary_finding, observation_id = self._finding(
            "automatic-risk.example", scope.CANDIDATE
        )
        self.connection.execute(
            "DELETE FROM finding WHERE id=?", (temporary_finding,)
        )
        self.connection.commit()
        event = {
            "asset_id": asset_id,
            "kind": "TLS_CERTIFICATE_CHANGE",
            "severity": "high",
            "text": "Certificate evidence changed.",
            "obs": [observation_id],
        }

        created = diff.save(self.connection, [event])

        self.assertEqual(len(created), 1)
        finding_id = created[0]["finding_id"]
        evaluated = risk_engine.evaluate_finding(self.connection, finding_id)
        self.assertEqual(created[0]["risk_score"], evaluated["score"])
        self.assertEqual(created[0]["risk_level"], evaluated["level"])
        row = self.connection.execute(
            "SELECT finding_id,score,level FROM risk_assessment"
        ).fetchone()
        self.assertEqual(row["finding_id"], finding_id)
        self.assertEqual(row["score"], created[0]["risk_score"])
        self.assertEqual(row["level"], created[0]["risk_level"])

        duplicate = diff.save(self.connection, [event])
        self.assertEqual(duplicate, [])
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM risk_assessment").fetchone()[0],
            1,
        )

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


    def test_restart_recovery_requeues_running_scan_with_remaining_attempts(self):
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
        running_task_id = self.connection.execute(
            """INSERT INTO task(kind,payload,status,run_id,created,attempts,max_attempts,
               lease_until,heartbeat_at,lease_token)
               VALUES('scan','{}','running',?,1,1,3,10,10,'expired-worker')""",
            (running_run,),
        ).lastrowid
        self.connection.commit()

        jobs.mark_stale_on_boot(self.connection)

        queued = self.connection.execute(
            "SELECT status FROM scan_run WHERE id=?", (queued_run,)
        ).fetchone()["status"]
        recovered = self.connection.execute(
            "SELECT status FROM scan_run WHERE id=?", (running_run,)
        ).fetchone()["status"]
        task = self.connection.execute(
            """SELECT status,attempts,max_attempts,run_after,lease_until,
                      heartbeat_at,lease_token FROM task WHERE id=?""",
            (running_task_id,),
        ).fetchone()
        source_task = self.connection.execute(
            "SELECT status,lease_until,lease_token FROM scan_task WHERE run_id=?",
            (running_run,),
        ).fetchone()

        self.assertEqual(queued, "queued")
        self.assertEqual(recovered, "queued")
        self.assertEqual(task["status"], "queued")
        self.assertEqual(task["attempts"], 1)
        self.assertEqual(task["max_attempts"], 3)
        self.assertGreater(task["run_after"], time.time())
        self.assertIsNone(task["lease_until"])
        self.assertIsNone(task["heartbeat_at"])
        self.assertIsNone(task["lease_token"])
        self.assertEqual(source_task["status"], "queued")
        self.assertIsNone(source_task["lease_until"])
        self.assertIsNone(source_task["lease_token"])

    def test_task_claim_heartbeat_and_completion_are_fenced_by_token(self):
        task_id = db.enqueue(self.connection, "scan", {"target": "loopback"})
        now = time.time()
        claimed = db.claim(
            self.connection, kind="scan", now=now, lease_seconds=60
        )
        self.assertIsNotNone(claimed)
        token = claimed["lease_token"]
        self.assertTrue(token)
        self.assertEqual(claimed["attempts"], 1)
        self.assertEqual(claimed["lease_until"], now + 60)

        self.assertFalse(
            db.heartbeat_task(self.connection, task_id, "wrong-token", now=now + 10)
        )
        self.assertTrue(
            db.heartbeat_task(self.connection, task_id, token, now=now + 10)
        )
        self.assertTrue(
            db.lease_is_current(self.connection, task_id, token, now=now + 10)
        )
        self.assertFalse(
            db.lease_is_current(self.connection, task_id, token, now=now + 131)
        )
        self.assertFalse(
            db.finish(self.connection, task_id, lease_token="wrong-token")
        )
        self.assertTrue(
            db.finish(self.connection, task_id, lease_token=token)
        )
        finished = self.connection.execute(
            """SELECT status,lease_until,heartbeat_at,lease_token
               FROM task WHERE id=?""",
            (task_id,),
        ).fetchone()
        self.assertEqual(finished["status"], "done")
        self.assertIsNone(finished["lease_until"])
        self.assertIsNone(finished["heartbeat_at"])
        self.assertIsNone(finished["lease_token"])

    def test_expired_lease_cannot_be_completed_even_with_matching_token(self):
        task_id = db.enqueue(self.connection, "scan", {"target": "loopback"})
        claimed = db.claim(self.connection, kind="scan", lease_seconds=60)
        token = claimed["lease_token"]
        self.connection.execute(
            "UPDATE task SET lease_until=? WHERE id=?",
            (time.time() - 1, task_id),
        )
        self.connection.commit()

        self.assertFalse(
            db.finish(self.connection, task_id, lease_token=token)
        )
        current = self.connection.execute(
            "SELECT status,lease_token FROM task WHERE id=?", (task_id,)
        ).fetchone()
        self.assertEqual(current["status"], "running")
        self.assertEqual(current["lease_token"], token)

    def test_expired_scan_lease_is_reclaimed_with_bounded_backoff(self):
        run_id = self.connection.execute(
            "INSERT INTO scan_run(org_id,mode,status,created) VALUES(1,'passive','running',1)"
        ).lastrowid
        self.connection.execute(
            "INSERT INTO scan_task(run_id,source,status) VALUES(?, 'dns', 'running')",
            (run_id,),
        )
        task_id = self.connection.execute(
            """INSERT INTO task(kind,payload,status,run_id,run_after,attempts,max_attempts,
               lease_until,heartbeat_at,lease_token,created)
               VALUES('scan','{}','running',?,0,1,2,99,90,'expired',1)""",
            (run_id,),
        ).lastrowid
        self.connection.commit()

        recovered = jobs.recover_expired_tasks(self.connection, now=100)
        task = self.connection.execute(
            "SELECT status,run_after,attempts,lease_token FROM task WHERE id=?",
            (task_id,),
        ).fetchone()
        run = self.connection.execute(
            "SELECT status FROM scan_run WHERE id=?", (run_id,)
        ).fetchone()
        source = self.connection.execute(
            "SELECT status,run_after,lease_token FROM scan_task WHERE run_id=?",
            (run_id,),
        ).fetchone()

        self.assertEqual(recovered["requeued"], [task_id])
        self.assertEqual(task["status"], "queued")
        self.assertGreaterEqual(task["run_after"], 124)
        self.assertLessEqual(task["run_after"], 136)
        self.assertEqual(task["attempts"], 1)
        self.assertIsNone(task["lease_token"])
        self.assertEqual(run["status"], "queued")
        self.assertEqual(source["status"], "queued")
        self.assertEqual(source["run_after"], task["run_after"])
        self.assertIsNone(source["lease_token"])

    def test_restart_recovery_preserves_operator_cancellation(self):
        run_id = self.connection.execute(
            """INSERT INTO scan_run(org_id,mode,status,cancel_requested,created)
               VALUES(1,'passive','running',1,1)"""
        ).lastrowid
        self.connection.execute(
            "INSERT INTO scan_task(run_id,source,status) VALUES(?, 'dns', 'running')",
            (run_id,),
        )
        task_id = self.connection.execute(
            """INSERT INTO task(kind,payload,status,run_id,attempts,max_attempts,
               lease_until,heartbeat_at,lease_token,created)
               VALUES('scan','{}','running',?,1,3,99,90,'cancelled-worker',1)""",
            (run_id,),
        ).lastrowid
        self.connection.commit()

        jobs.mark_stale_on_boot(self.connection)

        task = self.connection.execute(
            "SELECT status,lease_until,lease_token FROM task WHERE id=?",
            (task_id,),
        ).fetchone()
        run = self.connection.execute(
            "SELECT status FROM scan_run WHERE id=?", (run_id,)
        ).fetchone()
        source = self.connection.execute(
            "SELECT status FROM scan_task WHERE run_id=?", (run_id,)
        ).fetchone()

        self.assertEqual(task["status"], "cancelled")
        self.assertIsNone(task["lease_until"])
        self.assertIsNone(task["lease_token"])
        self.assertEqual(run["status"], "cancelled")
        self.assertEqual(source["status"], "cancelled")

    def test_startup_recovery_drains_more_than_one_batch(self):
        run_ids = []
        for index in range(251):
            run_id = self.connection.execute(
                "INSERT INTO scan_run(org_id,mode,status,created) VALUES(1,'passive','running',?)",
                (index + 1,),
            ).lastrowid
            self.connection.execute(
                "INSERT INTO scan_task(run_id,source,status) VALUES(?, 'dns', 'running')",
                (run_id,),
            )
            self.connection.execute(
                """INSERT INTO task(kind,payload,status,run_id,attempts,max_attempts,
                   lease_until,heartbeat_at,lease_token,created)
                   VALUES('scan','{}','running',?,1,3,99,90,?,?)""",
                (run_id, f"worker-{index}", index + 1),
            )
            run_ids.append(run_id)
        self.connection.commit()

        jobs.mark_stale_on_boot(self.connection)

        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM task WHERE kind='scan' AND status='queued'"
            ).fetchone()[0],
            251,
        )
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM scan_run WHERE status='queued'"
            ).fetchone()[0],
            251,
        )
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM scan_task WHERE status='queued'"
            ).fetchone()[0],
            251,
        )

    def test_expired_worker_cannot_reschedule_its_own_task(self):
        run_id = self.connection.execute(
            "INSERT INTO scan_run(org_id,mode,status,created) VALUES(1,'passive','running',1)"
        ).lastrowid
        self.connection.execute(
            "INSERT INTO scan_task(run_id,source,status) VALUES(?, 'dns', 'running')",
            (run_id,),
        )
        task_id = db.enqueue(
            self.connection, "scan", {}, run_id=run_id,
            run_after=time.time() - 500,
        )
        self.connection.commit()
        stale_now = time.time() - 121
        claimed = db.claim(
            self.connection, run_id=run_id, kind="scan",
            strict_run_id=True, now=stale_now, lease_seconds=120,
        )
        self.assertEqual(claimed["id"], task_id)

        scheduled = jobs._schedule_worker_retry(
            self.connection, task_id, run_id, claimed["lease_token"],
            TimeoutError("late response"),
        )
        self.assertFalse(scheduled)
        current = self.connection.execute(
            "SELECT status,lease_until,lease_token FROM task WHERE id=?",
            (task_id,),
        ).fetchone()
        self.assertEqual(current["status"], "running")
        self.assertLess(current["lease_until"], time.time())
        self.assertEqual(current["lease_token"], claimed["lease_token"])

    def test_expired_scan_lease_fails_after_retry_budget_is_exhausted(self):
        run_id = self.connection.execute(
            "INSERT INTO scan_run(org_id,mode,status,created) VALUES(1,'passive','running',1)"
        ).lastrowid
        self.connection.execute(
            "INSERT INTO scan_task(run_id,source,status) VALUES(?, 'dns', 'running')",
            (run_id,),
        )
        task_id = self.connection.execute(
            """INSERT INTO task(kind,payload,status,run_id,attempts,max_attempts,
               lease_until,lease_token,created)
               VALUES('scan','{}','running',?,3,3,99,'expired',1)""",
            (run_id,),
        ).lastrowid
        self.connection.commit()

        recovered = jobs.recover_expired_tasks(self.connection, now=100)
        task_status = self.connection.execute(
            "SELECT status FROM task WHERE id=?", (task_id,)
        ).fetchone()["status"]
        run_status = self.connection.execute(
            "SELECT status FROM scan_run WHERE id=?", (run_id,)
        ).fetchone()["status"]
        source_status = self.connection.execute(
            "SELECT status FROM scan_task WHERE run_id=?", (run_id,)
        ).fetchone()["status"]

        self.assertEqual(recovered["exhausted"], [task_id])
        self.assertEqual(task_status, "failed")
        self.assertEqual(run_status, "failed")
        self.assertEqual(source_status, "failed")

    def test_kick_queued_respects_persisted_retry_backoff(self):
        run_id = self.connection.execute(
            "INSERT INTO scan_run(org_id,mode,status,created) VALUES(1,'passive','queued',1)"
        ).lastrowid
        task_id = db.enqueue(
            self.connection, "scan", {}, run_id=run_id, run_after=time.time() + 600
        )
        with patch("aegis.jobs.start_run_async") as start:
            jobs.kick_queued(self.connection)
            start.assert_not_called()

        self.connection.execute(
            "UPDATE task SET run_after=? WHERE id=?", (time.time() - 1, task_id)
        )
        self.connection.commit()
        with patch("aegis.jobs.start_run_async") as start:
            jobs.kick_queued(self.connection)
            start.assert_called_once_with(run_id)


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

    def test_two_workers_cannot_claim_the_same_scan_task(self):
        task_id = db.enqueue(
            self.connection, "scan", {"target": "loopback"}, max_attempts=2
        )

        def claim_from_independent_connection():
            connection = db.connect(self.path)
            try:
                connection.execute("BEGIN IMMEDIATE")
                row = db.claim(
                    connection, kind="scan", lease_seconds=60
                )
                connection.commit()
                return row
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda _index: claim_from_independent_connection(), range(2)
            ))

        claimed = [result for result in results if result is not None]
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0]["id"], task_id)
        persisted = self.connection.execute(
            "SELECT status,attempts,lease_token FROM task WHERE id=?",
            (task_id,),
        ).fetchone()
        self.assertEqual(persisted["status"], "running")
        self.assertEqual(persisted["attempts"], 1)
        self.assertEqual(persisted["lease_token"], claimed[0]["lease_token"])

    def test_completed_and_cancelled_tasks_are_not_claimed_again(self):
        completed_id = db.enqueue(self.connection, "scan", {"target": "loopback"})
        completed = db.claim(self.connection, kind="scan")
        self.assertEqual(completed["id"], completed_id)
        self.assertTrue(
            db.finish(
                self.connection, completed_id,
                lease_token=completed["lease_token"],
            )
        )
        self.assertIsNone(db.claim(self.connection, kind="scan"))

        cancelled_id = db.enqueue(self.connection, "scan", {"target": "loopback"})
        self.connection.execute(
            "UPDATE task SET status='cancelled',finished=? WHERE id=?",
            (time.time(), cancelled_id),
        )
        self.connection.commit()
        self.assertIsNone(db.claim(self.connection, kind="scan"))
        status = self.connection.execute(
            "SELECT status FROM task WHERE id=?", (cancelled_id,)
        ).fetchone()["status"]
        self.assertEqual(status, "cancelled")

    def test_worker_health_reports_queue_age_and_expired_leases(self):
        now = 10000.0
        self.connection.execute(
            """INSERT INTO task(kind,payload,status,run_after,attempts,max_attempts,created)
               VALUES('scan','{}','queued',9500,0,3,9000)"""
        )
        self.connection.execute(
            """INSERT INTO task(kind,payload,status,run_after,attempts,max_attempts,created)
               VALUES('scan','{}','queued',10050,0,3,9800)"""
        )
        self.connection.execute(
            """INSERT INTO task(kind,payload,status,attempts,max_attempts,lease_until,
               heartbeat_at,lease_token,created)
               VALUES('scan','{}','running',1,3,9999,9600,'expired',9000)"""
        )
        self.connection.execute(
            """INSERT INTO task(kind,payload,status,attempts,max_attempts,lease_until,
               heartbeat_at,lease_token,created)
               VALUES('scan','{}','running',1,3,10030,9990,'current',9700)"""
        )
        self.connection.commit()

        health = jobs.get_worker_health(self.connection, now=now)
        self.assertEqual(health["queue"]["queued"], 2)
        self.assertEqual(health["queue"]["due"], 1)
        self.assertEqual(health["queue"]["running"], 2)
        self.assertEqual(health["queue"]["expired_leases"], 1)
        self.assertEqual(health["queue"]["oldest_queued_at"], 9000)
        self.assertEqual(health["queue"]["oldest_queued_age_seconds"], 1000)
        self.assertEqual(health["queue"]["oldest_running_heartbeat_at"], 9600)
        self.assertEqual(health["queue"]["oldest_running_heartbeat_age_seconds"], 400)
        self.assertEqual(health["observed_at"], now)
        self.assertIn("running", health["scheduler"])
        self.assertIn("active_count", health["workers"])

    def test_startup_does_not_reclaim_a_live_in_process_worker(self):
        run_id = self.connection.execute(
            "INSERT INTO scan_run(org_id,mode,status,created) VALUES(1,'passive','running',1)"
        ).lastrowid
        self.connection.execute(
            "INSERT INTO scan_task(run_id,source,status) VALUES(?, 'dns', 'running')",
            (run_id,),
        )
        task_id = self.connection.execute(
            """INSERT INTO task(kind,payload,status,run_id,attempts,max_attempts,
               lease_until,heartbeat_at,lease_token,created)
               VALUES('scan','{}','running',?,1,3,1,1,'still-live',1)""",
            (run_id,),
        ).lastrowid
        self.connection.commit()

        class LiveThread:
            def is_alive(self):
                return True

        with patch.dict(jobs._threads, {run_id: LiveThread()}):
            jobs.mark_stale_on_boot(self.connection)

        task = self.connection.execute(
            "SELECT status,lease_token FROM task WHERE id=?", (task_id,)
        ).fetchone()
        run = self.connection.execute(
            "SELECT status FROM scan_run WHERE id=?", (run_id,)
        ).fetchone()
        self.assertEqual(task["status"], "running")
        self.assertEqual(task["lease_token"], "still-live")
        self.assertEqual(run["status"], "running")

    def test_shutdown_stops_new_dispatch_and_boundedly_drains_workers(self):
        started = threading.Event()
        release = threading.Event()

        def blocked_scan(_run_id):
            started.set()
            release.wait(2.0)

        worker = None
        try:
            with jobs._lock:
                jobs._workers_accepting = True
            with patch("aegis.jobs.execute_run", side_effect=blocked_scan):
                self.assertTrue(jobs.start_run_async(910001))
                self.assertTrue(started.wait(1.0))
                with jobs._lock:
                    worker = jobs._threads[910001]

                before = time.monotonic()
                jobs.stop_scheduler(timeout=0.1)
                elapsed = time.monotonic() - before

                self.assertLess(elapsed, 0.75)
                with jobs._lock:
                    self.assertFalse(jobs._workers_accepting)
                self.assertFalse(jobs.start_run_async(910002))
                self.assertTrue(worker.is_alive())
                release.set()
                worker.join(2.0)
                self.assertFalse(worker.is_alive())
        finally:
            release.set()
            if worker is not None:
                worker.join(2.0)
            with jobs._lock:
                jobs._workers_accepting = True
                jobs._threads.pop(910001, None)
                jobs._cancel.pop(910001, None)

    def test_shutdown_timeout_preserves_running_scan_lease_until_worker_finishes(self):
        started = threading.Event()
        release = threading.Event()

        def blocked_runner(*_args, **_kwargs):
            started.set()
            release.wait(3.0)
            return {"source_errors": [], "obs_new": 0, "assets_new": 0}

        run_id = jobs.create_run(
            self.connection, 1, mode="passive", source_names=["crt.sh"]
        )
        self.connection.close()
        worker = None
        try:
            with ExitStack() as stack:
                stack.enter_context(
                    patch("aegis.jobs._conn", side_effect=lambda: db.connect(self.path))
                )
                stack.enter_context(
                    patch("aegis.jobs.runner.run_org", side_effect=blocked_runner)
                )
                stack.enter_context(patch("aegis.jobs.diff.compute", return_value=[]))
                stack.enter_context(patch("aegis.jobs.diff.save", return_value=[]))
                with jobs._lock:
                    jobs._workers_accepting = True

                self.assertTrue(jobs.start_run_async(run_id))
                self.assertTrue(started.wait(1.0))
                with jobs._lock:
                    worker = jobs._threads[run_id]

                check = db.connect(self.path)
                try:
                    before = check.execute(
                        "SELECT status,lease_until,lease_token FROM task WHERE run_id=? AND kind='scan'",
                        (run_id,),
                    ).fetchone()
                    self.assertEqual(before["status"], "running")
                    self.assertGreater(before["lease_until"], time.time())
                    self.assertTrue(before["lease_token"])
                finally:
                    check.close()

                jobs.stop_scheduler(timeout=0.1)

                check = db.connect(self.path)
                try:
                    after = check.execute(
                        "SELECT status,lease_until,lease_token FROM task WHERE run_id=? AND kind='scan'",
                        (run_id,),
                    ).fetchone()
                    run = check.execute(
                        "SELECT status FROM scan_run WHERE id=?", (run_id,)
                    ).fetchone()
                    self.assertEqual(after["status"], "running")
                    self.assertEqual(after["lease_token"], before["lease_token"])
                    self.assertGreater(after["lease_until"], time.time())
                    self.assertEqual(run["status"], "running")
                finally:
                    check.close()
                self.assertTrue(worker.is_alive())

                release.set()
                worker.join(2.0)
                self.assertFalse(worker.is_alive())

            check = db.connect(self.path)
            try:
                task_status = check.execute(
                    "SELECT status FROM task WHERE run_id=? AND kind='scan'",
                    (run_id,),
                ).fetchone()["status"]
                run_status = check.execute(
                    "SELECT status FROM scan_run WHERE id=?", (run_id,)
                ).fetchone()["status"]
            finally:
                check.close()
            self.assertEqual(task_status, "done")
            self.assertEqual(run_status, "done")
        finally:
            release.set()
            if worker is not None:
                worker.join(2.0)
            with jobs._lock:
                jobs._workers_accepting = True
                jobs._threads.pop(run_id, None)
                jobs._cancel.pop(run_id, None)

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