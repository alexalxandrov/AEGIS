import unittest, json, time, ast, inspect
from aegis.finding_rules import get_rule, is_source_diagnostic, resolve_classification, registered_rule_kinds
from aegis import db, store, diff
def _literal_event_kinds(*functions):
    """Extract statically declared finding kinds from current diff producers."""
    kinds = set()
    for function in functions:
        tree = ast.parse(inspect.getsource(function))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Return)
                and isinstance(node.value, ast.Tuple)
                and node.value.elts
                and isinstance(node.value.elts[0], ast.Constant)
                and isinstance(node.value.elts[0].value, str)
            ):
                kinds.add(node.value.elts[0].value)
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value == "kind"
                        and isinstance(value, ast.Constant)
                        and isinstance(value.value, str)
                    ):
                        kinds.add(value.value)
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "add"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                kinds.add(node.args[0].value)
    return kinds


class T(unittest.TestCase):
    def test_diff(self):
        c = db.connect(":memory:"); c.execute("INSERT INTO organization(name) VALUES('o')")
        a, _ = store.upsert_asset(c, 1, "ip", "8.8.8.8")
        store.observe(c, a, "intel", "internetdb", {"ports": [80]})
        c.execute("UPDATE observation SET first_seen=1000"); c.execute("UPDATE asset SET first_seen=1000")
        store.observe(c, a, "intel", "internetdb", {"ports": [80, 3389]})
        ev = diff.compute(c, 1, 2000)
        self.assertEqual([e["kind"] for e in ev], ["NEW_PORT"]); self.assertEqual(len(diff.save(c, ev)), 1); self.assertEqual(len(diff.save(c, ev)), 0)
    def test_empty_no_history(self):
        c = db.connect(":memory:"); a, _ = store.upsert_asset(c, 1, "domain", "x.com")
        self.assertFalse(store.observe(c, a, "dns", "dns_MX", [])); self.assertTrue(store.observe(c, a, "dns", "dns_MX", ["m.x.com"]))
        self.assertTrue(store.observe(c, a, "dns", "dns_MX", []))  # исчезла запись — фиксируем
    def test_expiry_carries_the_observation_that_proves_it(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        a, _ = store.upsert_asset(c, 1, "domain", "x.com")
        store.observe(c, a, "intel", "rdap", {"expires": "2020-01-01T00:00:00Z", "ns": []})
        event = diff.static_checks(c, 1)[0]
        observation = c.execute(
            "SELECT id FROM observation WHERE asset_id=? AND key='rdap'", (a,)
        ).fetchone()
        self.assertEqual(event["severity"], "critical")
        self.assertEqual(event["obs"], [observation["id"]])

    def test_unchecked_email_policy_does_not_create_absence_findings(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        a, _ = store.upsert_asset(c, 1, "domain", "x.com")
        c.execute("INSERT INTO seed(org_id,kind,value,verified) VALUES(1,'domain','x.com',0)")
        self.assertEqual(diff.static_checks(c, 1), [])

    def test_absent_email_policy_is_backed_by_negative_observations(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        a, _ = store.upsert_asset(c, 1, "domain", "x.com")
        c.execute("INSERT INTO seed(org_id,kind,value,verified) VALUES(1,'domain','x.com',0)")
        store.observe(c, a, "email", "spf", {"status": "missing"}, allow_empty=True)
        store.observe(c, a, "email", "dmarc", {"status": "missing"}, allow_empty=True)
        events = {event["kind"]: event for event in diff.static_checks(c, 1)}
        self.assertEqual(set(events), {"NO_SPF", "NO_DMARC"})
        for event in events.values():
            self.assertEqual(len(event["obs"]), 1)
            self.assertIsNotNone(c.execute(
                "SELECT 1 FROM observation WHERE id=? AND asset_id=?",
                (event["obs"][0], a),
            ).fetchone())

    def test_findings_without_same_asset_observation_are_not_persisted(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        first, _ = store.upsert_asset(c, 1, "domain", "one.example")
        second, _ = store.upsert_asset(c, 1, "domain", "two.example")
        store.observe(c, first, "dns", "dns_A", ["192.0.2.1"])
        foreign_id = c.execute(
            "SELECT id FROM observation WHERE asset_id=?", (first,)
        ).fetchone()["id"]
        events = [
            {"asset_id": second, "kind": "FORGED", "severity": "high",
             "text": "foreign evidence", "obs": [foreign_id]},
            {"asset_id": first, "kind": "BOOL_ID", "severity": "high",
             "text": "boolean is not an observation ID", "obs": [True]},
            {"asset_id": first, "kind": "FLOAT_ID", "severity": "high",
             "text": "float is not an observation ID", "obs": [float(foreign_id)]},
            {"asset_id": first, "kind": "UNBACKED", "severity": "info",
             "text": "no evidence", "obs": []},
        ]
        self.assertEqual(diff.save(c, events), [])
        self.assertEqual(c.execute("SELECT COUNT(*) FROM finding").fetchone()[0], 0)

    def test_finding_identity_deduplicates_and_reopens_on_new_evidence(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "identity.example")

        def evidence(value):
            return c.execute(
                """INSERT INTO observation(
                       asset_id,source,key,value,first_seen,last_confirmed
                   ) VALUES(?,'test','condition',?, ?, ?)""",
                (asset_id, json.dumps(value), time.time(), time.time()),
            ).lastrowid

        first_observation = evidence({"present": True, "marker": 1})
        event = {
            "asset_id": asset_id, "kind": "TEST_CONDITION",
            "severity": "high", "text": "Condition present",
            "obs": [first_observation],
        }
        first = diff.save(c, [event])
        self.assertEqual(len(first), 1)
        finding_id = first[0]["finding_id"]
        self.assertEqual(first[0]["occurrence_count"], 1)
        self.assertEqual(diff.save(c, [event]), [])

        second_observation = evidence({"present": True, "marker": 2})
        changed = diff.save(c, [{
            **event, "obs": [second_observation],
            "text": "Condition still present with new evidence",
        }])
        self.assertEqual(len(changed), 1)
        self.assertEqual(changed[0]["finding_id"], finding_id)
        self.assertFalse(changed[0]["reopened"])
        row = c.execute(
            "SELECT state,occurrence_count,obs_ids,identity_key,rule_version FROM finding WHERE id=?",
            (finding_id,),
        ).fetchone()
        self.assertEqual(row["state"], "open")
        self.assertEqual(row["occurrence_count"], 1)
        self.assertEqual(json.loads(row["obs_ids"]), [second_observation])
        self.assertTrue(row["identity_key"])
        self.assertEqual(row["rule_version"], "1")
        latest_event = c.execute(
            "SELECT event_type,obs_ids,identity_key,rule_version FROM finding_event "
            "WHERE finding_id=? ORDER BY id DESC LIMIT 1",
            (finding_id,),
        ).fetchone()
        self.assertEqual(latest_event["event_type"], "evidence_updated")
        self.assertEqual(json.loads(latest_event["obs_ids"]), [second_observation])
        self.assertEqual(latest_event["identity_key"], row["identity_key"])

        c.execute(
            "UPDATE finding SET state='resolved',note='Condition cleared' WHERE id=?",
            (finding_id,),
        )
        third_observation = evidence({"present": True, "marker": 3})
        recurrence = diff.save(c, [{
            **event, "obs": [third_observation],
            "text": "Condition recurred",
        }])
        self.assertEqual(len(recurrence), 1)
        self.assertEqual(recurrence[0]["finding_id"], finding_id)
        self.assertTrue(recurrence[0]["reopened"])
        self.assertEqual(recurrence[0]["occurrence_count"], 2)
        row = c.execute(
            "SELECT state,occurrence_count,obs_ids FROM finding WHERE id=?",
            (finding_id,),
        ).fetchone()
        self.assertEqual(row["state"], "open")
        self.assertEqual(row["occurrence_count"], 2)
        self.assertEqual(json.loads(row["obs_ids"]), [third_observation])
        latest_event = c.execute(
            "SELECT event_type,occurrence_count,rule_version FROM finding_event "
            "WHERE finding_id=? ORDER BY id DESC LIMIT 1",
            (finding_id,),
        ).fetchone()
        self.assertEqual(latest_event["event_type"], "reopened")
        self.assertEqual(latest_event["occurrence_count"], 2)
        self.assertEqual(latest_event["rule_version"], "1")

    def test_same_rule_identity_can_separate_distinct_instances(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "ip", "192.0.2.50")
        ids = [
            c.execute(
                """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
                   VALUES(?,'test','ports',?,1,1)""",
                (asset_id, json.dumps({"port": port})),
            ).lastrowid
            for port in (80, 443)
        ]
        common = {
            "asset_id": asset_id, "kind": "OPEN_SERVICE",
            "severity": "medium", "text": "Open service",
        }
        first = diff.save(c, [{
            **common, "identity": {"port": 80}, "obs": [ids[0]],
        }])
        second = diff.save(c, [{
            **common, "identity": {"port": 443}, "obs": [ids[1]],
        }])
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        self.assertNotEqual(first[0]["finding_id"], second[0]["finding_id"])
        self.assertEqual(
            c.execute("SELECT COUNT(*) FROM finding WHERE asset_id=?", (asset_id,)).fetchone()[0],
            2,
        )

    def test_accepted_and_false_positive_findings_remain_suppressed(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "suppressed.example")
        first_observation = c.execute(
            """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
               VALUES(?,'test','marker','1',1,1)""",
            (asset_id,),
        ).lastrowid
        event = {
            "asset_id": asset_id, "kind": "SUPPRESSED_RULE",
            "severity": "high", "text": "Suppression test",
            "obs": [first_observation],
        }
        first = diff.save(c, [event])
        finding_id = first[0]["finding_id"]
        for state in ("accepted", "false_positive"):
            c.execute("UPDATE finding SET state=? WHERE id=?", (state, finding_id))
            next_observation = c.execute(
                """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
                   VALUES(?,'test','marker',?,2,2)""",
                (asset_id, str(state)),
            ).lastrowid
            self.assertEqual(
                diff.save(c, [{**event, "obs": [next_observation]}]),
                [],
            )
            self.assertEqual(
                c.execute("SELECT state FROM finding WHERE id=?", (finding_id,)).fetchone()["state"],
                state,
            )
        self.assertEqual(
            c.execute("SELECT COUNT(*) FROM finding WHERE asset_id=?", (asset_id,)).fetchone()[0],
            1,
        )

    def test_legacy_finding_backfill_preserves_duplicates_and_assigns_one_identity(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "legacy.example")
        first_id = c.execute(
            """INSERT INTO finding(asset_id,kind,severity,state,obs_ids,created,text)
               VALUES(?,'LEGACY_RULE','high','open','[]',1,'older legacy row')""",
            (asset_id,),
        ).lastrowid
        second_id = c.execute(
            """INSERT INTO finding(asset_id,kind,severity,state,obs_ids,created,text)
               VALUES(?,'LEGACY_RULE','high','resolved','[]',2,'newer legacy row')""",
            (asset_id,),
        ).lastrowid
        assetless_id = c.execute(
            """INSERT INTO finding(asset_id,kind,severity,state,obs_ids,created,text)
               VALUES(NULL,'LEGACY_RULE','info','open','[]',3,'assetless legacy row')"""
        ).lastrowid
        db._ensure_finding_identity(c)
        rows = c.execute(
            "SELECT id,identity_key FROM finding WHERE asset_id=? ORDER BY id",
            (asset_id,),
        ).fetchall()
        self.assertEqual(len(rows), 2)
        identified = [row for row in rows if row["identity_key"]]
        self.assertEqual(len(identified), 1)
        self.assertEqual(identified[0]["id"], first_id)
        self.assertIsNone(next(row["identity_key"] for row in rows if row["id"] == second_id))
        self.assertIsNone(
            c.execute("SELECT identity_key FROM finding WHERE id=?", (assetless_id,)).fetchone()["identity_key"]
        )


    def test_compute_creates_one_identity_per_new_port(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "ip", "192.0.2.80")
        store.observe(
            c, asset_id, "intel", "internetdb", {"ports": []}, allow_empty=True
        )
        c.execute("UPDATE observation SET first_seen=1000")
        store.observe(
            c, asset_id, "intel", "internetdb", {"ports": [80, 443]},
            allow_empty=True,
        )
        c.execute("UPDATE observation SET first_seen=2000 WHERE id=(SELECT MAX(id) FROM observation)")
        events = [
            event for event in diff.compute(c, 1, 2000)
            if event["kind"] == "NEW_PORT"
        ]
        self.assertEqual(len(events), 2)
        self.assertEqual(
            {event["identity"]["port"] for event in events},
            {80, 443},
        )
        saved = diff.save(c, events)
        self.assertEqual(len(saved), 2)
        self.assertEqual(len({item["finding_id"] for item in saved}), 2)
        self.assertEqual(diff.save(c, events), [])


    def test_visible_suppresses_same_evidence_and_false_positive_by_identity(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "visible.example")
        first_observation = c.execute(
            """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
               VALUES(?,'test','marker','1',1,1)""",
            (asset_id,),
        ).lastrowid
        event = {
            "asset_id": asset_id, "kind": "VISIBLE_RULE",
            "severity": "medium", "text": "Visibility test",
            "obs": [first_observation],
        }
        diff.save(c, [event])
        self.assertEqual(diff.visible(c, [event]), [])

        second_observation = c.execute(
            """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
               VALUES(?,'test','marker','2',2,2)""",
            (asset_id,),
        ).lastrowid
        changed = {**event, "obs": [second_observation]}
        self.assertEqual(diff.visible(c, [changed]), [changed])
        finding_id = c.execute(
            "SELECT id FROM finding WHERE asset_id=? AND kind='VISIBLE_RULE'",
            (asset_id,),
        ).fetchone()["id"]
        c.execute(
            "UPDATE finding SET state='false_positive' WHERE id=?",
            (finding_id,),
        )
        self.assertEqual(diff.visible(c, [changed]), [])


    def test_same_evidence_updates_details_and_rule_version_in_place(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "details.example")
        observation_id = c.execute(
            """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
               VALUES(?,'test','marker','"stable"',1,1)""",
            (asset_id,),
        ).lastrowid
        event = {
            "asset_id": asset_id, "kind": "DETAIL_RULE",
            "severity": "medium", "text": "Original detail",
            "obs": [observation_id],
        }
        initial = diff.save(c, [event])
        finding_id = initial[0]["finding_id"]

        changed = diff.save(c, [{
            **event, "severity": "critical", "text": "Updated detail",
        }])
        self.assertEqual(len(changed), 1)
        self.assertEqual(changed[0]["finding_id"], finding_id)
        self.assertFalse(changed[0]["reopened"])
        row = c.execute(
            "SELECT state,severity,text,rule_version,occurrence_count,obs_ids "
            "FROM finding WHERE id=?",
            (finding_id,),
        ).fetchone()
        self.assertEqual(row["state"], "open")
        self.assertEqual(row["severity"], "critical")
        self.assertEqual(row["text"], "Updated detail")
        self.assertEqual(row["rule_version"], "1")
        self.assertEqual(row["occurrence_count"], 1)
        self.assertEqual(json.loads(row["obs_ids"]), [observation_id])
        latest = c.execute(
            "SELECT event_type,severity,text,rule_version FROM finding_event "
            "WHERE finding_id=? ORDER BY id DESC LIMIT 1",
            (finding_id,),
        ).fetchone()
        self.assertEqual(latest["event_type"], "details_updated")
        self.assertEqual(latest["severity"], "critical")
        self.assertEqual(latest["text"], "Updated detail")

        revised_rule = diff.save(c, [{
            **event, "severity": "critical", "text": "Updated detail",
            "rule_version": "2",
        }])
        self.assertEqual(len(revised_rule), 1)
        self.assertEqual(revised_rule[0]["finding_id"], finding_id)
        self.assertEqual(
            c.execute(
                "SELECT rule_version FROM finding WHERE id=?", (finding_id,)
            ).fetchone()["rule_version"],
            "2",
        )
        latest = c.execute(
            "SELECT event_type,severity,text,rule_version FROM finding_event "
            "WHERE finding_id=? ORDER BY id DESC LIMIT 1",
            (finding_id,),
        ).fetchone()
        self.assertEqual(latest["event_type"], "rule_updated")
        self.assertEqual(latest["rule_version"], "2")
        self.assertEqual(diff.save(c, [{
            **event, "severity": "critical", "text": "Updated detail",
            "rule_version": "2",
        }]), [])


    def test_observation_ttl_is_optional_and_never_infers_expiry_without_source_ttl(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "ttl.example")

        self.assertEqual(
            store.freshness_status(None, 60, as_of=100)["status"], "unknown"
        )
        self.assertEqual(
            store.freshness_status(100, None, as_of=200)["status"], "unknown"
        )
        self.assertEqual(
            store.freshness_status(100, 30, as_of=129)["status"], "fresh"
        )
        self.assertEqual(
            store.freshness_status(100, 30, as_of=130)["status"], "expired"
        )
        self.assertEqual(
            store.freshness_status(100, 0, as_of=100)["status"], "expired"
        )

        self.assertTrue(
            store.observe(c, asset_id, "dns", "A", ["192.0.2.10"], ttl=120)
        )
        first = c.execute(
            "SELECT ttl,last_confirmed FROM observation WHERE asset_id=?",
            (asset_id,),
        ).fetchone()
        self.assertEqual(first["ttl"], 120)
        previous_confirmation = first["last_confirmed"]

        # Same evidence refreshes confirmation but preserves an existing TTL
        # when an adapter does not provide a replacement value.
        self.assertFalse(
            store.observe(c, asset_id, "dns", "A", ["192.0.2.10"])
        )
        refreshed = c.execute(
            "SELECT ttl,last_confirmed FROM observation WHERE asset_id=?",
            (asset_id,),
        ).fetchone()
        self.assertEqual(refreshed["ttl"], 120)
        self.assertGreaterEqual(refreshed["last_confirmed"], previous_confirmation)

        # A source-provided replacement TTL updates the existing observation.
        self.assertFalse(
            store.observe(c, asset_id, "dns", "A", ["192.0.2.10"], ttl=60)
        )
        self.assertEqual(
            c.execute("SELECT ttl FROM observation WHERE asset_id=?", (asset_id,)).fetchone()["ttl"],
            60,
        )

        # New evidence without a new TTL becomes unknown rather than inheriting
        # a potentially unrelated expiry from the previous value.
        self.assertTrue(
            store.observe(c, asset_id, "dns", "A", ["192.0.2.11"])
        )
        current = c.execute(
            "SELECT ttl FROM observation WHERE asset_id=? ORDER BY id DESC LIMIT 1",
            (asset_id,),
        ).fetchone()
        self.assertIsNone(current["ttl"])
        self.assertEqual(
            store.freshness_status(time.time(), current["ttl"])["status"],
            "unknown",
        )

        for invalid_ttl in (-1, float("inf"), True):
            with self.assertRaises(ValueError):
                store.observe(
                    c, asset_id, "dns", "invalid", "x", ttl=invalid_ttl
                )


    def test_finding_classification_uses_catalogue_and_keeps_unknown_unclassified(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "classification.example")

        def evidence(key, value):
            return c.execute(
                """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
                   VALUES(?,'test',?,?,1,1)""",
                (asset_id, key, json.dumps(value)),
            ).lastrowid

        fact_observation = evidence("dns_A", ["192.0.2.1"])
        warning_observation = evidence("internetdb", {"ports": [443]})
        unknown_observation = evidence("legacy_custom_rule", {"signal": True})
        hypothesis_observation = evidence("ai_signal", {"possible": True})

        fact = diff.save(c, [{
            "asset_id": asset_id, "kind": "DNS_CHANGE",
            "severity": "medium", "text": "DNS set changed",
            "obs": [fact_observation],
        }])[0]
        warning = diff.save(c, [{
            "asset_id": asset_id, "kind": "NEW_PORT",
            "severity": "high", "text": "New port 443",
            "identity": {"port": 443}, "obs": [warning_observation],
        }])[0]
        unknown = diff.save(c, [{
            "asset_id": asset_id, "kind": "LEGACY_CUSTOM_RULE",
            "severity": "info", "text": "Unknown legacy rule",
            "obs": [unknown_observation],
        }])[0]
        hypothesis = diff.save(c, [{
            "asset_id": asset_id, "kind": "AI_SUGGESTION",
            "severity": "low", "text": "Possible relationship",
            "is_hypothesis": True, "obs": [hypothesis_observation],
        }])[0]

        self.assertEqual(
            (fact["classification"], fact["proof_class"], fact["is_hypothesis"]),
            ("fact", "source_observation", False),
        )
        self.assertEqual(
            (warning["classification"], warning["proof_class"]),
            ("warning", "rule_derived_from_observation"),
        )
        self.assertEqual(
            (unknown["classification"], unknown["proof_class"]),
            ("unclassified", "unclassified"),
        )
        self.assertEqual(
            (hypothesis["classification"], hypothesis["proof_class"], hypothesis["is_hypothesis"]),
            ("hypothesis", "inferred", True),
        )
        rows = c.execute(
            "SELECT kind,classification,proof_class,is_hypothesis FROM finding ORDER BY id"
        ).fetchall()
        self.assertEqual(len(rows), 4)
        self.assertEqual(
            [row["classification"] for row in rows],
            ["fact", "warning", "unclassified", "hypothesis"],
        )
        latest = c.execute(
            "SELECT classification,proof_class FROM finding_event "
            "WHERE finding_id=? ORDER BY id DESC LIMIT 1",
            (hypothesis["finding_id"],),
        ).fetchone()
        self.assertEqual(latest["classification"], "hypothesis")
        self.assertEqual(latest["proof_class"], "inferred")
        self.assertEqual(get_rule("new_port").classification, "warning")

    def test_source_diagnostics_are_not_persisted_as_target_findings(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "source-error.example")
        diagnostic = {
            "asset_id": asset_id,
            "kind": "source_diagnostic",
            "classification": "source_diagnostic",
            "severity": "high",
            "text": "DNS resolver timed out",
            "obs": [],
        }
        self.assertTrue(is_source_diagnostic(diagnostic))
        self.assertEqual(diff.save(c, [diagnostic]), [])
        self.assertEqual(
            c.execute("SELECT COUNT(*) FROM finding WHERE asset_id=?", (asset_id,)).fetchone()[0],
            0,
        )
        self.assertEqual(
            c.execute("SELECT COUNT(*) FROM finding_event").fetchone()[0],
            0,
        )

    def test_invalid_finding_classification_is_rejected(self):
        with self.assertRaises(ValueError):
            resolve_classification("DNS_CHANGE", classification="diagnostic")
        with self.assertRaises(ValueError):
            resolve_classification("DNS_CHANGE", classification="exploit")
        with self.assertRaises(ValueError):
            resolve_classification("DNS_CHANGE", is_hypothesis="yes")
        with self.assertRaises(ValueError):
            resolve_classification("CUSTOM_RULE", classification="warning")
        with self.assertRaises(ValueError):
            resolve_classification(
                "CUSTOM_RULE", classification="fact",
                proof_class="source_observation",
            )
        self.assertEqual(
            resolve_classification("CUSTOM_RULE"),
            {
                "classification": "unclassified",
                "proof_class": "unclassified",
                "rule_version": "1",
                "is_hypothesis": False,
            },
        )
        self.assertEqual(
            resolve_classification(
                "CUSTOM_RULE", is_hypothesis=True
            )["proof_class"],
            "inferred",
        )
        with self.assertRaises(ValueError):
            resolve_classification("DNS_CHANGE", classification="warning")
        with self.assertRaises(ValueError):
            resolve_classification("NEW_PORT", classification="fact")
        with self.assertRaises(ValueError):
            resolve_classification("DNS_CHANGE", proof_class="inferred")
        self.assertEqual(
            resolve_classification(
                "DNS_CHANGE", classification="unclassified"
            )["proof_class"],
            "unclassified",
        )


    def test_port_closures_and_new_vulns_keep_per_instance_identity(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "ip", "192.0.2.90")
        store.observe(
            c, asset_id, "intel", "internetdb",
            {"ports": [80, 443], "vulns": []}, allow_empty=True,
        )
        c.execute("UPDATE observation SET first_seen=1000")
        store.observe(
            c, asset_id, "intel", "internetdb",
            {
                "ports": [80, 8080],
                "vulns": ["CVE-2024-1111", "CVE-2024-2222"],
            },
            allow_empty=True,
        )
        c.execute(
            "UPDATE observation SET first_seen=2000 WHERE id=(SELECT MAX(id) FROM observation)"
        )
        events = diff.compute(c, 1, 2000)
        identities = {
            event["kind"]: event.get("identity") for event in events
        }
        self.assertEqual(identities["NEW_PORT"], {"port": 8080})
        self.assertEqual(identities["PORT_CLOSED"], {"port": 443})
        vuln_ids = {
            event["identity"]["cve"] for event in events
            if event["kind"] == "NEW_VULN"
        }
        self.assertEqual(vuln_ids, {"CVE-2024-1111", "CVE-2024-2222"})
        saved = diff.save(c, events)
        self.assertEqual(len(saved), 4)
        self.assertEqual(len({item["finding_id"] for item in saved}), 4)
        self.assertEqual(
            c.execute(
                "SELECT COUNT(*) FROM finding WHERE asset_id=? AND kind='NEW_VULN'",
                (asset_id,),
            ).fetchone()[0],
            2,
        )
        self.assertEqual(diff.save(c, events), [])

    def test_multiple_removed_security_headers_have_independent_identity(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "headers.example")
        store.observe(
            c, asset_id, "http_tls", "http_443",
            {"status": 200, "sec": {
                "hsts": True, "x_frame_options": True,
            }},
            allow_empty=True,
        )
        c.execute("UPDATE observation SET first_seen=1000")
        store.observe(
            c, asset_id, "http_tls", "http_443",
            {"status": 200, "sec": {
                "hsts": False, "x_frame_options": False,
            }},
            allow_empty=True,
        )
        c.execute(
            "UPDATE observation SET first_seen=2000 WHERE id=(SELECT MAX(id) FROM observation)"
        )
        events = [
            event for event in diff.compute(c, 1, 2000)
            if event["kind"] == "HEADER_REMOVED"
        ]
        self.assertEqual(
            {event["identity"]["header"] for event in events},
            {"hsts", "x_frame_options"},
        )
        saved = diff.save(c, events)
        self.assertEqual(len(saved), 2)
        self.assertEqual(len({item["finding_id"] for item in saved}), 2)
        self.assertEqual(diff.save(c, events), [])


    def test_rule_catalog_covers_every_current_diff_producer(self):
        expected = {
            "DNS_NEW", "DNS_CHANGE", "NS_CHANGE", "MX_CHANGE", "TXT_CHANGE",
            "CNAME_CHANGE", "PORTS_SEEN", "NEW_PORT", "PORT_CLOSED", "NEW_VULN",
            "ASN_CHANGE", "RDAP_NS_CHANGE", "RDAP_STATUS", "CERT_ISSUER_CHANGE",
            "CERT_CHANGE", "HEADER_REMOVED", "HTTP_STATUS_CHANGE", "SERVER_CHANGE",
            "NEW_CERTS", "DNS_A_PRESENT", "DNS_AAAA_PRESENT", "NO_SPF", "NO_DMARC",
            "DOMAIN_EXPIRING", "TLS_INVALID", "CERT_EXPIRING", "NO_HSTS",
            "NO_HTTPS_REDIRECT", "NEW_ASSET",
        }
        self.assertEqual(set(diff.PRODUCER_RULE_KINDS), expected)
        self.assertEqual(set(diff.PRODUCER_RULE_KINDS), set(registered_rule_kinds()))

    def test_rule_catalog_covers_static_event_producers_by_ast(self):
        literal_kinds = _literal_event_kinds(
            diff.classify, diff.static_checks, diff.compute
        )
        self.assertTrue(
            literal_kinds <= set(diff.PRODUCER_RULE_KINDS),
            f"Unregistered static finding producers: {sorted(literal_kinds - set(diff.PRODUCER_RULE_KINDS))}",
        )
        self.assertEqual(
            set(diff.PRODUCER_RULE_KINDS), set(registered_rule_kinds())
        )
        # These two producers deliberately construct their kind from a
        # validated RR type rather than a literal event dictionary.
        self.assertTrue({
            "DNS_A_PRESENT", "DNS_AAAA_PRESENT"
        } <= set(diff.PRODUCER_RULE_KINDS))

    def test_diff_save_rejects_unregistered_rule_self_promotion(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "unregistered.example")
        observation_id = c.execute(
            """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
               VALUES(?,'test','custom','1',1,1)""",
            (asset_id,),
        ).lastrowid
        with self.assertRaises(ValueError):
            diff.save(c, [{
                "asset_id": asset_id, "kind": "CUSTOM_RULE",
                "classification": "fact", "proof_class": "source_observation",
                "severity": "critical", "text": "Self-promoted rule",
                "obs": [observation_id],
            }])
        self.assertEqual(
            c.execute("SELECT COUNT(*) FROM finding").fetchone()[0], 0
        )

if __name__ == "__main__": unittest.main()
