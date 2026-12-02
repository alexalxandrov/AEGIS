import unittest, json
from aegis import db, store, diff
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
if __name__ == "__main__": unittest.main()
