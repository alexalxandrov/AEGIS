import unittest
from aegis import db, store, diff
class T(unittest.TestCase):
    def test_flow(self):
        c = db.connect(":memory:"); c.execute("INSERT INTO organization(name) VALUES('o')")
        a, _ = store.upsert_asset(c, 1, "ip", "8.8.8.8", scope="VERIFIED")
        store.observe(c, a, "intel", "internetdb", {"ports": [80]}); diff.save(c, diff.compute(c, 1, 0))
        diff.mark_baseline(c, 1)
        self.assertEqual(diff.visible(c, diff.compute(c, 1, 0)), [])          # baseline скрыт
        store.observe(c, a, "intel", "internetdb", {"ports": [80, 23]})
        ev = diff.visible(c, diff.compute(c, 1, 0)); self.assertEqual([e["kind"] for e in ev], ["NEW_PORT"])
        diff.save(c, ev); self.assertEqual(diff.risk(c, 1)[0], 20)
        c.execute("UPDATE finding SET state='accepted' WHERE kind='NEW_PORT'"); self.assertEqual(diff.risk(c, 1)[0], 0)

    def test_inventory_baseline_hides_old_assets_without_findings(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('o')")
        store.upsert_asset(c, 1, "domain", "existing.example")
        diff.mark_baseline(c, 1)
        events = diff.compute(c, 1, 0)
        self.assertFalse(any(event["kind"] == "NEW_ASSET" for event in events))

        store.upsert_asset(c, 1, "domain", "new.example")
        events = diff.compute(c, 1, 0)
        new_assets = [event["text"] for event in events if event["kind"] == "NEW_ASSET"]
        self.assertEqual(new_assets, ["новый актив domain new.example"])

    def test_scope_labels_do_not_suppress_risk(self):
        c = db.connect(":memory:")
        for ip, label in (("1.1.1.1", "THIRD_PARTY"), ("8.8.8.8", "OUT_OF_SCOPE")):
            asset_id, _ = store.upsert_asset(c, 1, "ip", ip, scope=label)
            c.execute(
                "INSERT INTO finding(asset_id,kind,severity,state) VALUES(?,?,?,?)",
                (asset_id, "X", "critical", "open"),
            )
        self.assertEqual(diff.risk(c, 1)[0], 80)
if __name__ == "__main__": unittest.main()
