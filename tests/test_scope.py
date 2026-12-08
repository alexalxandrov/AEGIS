import unittest
import time
from aegis import db, scope


class T(unittest.TestCase):
    def setUp(self):
        self.c = db.connect(":memory:")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'domain','a.test','CANDIDATE')")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'domain','b.test','VERIFIED')")

    def test_active_actions_require_verified_scope(self):
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 1, "t", "probe")
        self.assertEqual(scope.require_active(self.c, 2, "t", "probe"), "b.test")
        self.assertEqual(
            [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")],
            [0, 1],
        )

    def test_queue(self):
        db.enqueue(self.c, "x"); t = db.claim(self.c); self.assertEqual(t["kind"], "x"); self.assertIsNone(db.claim(self.c))

    def test_ip_exclusion_ipv4_cidr_inside(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.0.0/24','cidr','test cidr',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','192.168.1.100','CANDIDATE')")
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 3, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)

    def test_ip_exclusion_ipv4_cidr_outside(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.0.0/24','cidr','test cidr',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','10.0.0.5','CANDIDATE')")
        result = scope.require_active(self.c, 4, "t", "probe")
        self.assertEqual(result, "10.0.0.5")

    def test_ipv6_cidr_exclusion_inside(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'2001:db8::/32','cidr','test ipv6 cidr',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','2001:db8::1','CANDIDATE')")
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 5, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)

    def test_ipv6_cidr_exclusion_outside(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'2001:db8::/32','cidr','test ipv6 cidr',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','2001:db8::100','CANDIDATE')")
        result = scope.require_active(self.c, 6, "t", "probe")
        self.assertEqual(result, "2001:db8::100")

    def test_intersecting_cidrs(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.0.0/23','cidr','test cidr 1',1234567890.0)")
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.2.0/24','cidr','test cidr 2',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','192.168.0.50','CANDIDATE')")
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 7, "t", "probe")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','10.0.0.5','CANDIDATE')")
        result = scope.require_active(self.c, 8, "t", "probe")
        self.assertEqual(result, "10.0.0.5")

    def test_point_ip_exclusion(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.1.100','ip','point ip',1234567890.0)")
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 9, "t", "probe")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','192.168.1.200','CANDIDATE')")
        result = scope.require_active(self.c, 10, "t", "probe")
        self.assertEqual(result, "192.168.1.200")

    def test_excluded_asset_cannot_set_verified(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'10.0.0.0/8','cidr','test cidr',1234567890.0)")
        with self.assertRaises(scope.ScopeDenied):
            scope.set_scope(self.c, 11, "VERIFIED", actor="t", method="manual")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)

    def test_excluded_asset_cannot_set_other_states(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'10.0.0.0/8','cidr','test cidr',1234567890.0)")
        with self.assertRaises(scope.ScopeDenied):
            scope.set_scope(self.c, 12, "CANDIDATE", actor="t", method="manual")

    def test_active_action_with_verified(self):
        result = scope.require_active(self.c, 2, "t", "probe")
        self.assertEqual(result, "b.test")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 1)

    def test_active_action_with_non_verified(self):
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 1, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)

    def test_unknown_asset_id(self):
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 999, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)


if __name__ == "__main__":
    unittest.main()
