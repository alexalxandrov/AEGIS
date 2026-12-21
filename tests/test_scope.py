import unittest
import time
from aegis import db as aegis_db, scope


class T(unittest.TestCase):
    def setUp(self):
        # Инициализация SQLite в памяти и создание таблиц по схеме
        from aegis.db import connect as connect_db, SCHEMA
        c = connect_db(":memory:")
        statements = [s.strip() for s in SCHEMA.strip().split(";") if s.strip()]
        for stmt in statements:
            c.execute(stmt)
        # Начальные данные: домены
        c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'domain','a.test','CANDIDATE')")
        c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'domain','b.test','VERIFIED')")
        self.c = c
        self.c.commit()

    def test_active_actions_require_verified_scope(self):
        # Asset 1 is CANDIDATE without explicit operator attestation — active action should be DENIED (requires VERIFIED)
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 1, "t", "probe")
        # Asset 2 is VERIFIED — active action allowed
        result = scope.require_active(self.c, 2, "t", "probe")
        self.assertEqual(result, "b.test")
        # Now mark asset 1 as OUT_OF_SCOPE — should fail
        aegis_db.set_scope(self.c, 1, "OUT_OF_SCOPE", actor="test", method="api")
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 1, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(len(log), 3)

    def test_queue(self):
        aegis_db.enqueue(self.c, "x"); t = aegis_db.claim(self.c); self.assertEqual(t["kind"], "x"); self.assertIsNone(aegis_db.claim(self.c))

    def test_ip_exclusion_ipv4_cidr_inside(self):
        # Asset inside CIDR exclusion — denied even for CANDIDATE (exclusion blocks active)
        # First insert exclusion, then CANDIDATE asset inside it
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.0.0/24','cidr','test cidr',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','192.168.1.100','CANDIDATE')")
        # With new logic: CANDIDATE requires VERIFIED for active, so it should be denied
        # But exclusion also blocks. Let's test that exclusion blocks regardless of scope:
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 3, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)

    def test_ip_exclusion_ipv4_cidr_outside(self):
        # Outside CIDR exclusion — but CANDIDATE requires VERIFIED for active probe
        # So active probe should be denied for CANDIDATE even if not excluded
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.0.0/24','cidr','test cidr',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','10.0.0.5','CANDIDATE')")
        # CANDIDATE without VERIFIED — active probe denied
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 4, "t", "probe")

    def test_ipv6_cidr_exclusion_inside(self):
        # Inside CIDR exclusion — denied
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'2001:db8::/32','cidr','test ipv6 cidr',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','2001:db8::1','CANDIDATE')")
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 5, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)

    def test_ipv6_cidr_exclusion_outside(self):
        # Outside CIDR exclusion — CANDIDATE requires VERIFIED for active
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'2001:db8::/32','cidr','test ipv6 cidr',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','2001:db8::100','CANDIDATE')")
        # CANDIDATE without VERIFIED — active probe denied
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 6, "t", "probe")

    def test_intersecting_cidrs(self):
        # Inside one of the overlapping exclusions — denied
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.0.0/23','cidr','test cidr 1',1234567890.0)")
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.2.0/24','cidr','test cidr 2',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','192.168.0.50','CANDIDATE')")
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 7, "t", "probe")
        # Outside all exclusions — CANDIDATE requires VERIFIED
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','10.0.0.5','CANDIDATE')")
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 8, "t", "probe")

    def test_point_ip_exclusion(self):
        # Point IP exclusion — denied
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.1.100','ip','point ip',1234567890.0)")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','192.168.1.100','CANDIDATE')")
        # CANDIDATE — active probe denied (requires VERIFIED)
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 9, "t", "probe")
        # Insert second CANDIDATE asset (not matching exclusion point)
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','192.168.1.200','CANDIDATE')")
        second_ip_id = self.c.execute("SELECT id FROM asset WHERE value='192.168.1.200'").fetchone()[0]
        # Even non-excluded CANDIDATE — active probe denied
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, second_ip_id, "t", "probe")

    def test_excluded_asset_cannot_set_verified(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'10.0.0.0/8','cidr','test cidr',1234567890.0)")
        # Создаем актив внутри исключающего диапазона
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','10.0.0.1','CANDIDATE')")
        new_asset_id = self.c.execute("SELECT id FROM asset WHERE value='10.0.0.1'").fetchone()[0]
        with self.assertRaises(scope.ScopeDenied):
            scope.set_scope(self.c, new_asset_id, "VERIFIED", actor="t", method="manual")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)

    def test_excluded_asset_cannot_set_other_states(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'10.0.0.0/8','cidr','test cidr',1234567890.0)")
        # Создаем актив внутри исключающего диапазона
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'ip','10.0.0.2','CANDIDATE')")
        new_asset_id = self.c.execute("SELECT id FROM asset WHERE value='10.0.0.2'").fetchone()[0]
        with self.assertRaises(scope.ScopeDenied):
            scope.set_scope(self.c, new_asset_id, "CANDIDATE", actor="t", method="manual")

    def test_active_action_with_verified(self):
        # VERIFIED asset — active probe allowed
        result = scope.require_active(self.c, 2, "t", "probe")
        self.assertEqual(result, "b.test")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 1)

    def test_active_action_with_non_verified(self):
        # CANDIDATE asset — active probe denied (requires VERIFIED)
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 1, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)

    def test_unknown_asset_id(self):
        # Unknown asset ID — denied
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 999, "t", "probe")
        log = [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")]
        self.assertEqual(log[-1], 0)


if __name__ == "__main__":
    unittest.main()
