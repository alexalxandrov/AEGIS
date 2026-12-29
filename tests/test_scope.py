import unittest
from aegis import db, scope


class ScopeTests(unittest.TestCase):
    def setUp(self):
        c = db.connect(':memory:')
        for stmt in db.SCHEMA.strip().split(';'):
            stmt = stmt.strip()
            if stmt:
                c.execute(stmt)
        c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'domain','candidate.test','CANDIDATE')")
        c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'domain','verified.test','VERIFIED')")
        c.commit()
        self.c = c

    def _asset(self, kind, value, asset_scope='CANDIDATE'):
        cur = self.c.execute(
            "INSERT INTO asset(org_id,kind,value,scope) VALUES(1,?,?,?)",
            (kind, value, asset_scope),
        )
        self.c.commit()
        return cur.lastrowid

    def test_successful_scope_change_is_audited_in_caller_transaction(self):
        asset_id = self._asset("domain", "audit.test", "CANDIDATE")
        scope.set_scope(
            self.c,
            asset_id,
            scope.VERIFIED,
            ai_decision="operator",
            method="manual",
            note="operator-approved",
        )
        event = self.c.execute(
            "SELECT actor,action,target,allowed,reason FROM action_log "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(event["actor"], "operator")
        self.assertEqual(event["action"], "set_scope")
        self.assertEqual(event["target"], "audit.test")
        self.assertEqual(event["allowed"], 1)
        self.assertIn("CANDIDATE -> VERIFIED", event["reason"])

        # Both the state transition and its audit row belong to this transaction.
        self.c.rollback()
        state = self.c.execute(
            "SELECT scope FROM asset WHERE id=?", (asset_id,)
        ).fetchone()["scope"]
        audit_count = self.c.execute(
            "SELECT COUNT(*) FROM action_log WHERE action='set_scope'"
        ).fetchone()[0]
        decision_count = self.c.execute(
            "SELECT COUNT(*) FROM scope_decision WHERE asset_id=?", (asset_id,)
        ).fetchone()[0]
        self.assertEqual(state, "CANDIDATE")
        self.assertEqual(audit_count, 0)
        self.assertEqual(decision_count, 0)

    def test_active_requires_verified(self):
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 1, 'test', 'probe')
        self.assertEqual(scope.require_active(self.c, 2, 'test', 'probe'), 'verified.test')

    def test_unknown_asset(self):
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 99999, 'test', 'probe')

    def test_scope_action_log_uses_caller_connection(self):
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, 1, "test", "probe")
        row = self.c.execute(
            "SELECT action,target,allowed FROM action_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["action"], "probe")
        self.assertEqual(row["target"], "candidate.test")
        self.assertEqual(row["allowed"], 0)

    def test_ipv4_cidr_inside_and_outside(self):
        db.add_exclusion(self.c, 1, 'cidr', '192.168.0.0/24', 'test') if hasattr(db, 'add_exclusion') else self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.0.0/24','cidr','test',123)")
        inside = self._asset('ip', '192.168.0.50', 'VERIFIED')
        outside = self._asset('ip', '10.0.0.5', 'VERIFIED')
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, inside, 'test', 'probe')
        self.assertEqual(scope.require_active(self.c, outside, 'test', 'probe'), '10.0.0.5')

    def test_ipv6_cidr_inside_and_outside(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'2001:db8::/32','cidr','test',123)")
        inside = self._asset('ip', '2001:db8::1', 'VERIFIED')
        outside = self._asset('ip', '2001:db9::1', 'VERIFIED')
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, inside, 'test', 'probe')
        self.assertEqual(scope.require_active(self.c, outside, 'test', 'probe'), '2001:db9::1')

    def test_point_ip_exclusion(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.1.100','ip','point',123)")
        excluded = self._asset('ip', '192.168.1.100', 'VERIFIED')
        allowed = self._asset('ip', '192.168.1.101', 'VERIFIED')
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, excluded, 'test', 'probe')
        self.assertEqual(scope.require_active(self.c, allowed, 'test', 'probe'), '192.168.1.101')

    def test_intersecting_cidrs(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.0.0/23','cidr','test',123)")
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'192.168.2.0/24','cidr','test',123)")
        inside = self._asset('ip', '192.168.1.50', 'VERIFIED')
        outside = self._asset('ip', '10.0.0.5', 'VERIFIED')
        with self.assertRaises(scope.ScopeDenied):
            scope.require_active(self.c, inside, 'test', 'probe')
        self.assertEqual(scope.require_active(self.c, outside, 'test', 'probe'), '10.0.0.5')

    def test_excluded_asset_cannot_be_verified_or_change_scope(self):
        self.c.execute("INSERT INTO exclusion(org_id,pattern,kind,note,created) VALUES(1,'10.0.0.0/8','cidr','test',123)")
        asset_id = self._asset('ip', '10.1.0.1', 'CANDIDATE')
        for state in ('VERIFIED', 'CANDIDATE', 'THIRD_PARTY', 'OUT_OF_SCOPE'):
            with self.assertRaises(scope.ScopeDenied):
                scope.set_scope(self.c, asset_id, state, ai_decision='test', method='manual')

    def test_queue(self):
        db.enqueue(self.c, 'x')
        task = db.claim(self.c)
        self.assertEqual(task['kind'], 'x')
        self.assertIsNone(db.claim(self.c))


if __name__ == '__main__':
    unittest.main()
