import unittest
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
if __name__ == "__main__": unittest.main()
