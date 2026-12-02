import unittest
from aegis import db, scope
class T(unittest.TestCase):
    def setUp(self):
        self.c = db.connect(":memory:")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'domain','a.test','CANDIDATE')")
        self.c.execute("INSERT INTO asset(org_id,kind,value,scope) VALUES(1,'domain','b.test','VERIFIED')")
    def test_scope_labels_never_block_active_actions(self):
        self.assertEqual(scope.require_active(self.c, 1, "t", "probe"), "a.test")
        self.assertEqual(scope.require_active(self.c, 2, "t", "probe"), "b.test")
        self.assertEqual(
            [row[0] for row in self.c.execute("SELECT allowed FROM action_log ORDER BY id")],
            [1, 1],
        )
    def test_queue(self):
        db.enqueue(self.c, "x"); t = db.claim(self.c); self.assertEqual(t["kind"], "x"); self.assertIsNone(db.claim(self.c))
if __name__ == "__main__": unittest.main()
