# tests/test_engine.py
import os
import tempfile
import sqlite3
import json
import unittest

from aegis.engine import AEGISEngine
from aegis.tentacles.base import BaseTentacle


class DummyTentacle(BaseTentacle):
    name = "dummy"
    def run(self, target):
        return {"dummy_key": f"processed {target}"}


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.engine = AEGISEngine(self.db_path)
        self.engine.register_tentacle("dummy", DummyTentacle)

    def tearDown(self):
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_run_step(self):
        step = {"tentacle": "dummy", "target": "test.example"}
        self.engine.run_step(step)
        conn = sqlite3.connect(self.db_path)
        cur = conn.execute("SELECT key, value FROM observation")
        rows = cur.fetchall()
        self.assertEqual(len(rows), 1)
        key, value = rows[0]
        self.assertEqual(key, "dummy_key")
        self.assertEqual(value, "processed test.example")

    def test_default_plan(self):
        # Create a simple plan file
        plan = {"name": "test", "steps": [{"tentacle": "dummy", "target": "example.com"}]}
        plan_fd, plan_path = tempfile.mkstemp(suffix=".json")
        with open(plan_path, "w") as f:
            json.dump(plan, f)
        os.close(plan_fd)
        self.engine.run_plan(plan_path)
        os.unlink(plan_path)
        conn = sqlite3.connect(self.db_path)
        cur = conn.execute("SELECT key, value FROM observation")
        rows = cur.fetchall()
        self.assertEqual(len(rows), 1)
        key, value = rows[0]
        self.assertEqual(key, "dummy_key")
        self.assertEqual(value, "processed example.com")


if __name__ == "__main__":
    unittest.main()
