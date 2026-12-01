# tests/test_tentacles.py
import unittest
from aegis.tentacles.base import BaseTentacle

class DummyTentacle(BaseTentacle):
    name = "dummy"
    def run(self, target):
        return {"key": f"{target}_value"}

class TentacleTest(unittest.TestCase):
    def test_run(self):
        t = DummyTentacle(None)
        result = t.run("hello")
        self.assertIn("key", result)
        self.assertEqual(result["key"], "hello_value")

if __name__ == "__main__":
    unittest.main()
