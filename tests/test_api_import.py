import builtins
import unittest
from unittest.mock import patch


class TestFastAPIImportGuard(unittest.TestCase):
    def test_create_app_without_fastapi(self):
        from aegis import api

        real_import = builtins.__import__

        def without_fastapi(name, *args, **kwargs):
            if name == "fastapi" or name.startswith("fastapi."):
                raise ImportError("FastAPI intentionally hidden in this test")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=without_fastapi):
            with self.assertRaises(RuntimeError) as excinfo:
                api.create_app()
        self.assertIn("FastAPI", str(excinfo.exception))


if __name__ == "__main__":
    unittest.main()
