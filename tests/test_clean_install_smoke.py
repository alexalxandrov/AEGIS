from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen


REPO_ROOT = Path(__file__).resolve().parents[1]


class CleanInstallSmokeTests(unittest.TestCase):
    def test_fresh_sqlite_install_starts_local_api_without_docker(self):
        with tempfile.TemporaryDirectory(prefix="aegis-clean-install-") as data_dir:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]

            env = os.environ.copy()
            env.update({
                "AEGIS_DATA": data_dir,
                "AEGIS_HOST": "127.0.0.1",
                "AEGIS_PORT": str(port),
            })

            init = subprocess.run(
                [sys.executable, "-m", "aegis", "init"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(init.returncode, 0, init.stdout + init.stderr)
            database_path = Path(data_dir) / "aegis.db"
            self.assertTrue(database_path.is_file())

            server = subprocess.Popen(
                [sys.executable, "-m", "aegis", "serve"],
                cwd=REPO_ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                deadline = time.monotonic() + 25
                payload = None
                last_error = None
                while time.monotonic() < deadline:
                    if server.poll() is not None:
                        output = server.communicate(timeout=5)[0]
                        self.fail("AEGIS server exited before health check:\n" + output)
                    try:
                        with urlopen(
                            f"http://127.0.0.1:{port}/api/health", timeout=1
                        ) as response:
                            self.assertEqual(response.status, 200)
                            payload = json.loads(response.read().decode("utf-8"))
                            break
                    except (URLError, TimeoutError, ConnectionError) as exc:
                        last_error = exc
                        time.sleep(0.2)

                self.assertIsNotNone(payload, f"API did not become healthy: {last_error}")
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["version"], "0.2.0")

                connection = sqlite3.connect(database_path)
                try:
                    tables = {
                        row[0] for row in connection.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        )
                    }
                    self.assertIn("asset", tables)
                    self.assertIn("scan_run", tables)
                finally:
                    connection.close()
            finally:
                if server.poll() is None:
                    server.terminate()
                try:
                    server.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
