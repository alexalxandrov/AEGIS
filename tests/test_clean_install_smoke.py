import os
import sqlite3
import subprocess
import sys
from pathlib import Path


def test_fresh_cli_init_creates_valid_sqlite_without_docker_or_ollama(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    data_dir = tmp_path / "fresh-data"
    env = os.environ.copy()
    env["AEGIS_DATA"] = str(data_dir)
    env["OLLAMA_URL"] = "http://127.0.0.1:1"
    env.pop("AEGIS_HOST", None)

    initialized = subprocess.run(
        [sys.executable, "-m", "aegis", "init"],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert initialized.returncode == 0, initialized.stderr or initialized.stdout
    assert "БД готова" in initialized.stdout

    database_path = data_dir / "aegis.db"
    assert database_path.is_file()
    with sqlite3.connect(database_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert {
            "organization",
            "seed",
            "asset",
            "observation",
            "edge",
            "finding",
            "task",
            "source_health",
            "action_log",
        }.issubset(tables)
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    bind = subprocess.run(
        [sys.executable, "-c", "from aegis.config import BIND_HOST; print(BIND_HOST)"],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert bind.returncode == 0, bind.stderr
    assert bind.stdout.strip() == "127.0.0.1"
