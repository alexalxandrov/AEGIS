import json
import sqlite3
import time
from unittest.mock import patch

from aegis.tentacles import ct


def _seed_cache(path, domain, rows, fetched_at):
    database = path / "source_cache.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS ct_domain_cache (
            domain TEXT PRIMARY KEY,
            payload TEXT NOT NULL,
            fetched_at REAL NOT NULL
        )
    """)
    connection.execute(
        """INSERT OR REPLACE INTO ct_domain_cache(domain,payload,fetched_at)
           VALUES(?,?,?)""",
        (domain, json.dumps(rows), fetched_at),
    )
    connection.commit()
    connection.close()


def test_crtsh_compatibility_cache_is_local_only(tmp_path):
    rows = [{"name_value": "www.example.com", "id": 1}]
    _seed_cache(tmp_path, "example.com", rows, time.time())

    with patch.object(ct.config, "DATA_DIR", tmp_path), patch.object(
        ct, "fetch_json", side_effect=AssertionError("no live crt.sh request allowed")
    ) as fetch:
        assert ct.cached_rows("example.com") == rows
        assert ct.cached_rows("example.com") == rows

    fetch.assert_not_called()


def test_crtsh_compatibility_cache_returns_stale_historical_rows_only_within_30_days(tmp_path):
    rows = [{"name_value": "api.example.com", "id": 2}]
    _seed_cache(tmp_path, "example.com", rows, time.time() - 120)

    with patch.object(ct.config, "DATA_DIR", tmp_path), patch.object(
        ct, "fetch_json", side_effect=AssertionError("no live crt.sh request allowed")
    ):
        assert ct.cached_rows("example.com", ttl_seconds=60) == rows

    _seed_cache(tmp_path, "expired.example", rows, time.time() - 31 * 24 * 3600)
    with patch.object(ct.config, "DATA_DIR", tmp_path):
        assert ct.cached_rows("expired.example") == []
