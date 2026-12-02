import time
from unittest.mock import patch

import pytest

from aegis.tentacles import ct


def test_crtsh_cache_prevents_repeated_requests(tmp_path):
    rows = [{"name_value": "www.example.com", "id": 1}]
    with patch.object(ct.config, "DATA_DIR", tmp_path), patch.object(
        ct, "fetch_json", return_value=rows
    ) as fetch:
        first = ct.cached_rows("example.com")
        second = ct.cached_rows("example.com")

    assert first == rows
    assert second == rows
    fetch.assert_called_once()


def test_crtsh_stale_cache_is_used_when_provider_is_unavailable(tmp_path):
    rows = [{"name_value": "api.example.com", "id": 2}]
    with patch.object(ct.config, "DATA_DIR", tmp_path), patch.object(
        ct, "fetch_json", return_value=rows
    ):
        assert ct.cached_rows("example.com") == rows

    with patch.object(ct.config, "DATA_DIR", tmp_path), patch.object(
        ct.time, "time", return_value=time.time() + 120
    ), patch.object(
        ct, "fetch_json", side_effect=TimeoutError("provider unavailable")
    ) as fetch:
        cached = ct.cached_rows("example.com", ttl_seconds=60)

    assert cached == rows
    fetch.assert_called_once()



def test_crtsh_failure_enters_persistent_backoff_without_old_cache(tmp_path):
    with patch.object(ct.config, "DATA_DIR", tmp_path), patch.object(
        ct, "fetch_json", side_effect=TimeoutError("provider unavailable")
    ) as fetch:
        with pytest.raises(TimeoutError):
            ct.cached_rows("example.net")
        with pytest.raises(RuntimeError, match="retry backoff"):
            ct.cached_rows("example.net")

    fetch.assert_called_once()
