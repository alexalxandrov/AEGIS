import json
import time
from unittest.mock import Mock, patch

import pytest

from aegis.tentacles import common_crawl as cc


def _fake_response(lines=(), json_payload=None):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = json_payload
    response.iter_lines.return_value = iter(lines)
    response.close.return_value = None
    return response


def test_common_crawl_lookup_filters_foreign_hosts_and_deduplicates():
    rows = [
        {"url": "https://example.com/", "timestamp": "20260101010101", "status": "200", "mime": "text/html", "digest": "A"},
        {"url": "https://www.example.com/a", "timestamp": "20260202020202", "status": "200", "mime": "text/html", "digest": "B"},
        {"url": "https://www.example.com/a", "timestamp": "20260303030303", "status": "200", "mime": "text/html", "digest": "C"},
        {"url": "https://example.com.evil.test/", "timestamp": "20260404040404", "status": "200"},
        {"url": "file:///etc/passwd", "timestamp": "20260505050505", "status": "200"},
    ]
    lines = [json.dumps(row) for row in rows]
    collection_response = _fake_response(json_payload=[{
        "id": "CC-MAIN-2026-22",
        "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-22-index",
    }])
    cdx_response = _fake_response(lines=lines)

    with patch.object(cc.requests, "get", side_effect=[collection_response, cdx_response]) as get, patch.object(cc, "_pace_query"):
        cc._INDEX_CACHE = None
        result = cc.historical_urls("example.com", limit=50)

    assert [row["url"] for row in result] == [
        "https://example.com/",
        "https://www.example.com/a",
    ]
    assert result[1]["digest"] == "C"
    assert get.call_count == 2
    assert get.call_args_list[1].kwargs["params"]["matchType"] == "domain"
    assert get.call_args_list[1].kwargs["stream"] is True
    cdx_response.close.assert_called_once()


def test_common_crawl_rejects_ip_and_url_inputs_before_network():
    with patch.object(cc.requests, "get") as get:
        with pytest.raises(ValueError):
            cc.historical_urls("8.8.8.8")
        with pytest.raises(ValueError):
            cc.historical_urls("https://example.com")
    get.assert_not_called()


def test_common_crawl_caps_result_limit_and_cache_ttl():
    assert cc._MAX_LIMIT <= 500
    assert cc._INDEX_TTL >= 24 * 60 * 60
    assert cc.DEFAULT_LIMIT <= cc._MAX_LIMIT
