from unittest.mock import Mock, patch

import pytest
import requests

from aegis.tentacles import ct


def _response(chunks, *, status=200, headers=None):
    response = Mock()
    response.status_code = status
    response.headers = headers or {}
    response.iter_content.return_value = chunks
    response.raise_for_status.return_value = None
    response.close.return_value = None
    return response


def test_fetch_json_streams_complete_response_and_closes_connection():
    response = _response([b'{"items":', b'[1,2,3]}'])
    with patch.object(ct.requests, "get", return_value=response) as get:
        result = ct.fetch_json("https://example.com/feed.json", max_bytes=1024)

    assert result == {"items": [1, 2, 3]}
    get.assert_called_once()
    assert get.call_args.kwargs["stream"] is True
    response.close.assert_called_once()


def test_fetch_json_fails_loudly_instead_of_truncating_large_payload():
    response = _response([b'{"items":[', b"1" * 1024, b"]}"])
    with patch.object(ct.requests, "get", return_value=response):
        with pytest.raises(ValueError, match="exceeds"):
            ct.fetch_json("https://example.com/feed.json", max_bytes=1024)


def test_fetch_json_rejects_non_https_urls_before_network():
    with patch.object(
        ct.requests, "get",
        side_effect=AssertionError("no request should be sent"),
    ):
        with pytest.raises(ValueError, match="HTTPS"):
            ct.fetch_json("http://example.com/feed.json")
