from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from aegis.tentacles.http import HTTPTentacle
from aegis.tentacles import web, webscan
from aegis.tentacles.subtakeover import Subtakeover


class DummyEngine:
    def __init__(self):
        self.db = None
        self.config = {"HTTP_TIMEOUT": 3}


def test_http_tentacle_uses_head_only_and_filters_cookies():
    engine = DummyEngine()
    response = MagicMock()
    response.status_code = 405
    response.headers = {
        "content-type": "text/html",
        "content-length": "123",
        "server": "fixture",
        "set-cookie": "session=secret",
    }
    client = MagicMock()
    client.__enter__.return_value = client
    client.__exit__.return_value = False
    client.head.return_value = response
    client.get.side_effect = AssertionError("GET is forbidden for metadata probes")

    with patch("aegis.tentacles.http.httpx.Client", return_value=client):
        result = HTTPTentacle(engine).run("example.test")

    payload = json.loads(result["http_info"])
    assert payload["http_status"] == "405"
    assert payload["http_method"] == "HEAD"
    assert payload["http_body_downloaded"] == "false"
    headers = json.loads(payload["http_headers"])
    assert headers["server"] == "fixture"
    assert "set-cookie" not in headers
    client.head.assert_called_once_with("http://example.test/")
    client.get.assert_not_called()


def test_webscan_uses_head_and_removes_query_and_cookie_metadata():
    response = MagicMock()
    response.status_code = 200
    response.headers = {
        "content-type": "text/html",
        "content-length": "100",
        "server": "fixture",
        "set-cookie": "auth=secret",
    }
    client = MagicMock()
    client.__enter__.return_value = client
    client.__exit__.return_value = False
    client.head.return_value = response
    with patch("aegis.tentacles.webscan.httpx.Client", return_value=client) as factory:
        result = webscan.scan("https://example.test/path?token=secret#fragment")

    assert factory.call_args.kwargs["trust_env"] is False
    assert factory.call_args.kwargs["follow_redirects"] is False
    client.head.assert_called_once_with("https://example.test/path")
    assert result["method"] == "HEAD"
    assert result["url"] == "https://example.test/path"
    assert result["body_downloaded"] is False
    assert "set-cookie" not in result["headers"]


def test_legacy_web_fetch_uses_head_and_sanitizes_location():
    class Response:
        status = 301

        def getheaders(self):
            return [
                ("Server", "fixture"),
                ("Location", "https://example.test/login?token=secret"),
                ("Set-Cookie", "sid=secret"),
                ("X-Frame-Options", "DENY"),
            ]

        def read(self, *_args):
            raise AssertionError("HEAD metadata probe must not read response bodies")

    class Connection:
        def __init__(self):
            self.method = None

        def request(self, method, _path, headers=None):
            self.method = method

        def getresponse(self):
            return Response()

    connection = Connection()
    result = web._fetch(connection, "example.test", "http")

    assert connection.method == "HEAD"
    assert result["status"] == 301
    assert result["method"] == "HEAD"
    assert result["location"] == "https://example.test/login"
    assert "secret" not in repr(result)
    assert result["body_downloaded"] is False


def test_subtakeover_status_uses_head_and_does_not_follow_redirects():
    class FakeResponse:
        def getcode(self):
            return 302

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class FakeOpener:
        def __init__(self):
            self.request = None

        def open(self, request, timeout):
            self.request = request
            return FakeResponse()

    opener = FakeOpener()
    with patch(
        "aegis.tentacles.subtakeover.urllib.request.build_opener",
        return_value=opener,
    ) as build:
        status = Subtakeover._status("https://provider.example")

    assert status == 302
    assert opener.request.get_method() == "HEAD"
    assert build.call_args.args
