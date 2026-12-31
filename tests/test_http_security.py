from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from aegis.http_security import UnsafeHTTPURL, normalize_http_url
from aegis.tentacles.http import HTTPTentacle
from aegis.tentacles import webscan


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com", "https://example.com/"),
        ("EXAMPLE.com.", "https://example.com/"),
        ("https://example.com/path?token=secret#fragment", "https://example.com/path"),
        ("http://[2001:db8::1]:8080/", "http://[2001:db8::1]:8080/"),
        ("http://192.0.2.10:8080", "http://192.0.2.10:8080/"),
    ],
)
def test_normalize_http_url(value, expected):
    assert normalize_http_url(value, default_scheme="https") == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "http://user:password@example.com/",
        "http://example.com:70000/",
        "http://[not-an-ipv6]/",
        "http://example.com/path with spaces",
        "http://exa\nmple.com/",
        "http://2001:db8::1/",
    ],
)
def test_normalize_http_url_rejects_unsafe_or_malformed_values(value):
    with pytest.raises(UnsafeHTTPURL):
        normalize_http_url(value, default_scheme="https")


def test_host_only_probe_rejects_path_before_network_request():
    probe = HTTPTentacle()
    with patch("aegis.tentacles.http.httpx.Client") as client:
        result = probe.run("example.com/private/path")
    client.assert_not_called()
    assert "path_not_allowed_for_host_probe" in result["http_info"]


def test_host_only_probe_disables_environment_proxy_and_redirect_following():
    probe = HTTPTentacle()
    response = MagicMock()
    response.status_code = 200
    response.headers = {"server": "test"}
    client_instance = MagicMock()
    client_instance.__enter__.return_value = client_instance
    client_instance.__exit__.return_value = False
    client_instance.head.return_value = response
    with patch("aegis.tentacles.http.httpx.Client", return_value=client_instance) as factory:
        result = probe.run("EXAMPLE.COM.")
    assert factory.call_args.kwargs["trust_env"] is False
    assert factory.call_args.kwargs["follow_redirects"] is False
    client_instance.head.assert_called_once_with("http://example.com/")
    assert '"http_body_downloaded": "false"' in result["http_info"]


def test_webscan_rejects_userinfo_without_network_request():
    with patch("aegis.tentacles.webscan.httpx.Client") as client:
        result = webscan.scan("https://user:secret@example.com/path")
    client.assert_not_called()
    assert result["error"] == "userinfo_not_allowed"


def test_webscan_strips_query_and_disables_proxy_and_redirects():
    response = MagicMock()
    response.status_code = 200
    response.headers = {"server": "fixture"}
    client_instance = MagicMock()
    client_instance.__enter__.return_value = client_instance
    client_instance.__exit__.return_value = False
    client_instance.head.return_value = response
    with patch("aegis.tentacles.webscan.httpx.Client", return_value=client_instance) as factory:
        result = webscan.scan("https://example.com/path?session=secret#fragment")
    assert factory.call_args.kwargs["trust_env"] is False
    assert factory.call_args.kwargs["follow_redirects"] is False
    client_instance.head.assert_called_once_with("https://example.com/path")
    assert result["url"] == "https://example.com/path"
    assert "session" not in str(result)
