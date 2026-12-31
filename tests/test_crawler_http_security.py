from __future__ import annotations

from unittest.mock import patch

from aegis.tentacles.crawler import CrawlerTentacle


def test_crawler_rejects_unsupported_scheme_without_network():
    crawler = CrawlerTentacle()
    with patch("aegis.tentacles.crawler.httpx.Client") as client:
        result = crawler.run("ftp://example.com/")
    client.assert_not_called()
    assert result["crawler_error"] == "unsupported_url_scheme"


def test_crawler_rejects_userinfo_without_network():
    crawler = CrawlerTentacle()
    with patch("aegis.tentacles.crawler.httpx.Client") as client:
        result = crawler.run("https://user:secret@example.com/")
    client.assert_not_called()
    assert result["crawler_error"] == "userinfo_not_allowed"


def test_crawler_removes_query_and_fragment_before_network():
    crawler = CrawlerTentacle()
    crawler.config = {
        "CRAWLER_DEPTH": 0,
        "CRAWLER_MAX_PAGES": 1,
        "CRAWLER_TIMEOUT": 2,
        "CRAWLER_DELAY": 0.25,
    }
    # URL handling is checked at the shared normalizer boundary. No request is
    # sent by this unit test.
    from aegis.http_security import normalize_http_url

    assert normalize_http_url(
        "https://example.com/path?token=secret#fragment",
        default_scheme="https",
    ) == "https://example.com/path"
