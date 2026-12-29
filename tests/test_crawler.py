from unittest.mock import patch

from aegis.tentacles.crawler import CrawlerTentacle


class FakeResponse:
    def __init__(self, url, body="", status_code=200, headers=None):
        self.url = url
        self._body = body
        self.status_code = status_code
        self.headers = headers or {}

    @property
    def text(self):
        return self._body


class FakeHeadResponse(FakeResponse):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    @property
    def text(self):
        raise AssertionError("crawler must not read resource response bodies")

    def iter_bytes(self):
        raise AssertionError("crawler must not stream resource response bodies")


class FakeClient:
    def __init__(self, *args, **kwargs):
        self.metadata_requests = []
        self.page_requests = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url):
        self.metadata_requests.append(url)
        if url == "https://example.com/robots.txt":
            return FakeResponse(
                url,
                "User-agent: *\nDisallow: /private\nAllow: /",
                headers={"content-type": "text/plain"},
            )
        if url == "https://example.com/sitemap.xml":
            return FakeResponse(
                url,
                "<urlset>"
                "<url><loc>https://example.com/</loc></url>"
                "<url><loc>https://example.com/private</loc></url>"
                "<url><loc>https://example.com/public</loc></url>"
                "<url><loc>https://other.example/out</loc></url>"
                "</urlset>",
                headers={"content-type": "application/xml"},
            )
        raise AssertionError("unexpected metadata request: " + url)

    def stream(self, method, url):
        assert method == "HEAD"
        self.page_requests.append((method, url))
        if url == "https://example.com/":
            return FakeHeadResponse(
                url,
                status_code=200,
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "content-length": "1234",
                    "server": "fixture-server",
                    "strict-transport-security": "max-age=31536000",
                    "set-cookie": "session=must-not-be-recorded",
                },
            )
        if url == "https://example.com/public":
            return FakeHeadResponse(
                url,
                status_code=405,
                headers={"content-type": "text/html"},
            )
        raise AssertionError("crawler requested unexpected page URL: " + url)


def test_crawler_uses_head_only_and_stays_same_origin(monkeypatch, caplog):
    caplog.set_level("INFO")
    client = FakeClient()
    monkeypatch.setattr(
        "aegis.tentacles.crawler.httpx.Client",
        lambda *a, **kw: client,
    )
    result = CrawlerTentacle(None).run("example.com")

    assert result["crawler_pages_count"] == 2
    assert result["crawler_robots_respected"] is True
    assert result["crawler_content_downloaded"] is False
    assert result["crawler_page_body_bytes"] == 0
    assert result["crawler_mode"] == "head_only"
    assert [url for _, url in client.page_requests] == [
        "https://example.com/",
        "https://example.com/public",
    ]
    assert client.metadata_requests == [
        "https://example.com/robots.txt",
        "https://example.com/sitemap.xml",
    ]
    assert result["crawler_page_1_status"] == 200
    assert result["crawler_page_2_status"] == 405
    first_metadata = result["crawler_page_1_metadata"]
    assert first_metadata["method"] == "HEAD"
    assert first_metadata["server"] == "fixture-server"
    assert first_metadata["content-length"] == "1234"
    assert "set-cookie" not in first_metadata
    assert all(not key.endswith("_html") for key in result)
    assert "crawl_head" in caplog.text


def test_crawler_does_not_follow_external_redirects_or_keep_query_tokens(monkeypatch):
    class RedirectClient(FakeClient):
        def stream(self, method, url):
            assert method == "HEAD"
            self.page_requests.append((method, url))
            if url == "https://example.com/":
                return FakeHeadResponse(
                    url,
                    status_code=302,
                    headers={"location": "https://other.example/landing?token=secret"},
                )
            raise AssertionError("external redirect must not be followed")

        def get(self, url):
            self.metadata_requests.append(url)
            if url == "https://example.com/robots.txt":
                return FakeResponse(url, "User-agent: *\nAllow: /")
            if url == "https://example.com/sitemap.xml":
                return FakeResponse(
                    url,
                    "<urlset><url><loc>https://example.com/</loc></url></urlset>",
                )
            raise AssertionError("unexpected metadata request: " + url)

    client = RedirectClient()
    monkeypatch.setattr(
        "aegis.tentacles.crawler.httpx.Client",
        lambda *a, **kw: client,
    )
    result = CrawlerTentacle(None).run("https://example.com/?session=secret")

    assert [url for _, url in client.page_requests] == ["https://example.com/"]
    assert result["crawler_page_1_url"] == "https://example.com/"
    assert result["crawler_page_1_metadata"]["same_origin_redirect"] is False
    assert "secret" not in repr(result)


def test_crawler_rejects_non_http_scheme_without_network():
    with patch("aegis.tentacles.crawler.httpx.Client") as client:
        result = CrawlerTentacle(None).run("ftp://example.com")
    assert result == {"crawler_error": "unsupported_url_scheme"}
    client.assert_not_called()


def test_crawler_rejects_malformed_port_without_network():
    with patch("aegis.tentacles.crawler.httpx.Client") as client:
        result = CrawlerTentacle(None).run("https://example.com:bad")
    assert result == {"crawler_error": "invalid_http_target"}
    client.assert_not_called()
