from unittest.mock import patch

from aegis.tentacles.crawler import CrawlerTentacle


class FakeResponse:
    def __init__(self, url, body="", status_code=200, content_type="text/html"):
        self.url = url
        self.text = body
        self.status_code = status_code
        self.headers = {"content-type": content_type}
        self.encoding = "utf-8"

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_bytes(self):
        yield self.text.encode("utf-8")


class FakeClient:
    def __init__(self, *args, **kwargs):
        self.requested = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url):
        if url == "https://example.com/robots.txt":
            return FakeResponse(url, "User-agent: *\nDisallow: /private\nAllow: /")
        if url == "https://example.com/sitemap.xml":
            return FakeResponse(url, "", status_code=404, content_type="application/xml")
        raise AssertionError("crawler requested unexpected URL: " + url)

    def stream(self, method, url):
        self.requested.append(url)
        if url == "https://example.com/":
            body = '<html><a href="/private">private</a><a href="/public">public</a><a href="https://other.example/out">external</a></html>'
        else:
            body = "<html><title>Public page</title></html>"
        return FakeResponse(url, body)


def test_crawler_respects_robots_and_stays_same_origin(monkeypatch, caplog):
    caplog.set_level("INFO")
    client = FakeClient()
    monkeypatch.setattr("aegis.tentacles.crawler.httpx.Client", lambda *a, **kw: client)
    result = CrawlerTentacle(None).run("example.com")
    assert result["crawler_pages_count"] == 2
    assert result["crawler_robots_respected"] is True
    assert all("private" not in value for key, value in result.items() if key.endswith("_url"))
    assert "crawler_page_2_url" in result
    assert result["crawler_elapsed_seconds"] >= 0
    assert "crawl_visit" in caplog.text
    assert "depth=0" in caplog.text
    assert not any("other.example" in url for url in client.requested)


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
