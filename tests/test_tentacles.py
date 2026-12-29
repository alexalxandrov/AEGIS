# tests/test_tentacles.py
"""Unit tests for AEGIS tentacle modules."""
import unittest
from unittest.mock import MagicMock, patch

from aegis.tentacles.base import BaseTentacle, SourceHealth
from aegis.tentacles.crawler import CrawlerTentacle
from aegis.tentacles.dns import DNSTentacle
from aegis.tentacles.ct import CTLogsTentacle


class DummyEngine:
    def __init__(self):
        self.db = None
        self.config = {}


class TestBaseTentacleHealth(unittest.TestCase):
    def test_health_returns_healthy(self):
        engine = DummyEngine()
        tentacle = BaseTentacle(engine)
        result = tentacle.health()
        self.assertEqual(result, SourceHealth.HEALTHY)


class TestDNSTentacle(unittest.TestCase):
    def test_run_returns_records(self):
        engine = DummyEngine()
        tentacle = DNSTentacle(engine)
        with patch("aegis.tentacles.dns.dns.resolver.resolve") as mock_resolve:
            mock_answer = MagicMock()
            mock_answer.to_text.return_value = "1.2.3.4"
            mock_answer.__iter__ = lambda self: iter([mock_answer])
            mock_resolve.return_value = [mock_answer]
            result = tentacle.run("example.com")
            self.assertIn("dns_a", result)

    def test_health_returns_healthy_on_success(self):
        engine = DummyEngine()
        tentacle = DNSTentacle(engine)
        with patch("aegis.tentacles.dns.dns.resolver.resolve") as mock_resolve:
            mock_answer = MagicMock()
            mock_answer.to_text.return_value = "1.2.3.4"
            mock_answer.__iter__ = lambda self: iter([mock_answer])
            mock_resolve.return_value = [mock_answer]
            result = tentacle.health()
            self.assertEqual(result, SourceHealth.HEALTHY)

    def test_health_returns_degraded_on_dns_error(self):
        engine = DummyEngine()
        tentacle = DNSTentacle(engine)
        with patch("aegis.tentacles.dns.dns.resolver.resolve") as mock_resolve:
            from dns.resolver import NoAnswer
            mock_resolve.side_effect = NoAnswer()
            result = tentacle.health()
            self.assertEqual(result, SourceHealth.DEGRADED)


class TestCrawlerTentacle(unittest.TestCase):
    def test_run_returns_head_metadata_without_reading_page_body(self):
        engine = DummyEngine()
        tentacle = CrawlerTentacle(engine)
        robots_response = MagicMock()
        robots_response.status_code = 200
        robots_response.text = "User-agent: *\\nAllow: /"
        sitemap_response = MagicMock()
        sitemap_response.status_code = 200
        sitemap_response.text = (
            "<urlset><url><loc>http://example.com/</loc></url></urlset>"
        )
        head_response = MagicMock()
        head_response.status_code = 200
        head_response.headers = {
            "content-type": "text/html",
            "content-length": "100",
        }
        head_response.__enter__.return_value = head_response
        head_response.__exit__.return_value = False
        client = MagicMock()
        client.__enter__.return_value = client
        client.__exit__.return_value = False
        client.get.side_effect = [robots_response, sitemap_response]
        client.stream.return_value = head_response

        with patch(
            "aegis.tentacles.crawler.httpx.Client", return_value=client
        ):
            result = tentacle.run("http://example.com/")

        self.assertIsInstance(result, dict)
        self.assertEqual(result["crawler_pages_count"], 1)
        self.assertEqual(result["crawler_mode"], "head_only")
        self.assertFalse(result["crawler_content_downloaded"])
        client.stream.assert_called_once_with("HEAD", "http://example.com/")
        self.assertEqual(result["crawler_page_1_metadata"]["content-length"], "100")

    def test_health_returns_healthy_on_valid_config(self):
        engine = DummyEngine()
        engine.config = {"crawler_target": "http://example.com"}
        tentacle = CrawlerTentacle(engine)
        result = tentacle.health()
        self.assertEqual(result, SourceHealth.HEALTHY)

    def test_health_returns_unknown_on_missing_config(self):
        engine = DummyEngine()
        tentacle = CrawlerTentacle(engine)
        result = tentacle.health()
        self.assertEqual(result, SourceHealth.UNKNOWN)


class TestCTLogsTentacle(unittest.TestCase):
    def test_command_tree_exists(self):
        tentacle = CTLogsTentacle()
        self.assertIn("fetch_cached_rows", [cmd for cmd, _ in tentacle.command_tree])
        self.assertIn("parse_and_return_subdomains", [cmd for cmd, _ in tentacle.command_tree])

    def test_run_traverses_command_tree(self):
        engine = DummyEngine()
        tentacle = CTLogsTentacle(engine)
        with patch.object(tentacle, "_execute_command") as mock_execute:
            mock_execute.return_value = {}
            result = tentacle.run("example.com")
            self.assertEqual(result, {})
            self.assertEqual(mock_execute.call_count, 2)

    def test_health_returns_healthy_when_cache_readable(self):
        engine = DummyEngine()
        tentacle = CTLogsTentacle(engine)
        with patch("aegis.tentacles.ct.cached_rows") as mock_cached:
            mock_cached.return_value = [{"name_value": "a.com"}]
            result = tentacle.health()
            self.assertEqual(result, SourceHealth.HEALTHY)

    def test_health_returns_degraded_on_cache_error(self):
        engine = DummyEngine()
        tentacle = CTLogsTentacle(engine)
        with patch("aegis.tentacles.ct.cached_rows") as mock_cached:
            mock_cached.side_effect = Exception("cache read error")
            result = tentacle.health()
            self.assertEqual(result, SourceHealth.DEGRADED)

    def test_health_returns_unknown_on_unreadable_cache(self):
        engine = DummyEngine()
        tentacle = CTLogsTentacle(engine)
        with patch("aegis.tentacles.ct.cached_rows") as mock_cached:
            mock_cached.side_effect = Exception("cache not found")
            result = tentacle.health()
            self.assertEqual(result, SourceHealth.UNKNOWN)


if __name__ == "__main__":
    unittest.main()

# tests/test_tentacles.py
"""Unit tests for AEGIS tentacle modules.

Covers:
- BaseTentacle.health() returns SourceHealth.HEALTHY
- DNSTentacle.run() and health()
- CrawlerTentacle.run() and health()
- CTLogsTentacle command tree traversal and health()
"""
import unittest
from unittest.mock import MagicMock, patch

from aegis.tentacles.base import BaseTentacle, SourceHealth
from aegis.tentacles.crawler import CrawlerTentacle
from aegis.tentacles.dns import DNSTentacle
from aegis.tentacles.ct import CTLogsTentacle


class DummyEngine:
    """Minimal mock engine for tentacle construction."""
    def __init__(self):
        self.db = None
        self.config = {}
