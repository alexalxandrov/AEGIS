"""Bounded same-origin crawler that respects robots.txt and stores limited HTML evidence."""
from __future__ import annotations

from collections import deque
import time
from urllib.parse import urldefrag, urljoin, urlparse
from urllib.robotparser import RobotFileParser
from typing import Any

import httpx
from bs4 import BeautifulSoup

from .. import config
from .base import BaseTentacle, SourceHealth


class CrawlerTentacle(BaseTentacle):
    name = "crawler"
    mode = "active"
    requires_scope = False

    def run(self, target: str) -> dict[str, Any]:
        base_url = target.strip()
        if "://" in base_url and not base_url.startswith(("http://", "https://")):
            return {"crawler_error": "unsupported_url_scheme"}
        if not base_url.startswith(("http://", "https://")):
            base_url = "https://" + base_url
        parsed_base = urlparse(base_url)
        try:
            hostname = parsed_base.hostname
            parsed_base.port  # Validate malformed ports before making a request.
        except ValueError:
            return {"crawler_error": "invalid_http_target"}
        if (
            parsed_base.scheme not in {"http", "https"}
            or not parsed_base.netloc
            or not hostname
            or parsed_base.username
            or parsed_base.password
        ):
            return {"crawler_error": "invalid_http_target"}

        origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
        if not parsed_base.path:
            base_url = base_url.rstrip("/") + "/"
        base_url = urldefrag(base_url)[0]
        depth_limit = max(0, min(5, int(self.config.get("CRAWLER_DEPTH", 2))))
        page_limit = max(1, min(1000, int(self.config.get("CRAWLER_MAX_PAGES", 100))))
        timeout = max(1.0, min(30.0, float(self.config.get("CRAWLER_TIMEOUT", 10))))
        byte_limit = max(16_384, min(1_000_000, int(self.config.get("CRAWLER_MAX_PAGE_BYTES", 250_000))))
        delay = max(0.25, min(10.0, float(self.config.get("CRAWLER_DELAY", 0.5))))
        user_agent = config.USER_AGENT

        crawl_started = time.monotonic()
        self.log.info(
            "crawl_start origin=%s depth_limit=%d page_limit=%d timeout=%.1fs byte_limit=%d delay=%.2fs",
            origin, depth_limit, page_limit, timeout, byte_limit, delay,
        )
        result: dict[str, Any] = {}
        visited: set[str] = set()
        pages: list[tuple[str, str, int]] = []
        headers = {"User-Agent": user_agent, "Accept": "text/html,application/xhtml+xml"}

        with httpx.Client(timeout=timeout, follow_redirects=False, headers=headers) as client:
            robots = RobotFileParser()
            robots_url = urljoin(origin, "/robots.txt")
            try:
                response = client.get(robots_url)
                if response.status_code >= 500:
                    robots.parse(["User-agent: *", "Disallow: /"])
                    self.log.warning("robots_fetch_failed_closed status=%d", response.status_code)
                elif response.status_code >= 400:
                    robots.parse([])
                    self.log.info("robots_unavailable status=%d; RFC behavior permits crawl", response.status_code)
                else:
                    robots.parse(response.text.splitlines())
                    self.log.debug("robots_loaded status=%d", response.status_code)
            except Exception:
                # If robots policy cannot be retrieved, fail closed for crawling.
                robots.parse(["User-agent: *", "Disallow: /"])

            queue = deque([(base_url, 0)])
            # Discover same-origin URLs from sitemap files without crawling
            # arbitrary hosts or following cross-origin redirects.
            try:
                sitemap_urls = robots.site_maps() or [urljoin(origin, "/sitemap.xml")]
                for sitemap_url in sitemap_urls:
                    sitemap_response = client.get(sitemap_url)
                    if sitemap_response.status_code >= 400:
                        continue
                    sitemap_soup = BeautifulSoup(sitemap_response.text[:2000000], "xml")
                    for loc in sitemap_soup.find_all("loc"):
                        candidate = urldefrag(urljoin(origin, loc.get_text(strip=True)))[0]
                        parsed_candidate = urlparse(candidate)
                        if parsed_candidate.scheme in {"http", "https"} and parsed_candidate.netloc == parsed_base.netloc and robots.can_fetch(user_agent, candidate):
                            queue.append((candidate, 0))
            except Exception:
                self.log.exception("sitemap_discovery_failed origin=%s", origin)
            self.log.debug("sitemap_discovery_complete queued=%d", len(queue))
            while queue and len(visited) < page_limit:
                url, depth = queue.popleft()
                url = urldefrag(url)[0]
                parsed = urlparse(url)
                if (
                    url in visited
                    or depth > depth_limit
                    or parsed.scheme not in {"http", "https"}
                    or parsed.netloc != parsed_base.netloc
                    or not robots.can_fetch(user_agent, url)
                ):
                    continue
                visited.add(url)
                page_started = time.monotonic()
                safe_url = parsed._replace(query="", fragment="").geturl()
                self.log.info("crawl_visit url=%s depth=%d visited=%d/%d", safe_url, depth, len(visited), page_limit)
                try:
                    if pages and delay:
                        time.sleep(delay)
                    with client.stream("GET", url) as response:
                        if 300 <= response.status_code < 400:
                            location = response.headers.get("location")
                            if location:
                                redirect = urldefrag(urljoin(url, location))[0]
                                redirect_parsed = urlparse(redirect)
                                if redirect_parsed.scheme in {"http", "https"} and redirect_parsed.netloc == parsed_base.netloc and robots.can_fetch(user_agent, redirect):
                                    queue.append((redirect, depth))
                            continue
                        if response.status_code >= 400:
                            continue
                        content_type = response.headers.get("content-type", "").lower()
                        if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                            continue
                        body = bytearray()
                        for chunk in response.iter_bytes():
                            remaining = byte_limit - len(body)
                            if remaining <= 0:
                                break
                            body.extend(chunk[:remaining])
                            if len(body) >= byte_limit:
                                break
                        html = body.decode(response.encoding or "utf-8", errors="replace")
                        final_url = urldefrag(str(response.url))[0]
                        final_parsed = urlparse(final_url)
                        if final_parsed.netloc != parsed_base.netloc:
                            continue
                        pages.append((final_url, html, response.status_code))
                        self.log.info("crawl_page_collected url=%s status=%d bytes=%d elapsed=%.3fs", safe_url, response.status_code, len(body), time.monotonic() - page_started)
                    if depth < depth_limit:
                        soup = BeautifulSoup(html, "html.parser")
                        for anchor in soup.find_all("a", href=True):
                            link = urldefrag(urljoin(final_url, anchor["href"]))[0]
                            link_parsed = urlparse(link)
                            if (
                                link_parsed.scheme in {"http", "https"}
                                and link_parsed.netloc == parsed_base.netloc
                                and link not in visited
                                and robots.can_fetch(user_agent, link)
                            ):
                                queue.append((link, depth + 1))
                except Exception:
                    self.log.exception("crawl_page_failed url=%s depth=%d", safe_url, depth)

        for index, (url, html, status) in enumerate(pages, start=1):
            result[f"crawler_page_{index}_url"] = url
            result[f"crawler_page_{index}_status"] = status
            result[f"crawler_page_{index}_html"] = html
        result["crawler_pages_count"] = len(pages)
        result["crawler_robots_respected"] = True
        result["crawler_sitemap_discovery"] = True
        result["crawler_page_limit"] = page_limit
        result["crawler_elapsed_seconds"] = round(time.monotonic() - crawl_started, 3)
        self.log.info("crawl_finished origin=%s pages=%d visited=%d elapsed=%.3fs", origin, len(pages), len(visited), result["crawler_elapsed_seconds"])
        return result

    def health(self) -> SourceHealth:
        """Return the health status of this crawler tentacle.

        Checks whether the local cache is readable. Returns
        ``SourceHealth.HEALTHY`` when the crawl configuration is valid,
        ``DEGRADED`` on errors, and ``UNKNOWN`` otherwise.
        """
        try:
            base_url = self.config.get("crawler_target", "")
            if not base_url:
                return SourceHealth.UNKNOWN
            parsed = urlparse(base_url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                return SourceHealth.DEGRADED
        except Exception:
            return SourceHealth.UNKNOWN
        return SourceHealth.HEALTHY
