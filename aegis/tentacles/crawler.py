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
from .base import BaseTentacle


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
        depth_limit = max(0, min(3, int(self.config.get("CRAWLER_DEPTH", 1))))
        page_limit = max(1, min(25, int(self.config.get("CRAWLER_MAX_PAGES", 10))))
        timeout = max(1.0, min(20.0, float(self.config.get("CRAWLER_TIMEOUT", 8))))
        byte_limit = max(16_384, min(200_000, int(self.config.get("CRAWLER_MAX_PAGE_BYTES", 100_000))))
        delay = max(0.0, min(2.0, float(self.config.get("CRAWLER_DELAY", 0.25))))
        user_agent = config.USER_AGENT

        result: dict[str, Any] = {}
        visited: set[str] = set()
        pages: list[tuple[str, str, int]] = []
        headers = {"User-Agent": user_agent, "Accept": "text/html,application/xhtml+xml"}

        with httpx.Client(timeout=timeout, follow_redirects=True, headers=headers) as client:
            robots = RobotFileParser()
            robots_url = urljoin(origin, "/robots.txt")
            try:
                response = client.get(robots_url)
                if response.status_code >= 500:
                    robots.parse(["User-agent: *", "Disallow: /"])
                elif response.status_code >= 400:
                    robots.parse([])
                else:
                    robots.parse(response.text.splitlines())
            except Exception:
                # If robots policy cannot be retrieved, fail closed for crawling.
                robots.parse(["User-agent: *", "Disallow: /"])

            queue = deque([(base_url, 0)])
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
                try:
                    if pages and delay:
                        time.sleep(delay)
                    with client.stream("GET", url) as response:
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
                except Exception as exc:
                    self.log.debug("Crawler failed for %s: %s", url, type(exc).__name__)

        for index, (url, html, status) in enumerate(pages, start=1):
            result[f"crawler_page_{index}_url"] = url
            result[f"crawler_page_{index}_status"] = status
            result[f"crawler_page_{index}_html"] = html
        result["crawler_pages_count"] = len(pages)
        result["crawler_robots_respected"] = True
        return result
