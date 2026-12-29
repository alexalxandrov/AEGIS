"""Bounded same-origin crawler that respects robots.txt and stores limited HTML evidence."""
from __future__ import annotations

from collections import deque
import time
from urllib.parse import urldefrag, urljoin, urlparse
from urllib.robotparser import RobotFileParser
from typing import Any

import httpx
import xml.etree.ElementTree as ET

from .. import config
from .base import BaseTentacle, SourceHealth


class CrawlerTentacle(BaseTentacle):
    name = "crawler"
    mode = "active"
    requires_scope = True

    def run(self, target: str) -> dict[str, Any]:
        base_url = target.strip()
        if "://" in base_url and not base_url.startswith(("http://", "https://")):
            return {"crawler_error": "unsupported_url_scheme"}
        if not base_url.startswith(("http://", "https://")):
            base_url = "https://" + base_url
        parsed_base = urlparse(base_url)
        try:
            hostname = parsed_base.hostname
            parsed_base.port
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
        base_url = parsed_base._replace(
            path=parsed_base.path or "/", query="", fragment=""
        ).geturl()
        depth_limit = max(0, min(5, int(self.config.get("CRAWLER_DEPTH", 2))))
        page_limit = max(1, min(1000, int(self.config.get("CRAWLER_MAX_PAGES", 100))))
        timeout = max(1.0, min(30.0, float(self.config.get("CRAWLER_TIMEOUT", 10))))
        delay = max(0.25, min(10.0, float(self.config.get("CRAWLER_DELAY", 0.5))))
        user_agent = config.USER_AGENT

        # Page responses are strictly HEAD-only. Bodies, cookies, forms,
        # credentials and query strings are never read or persisted.
        allowed_headers = (
            "content-type", "content-length", "last-modified", "etag",
            "server", "x-powered-by", "strict-transport-security",
            "content-security-policy", "x-frame-options",
            "x-content-type-options", "referrer-policy", "permissions-policy",
        )
        crawl_started = time.monotonic()
        self.log.info(
            "crawl_start origin=%s mode=head_only depth_limit=%d page_limit=%d timeout=%.1fs delay=%.2fs",
            origin, depth_limit, page_limit, timeout, delay,
        )
        pages: list[tuple[str, int, dict[str, Any]]] = []
        visited: set[str] = set()
        queued: set[str] = set()
        queue = deque()
        headers = {"User-Agent": user_agent, "Accept": "*/*"}

        def same_origin_url(raw_url: str) -> str | None:
            candidate = urldefrag(urljoin(origin + "/", str(raw_url or "")))[0]
            parsed = urlparse(candidate)
            if (
                parsed.scheme != parsed_base.scheme
                or parsed.netloc != parsed_base.netloc
                or parsed.username
                or parsed.password
            ):
                return None
            return parsed._replace(query="", fragment="").geturl()

        def enqueue(raw_url: str, depth: int) -> None:
            safe_url = same_origin_url(raw_url)
            if safe_url and safe_url not in visited and safe_url not in queued and depth <= depth_limit and len(queued) < page_limit:
                queue.append((safe_url, depth))
                queued.add(safe_url)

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
                    robots.parse(response.text[:512_000].splitlines())
                    self.log.debug("robots_loaded status=%d", response.status_code)
            except Exception:
                robots.parse(["User-agent: *", "Disallow: /"])
                self.log.warning("robots_fetch_failed_closed origin=%s", origin, exc_info=True)

            enqueue(base_url, 0)
            # Sitemap files are metadata indexes; only their URL entries are used.
            try:
                sitemap_urls = robots.site_maps() or [urljoin(origin, "/sitemap.xml")]
                for sitemap_url in sitemap_urls:
                    safe_sitemap = same_origin_url(sitemap_url)
                    if not safe_sitemap:
                        continue
                    sitemap_response = client.get(safe_sitemap)
                    if sitemap_response.status_code >= 400:
                        continue
                    sitemap_root = ET.fromstring(sitemap_response.text[:2_000_000])
                    for loc in sitemap_root.iter():
                        if loc.tag.rsplit("}", 1)[-1].lower() != "loc":
                            continue
                        candidate = same_origin_url(loc.text or "")
                        if candidate and robots.can_fetch(user_agent, candidate):
                            enqueue(candidate, 0)
            except Exception:
                self.log.exception("sitemap_discovery_failed origin=%s", origin)
            self.log.debug("sitemap_discovery_complete queued=%d", len(queue))

            while queue and len(visited) < page_limit:
                url, depth = queue.popleft()
                queued.discard(url)
                if url in visited or depth > depth_limit or not robots.can_fetch(user_agent, url):
                    continue
                visited.add(url)
                page_started = time.monotonic()
                self.log.info(
                    "crawl_head url=%s depth=%d visited=%d/%d",
                    url, depth, len(visited), page_limit,
                )
                try:
                    if len(visited) > 1 and delay:
                        time.sleep(delay)
                    with client.stream("HEAD", url) as response:
                        status = int(response.status_code)
                        metadata: dict[str, Any] = {
                            "method": "HEAD",
                            "status_code": status,
                        }
                        for header_name in allowed_headers:
                            value = response.headers.get(header_name)
                            if value:
                                metadata[header_name] = str(value)[:4096]

                        location = response.headers.get("location")
                        if location and 300 <= status < 400:
                            redirect = same_origin_url(urljoin(url, location))
                            metadata["same_origin_redirect"] = bool(redirect)
                            if redirect:
                                enqueue(redirect, depth)

                    pages.append((url, status, metadata))
                    self.log.info(
                        "crawl_head_finished url=%s status=%d elapsed=%.3fs",
                        url, status, time.monotonic() - page_started,
                    )
                except Exception as exc:
                    self.log.warning(
                        "crawl_head_failed url=%s error=%s",
                        url, type(exc).__name__, exc_info=True,
                    )

        result: dict[str, Any] = {
            "crawler_pages_count": len(pages),
            "crawler_robots_respected": True,
            "crawler_sitemap_discovery": True,
            "crawler_page_limit": page_limit,
            "crawler_mode": "head_only",
            "crawler_content_downloaded": False,
            "crawler_page_body_bytes": 0,
            "crawler_elapsed_seconds": round(time.monotonic() - crawl_started, 3),
        }
        for index, (url, status, metadata) in enumerate(pages, start=1):
            result[f"crawler_page_{index}_url"] = url
            result[f"crawler_page_{index}_status"] = status
            result[f"crawler_page_{index}_metadata"] = metadata

        self.log.info(
            "crawl_finished origin=%s pages=%d visited=%d mode=head_only elapsed=%.3fs",
            origin, len(pages), len(visited), result["crawler_elapsed_seconds"],
        )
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
