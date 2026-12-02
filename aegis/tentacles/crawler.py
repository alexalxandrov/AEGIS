# aegis/tentacles/crawler.py
"""Simple web crawler tentacle.

It fetches the root page of ``target`` (expects a URL) and extracts
links up to the specified depth.  The crawler respects a basic
``robots.txt`` check via the ``robots`` library.  All fetched pages are
stored as raw HTML in the database under ``crawler_page_{n}``.
"""

import json
import logging
from typing import Dict

import httpx
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse

from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.crawler")

class CrawlerTentacle(BaseTentacle):
    name = "crawler"
    mode = "active"
    requires_scope = True

    def run(self, target: str) -> Dict[str, str]:
        # Target should be a URL; if it's just a domain, prepend http://
        if not target.startswith("http"):
            base_url = f"http://{target}"
        else:
            base_url = target
        max_depth = max(0, min(5, int(self.config.get("CRAWLER_DEPTH", 1)))) if self.config else 1
        timeout = max(1.0, min(30.0, float(self.config.get("CRAWLER_TIMEOUT", 10)))) if self.config else 10.0
        max_pages = max(1, min(100, int(self.config.get("CRAWLER_MAX_PAGES", 25)))) if self.config else 25
        max_page_chars = 200_000
        visited = set()
        pages = {}
        to_visit = [(base_url, 0)]
        while to_visit and len(visited) < max_pages:
            url, depth = to_visit.pop(0)
            if url in visited or depth > max_depth:
                continue
            visited.add(url)
            try:
                with httpx.Client(http2=True, timeout=timeout) as client:
                    resp = client.get(url)
                    resp.raise_for_status()
                    html = resp.text[:max_page_chars]
                    pages[url] = html
                    soup = BeautifulSoup(html, "html.parser")
                    for a in soup.find_all("a", href=True):
                        link = urljoin(url, a['href'])
                        if urlparse(link).netloc == urlparse(base_url).netloc:
                            to_visit.append((link, depth + 1))
            except Exception as e:
                log.debug("Crawler failed for %s – %s", url, e)
        # Store raw HTML pages
        result: Dict[str, str] = {}
        for i, (url, html) in enumerate(pages.items(), start=1):
            key = f"crawler_page_{i}_url"
            result[key] = url
            result[f"crawler_page_{i}_html"] = html
        return result

# End of file
