"""Passive archive discovery through the Internet Archive CDX API."""
from __future__ import annotations

import json
import logging
import time
import urllib.parse
import urllib.request
from typing import Any

from .. import config
from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.wayback")


class Wayback(BaseTentacle):
    """Collect archived hostnames without downloading archived page content."""

    name = "wayback"
    mode = "passive"

    def run(self, target: str) -> dict[str, Any]:
        return {"wayback_hosts": sorted(self.hosts(target))}

    @staticmethod
    def hosts(domain: str, retries: int = 2, limit: int = 3000) -> set[str]:
        root = str(domain).strip().lower().rstrip(".")
        if not root or "/" in root or ":" in root:
            return set()
        query = {
            "url": "*." + root,
            "output": "json",
            "fl": "original",
            "collapse": "urlkey",
            "limit": str(max(1, min(int(limit), 5000))),
        }
        url = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(query)
        for attempt in range(max(1, min(int(retries), 4))):
            try:
                request = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": config.USER_AGENT,
                        "Accept": "application/json",
                    },
                )
                with urllib.request.urlopen(request, timeout=20) as response:
                    rows = json.load(response)
                hosts: set[str] = set()
                for row in rows[1:] if isinstance(rows, list) and rows else []:
                    original = row[0] if isinstance(row, list) and row else row
                    host = urllib.parse.urlparse(str(original)).hostname
                    if not host:
                        continue
                    host = host.lower().rstrip(".")
                    if host == root or host.endswith("." + root):
                        hosts.add(host)
                return hosts
            except Exception as exc:
                log.debug("Wayback CDX request failed for %s: %s", root, type(exc).__name__)
                if attempt + 1 < max(1, min(int(retries), 4)):
                    time.sleep(min(2 ** attempt, 4))
        return set()


    @staticmethod
    def urls(domain: str, retries: int = 2, limit: int = 500) -> list[dict[str, str]]:
        """Return historical original URLs and CDX metadata for one domain."""
        root = str(domain).strip().lower().rstrip(".")
        if not root or "/" in root or ":" in root:
            return []
        query = {
            "url": "*." + root + "/*",
            "output": "json",
            "fl": "original,timestamp,statuscode,mimetype",
            "collapse": "urlkey",
            "filter": "statuscode:[23]..",
            "limit": str(max(1, min(int(limit), 1000))),
        }
        url = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(query)
        for attempt in range(max(1, min(int(retries), 4))):
            try:
                request = urllib.request.Request(
                    url,
                    headers={"User-Agent": config.USER_AGENT, "Accept": "application/json"},
                )
                with urllib.request.urlopen(request, timeout=20) as response:
                    rows = json.load(response)
                records = []
                for row in rows[1:] if isinstance(rows, list) and rows else []:
                    if not isinstance(row, list) or len(row) < 4:
                        continue
                    original, timestamp, status, mime = (str(value or "") for value in row[:4])
                    parsed = urllib.parse.urlparse(original)
                    host = (parsed.hostname or "").lower().rstrip(".")
                    if (
                        parsed.scheme not in {"http", "https"}
                        or not host
                        or not (host == root or host.endswith("." + root))
                    ):
                        continue
                    records.append({
                        "url": original[:3000],
                        "timestamp": timestamp[:20],
                        "status": status[:3],
                        "mime": mime[:120],
                    })
                return records
            except Exception as exc:
                log.debug("Wayback URL query failed for %s: %s", root, type(exc).__name__)
                if attempt + 1 < max(1, min(int(retries), 4)):
                    time.sleep(min(2 ** attempt, 4))
        return []


def hosts(*args, **kwargs):
    """Compatibility wrapper retained for the runner and existing integrations."""
    return Wayback.hosts(*args, **kwargs)
