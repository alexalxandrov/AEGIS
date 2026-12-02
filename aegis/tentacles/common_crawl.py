"""Public Common Crawl CDX index lookups for historical URL discovery.

The index is public and requires no account or API key. The service explicitly
asks clients to avoid request bursts; index metadata is cached and per-domain
queries are paced. Results are passive URL evidence and are never fetched.
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from urllib.parse import urlparse

import requests

from .. import config

COLLECTIONS_URL = "https://index.commoncrawl.org/collinfo.json"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_LIMIT = 200
_MAX_LIMIT = 500
_INDEX_TTL = 24 * 60 * 60
_MIN_QUERY_INTERVAL = 1.0
_INDEX_CACHE: tuple[list[dict], float] | None = None
_LAST_QUERY = 0.0
_LOCK = threading.Lock()
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _normalize_domain(value: str) -> str:
    raw = str(value or "").strip().rstrip(".")
    if not raw or len(raw) > 253 or any(ch in raw for ch in ("/", "\\", ":", "@")):
        raise ValueError("a bare domain name is required")
    try:
        ipaddress.ip_address(raw)
        raise ValueError("Common Crawl lookup expects a domain, not an IP address")
    except ValueError as exc:
        if "expects a domain" in str(exc):
            raise
    try:
        domain = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid internationalized domain name") from exc
    labels = domain.split(".")
    if len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError("invalid domain name")
    return domain


def _get_collections(timeout: float) -> list[dict]:
    global _INDEX_CACHE
    now = time.time()
    if _INDEX_CACHE and now - _INDEX_CACHE[1] < _INDEX_TTL:
        return _INDEX_CACHE[0]
    response = requests.get(
        COLLECTIONS_URL, timeout=(5, timeout),
        headers={"User-Agent": config.USER_AGENT, "Accept": "application/json"},
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, list) or not payload:
        raise ValueError("Common Crawl returned no collection indexes")
    indexes = [
        row for row in payload
        if isinstance(row, dict) and isinstance(row.get("cdx-api"), str)
        and row["cdx-api"].startswith("https://index.commoncrawl.org/")
    ]
    if not indexes:
        raise ValueError("Common Crawl collection catalogue has no CDX index URL")
    _INDEX_CACHE = (indexes, now)
    return indexes


def _pace_query() -> None:
    global _LAST_QUERY
    with _LOCK:
        elapsed = time.monotonic() - _LAST_QUERY
        if _LAST_QUERY and elapsed < _MIN_QUERY_INTERVAL:
            time.sleep(_MIN_QUERY_INTERVAL - elapsed)
        _LAST_QUERY = time.monotonic()


def historical_urls(domain: str, *, limit: int = DEFAULT_LIMIT, timeout: float = 20.0) -> list[dict]:
    """Return historical CDX URL metadata for one domain, without fetching URLs."""
    root = _normalize_domain(domain)
    cap = max(1, min(int(limit), _MAX_LIMIT))
    indexes = _get_collections(timeout)
    # collinfo is ordered newest first by the Common Crawl index catalogue.
    index = indexes[0]
    _pace_query()
    response = requests.get(
        index["cdx-api"],
        params={
            "url": root + "/*",
            "matchType": "domain",
            "output": "json",
            "filter": "status:200",
            "fl": "url,timestamp,status,mime,digest",
            "collapse": "urlkey",
        },
        timeout=(5, timeout),
        headers={"User-Agent": config.USER_AGENT, "Accept": "application/x-ndjson"},
        stream=True,
    )
    records: list[dict] = []
    size = 0
    try:
        response.raise_for_status()
        for line in response.iter_lines(decode_unicode=True):
            if not line:
                continue
            line_bytes = line if isinstance(line, bytes) else str(line).encode("utf-8")
            size += len(line_bytes)
            if size > MAX_RESPONSE_BYTES:
                break
            try:
                row = json.loads(line)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(row, dict):
                continue
            original = str(row.get("url") or row.get("original") or "").strip()
            parsed = urlparse(original)
            host = (parsed.hostname or "").lower().rstrip(".")
            if (
                parsed.scheme not in {"http", "https"}
                or not host
                or (host != root and not host.endswith("." + root))
            ):
                continue
            records.append({
                "url": original[:2000],
                "timestamp": str(row.get("timestamp") or "")[:20],
                "status": str(row.get("status") or row.get("statuscode") or "")[:8],
                "mime": str(row.get("mime") or row.get("mimetype") or "")[:120],
                "digest": str(row.get("digest") or "")[:128],
                "collection": str(index.get("id") or index.get("name") or "")[:80],
            })
            if len(records) >= cap:
                break
    finally:
        response.close()

    # Stable order avoids repeated observation churn if the index responds in
    # a different order. Keep the newest unique record for each URL.
    by_url: dict[str, dict] = {}
    for record in records:
        previous = by_url.get(record["url"])
        if previous is None or record["timestamp"] > previous["timestamp"]:
            by_url[record["url"]] = record
    return sorted(by_url.values(), key=lambda item: (item["url"], item["timestamp"]))[:cap]


__all__ = ["historical_urls", "COLLECTIONS_URL"]
