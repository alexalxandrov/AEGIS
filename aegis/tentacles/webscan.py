"""Metadata-only web tech scan using HEAD; resource bodies are never read."""

from __future__ import annotations

import logging
from urllib.parse import urlsplit, urlunsplit

import httpx

logger = logging.getLogger("aegis.tentacles.webscan")

SAFE_HEADERS = {
    "content-type", "content-length", "last-modified", "etag", "server",
    "x-powered-by", "strict-transport-security", "content-security-policy",
    "x-frame-options", "x-content-type-options", "referrer-policy",
    "permissions-policy",
}

__all__ = ["scan"]


def scan(url: str):
    """Return a bounded allowlist of headers from one HEAD request."""
    try:
        parsed = urlsplit(str(url or "").strip())
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return {"error": "invalid_http_target"}
        safe_url = urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path or "/", "", "")
        )
        response = httpx.head(safe_url, timeout=10, follow_redirects=False)
        headers = {
            key.lower(): str(value)[:4096]
            for key, value in response.headers.items()
            if key.lower() in SAFE_HEADERS
        }
        return {
            "url": safe_url,
            "method": "HEAD",
            "status": response.status_code,
            "headers": headers,
            "content_type": headers.get("content-type"),
            "server": headers.get("server"),
            "content_length": headers.get("content-length"),
            "body_downloaded": False,
        }
    except Exception as exc:
        logger.warning("webscan HEAD error: %s", type(exc).__name__)
        return {"error": type(exc).__name__}
