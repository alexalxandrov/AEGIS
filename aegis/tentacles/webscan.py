"""Metadata-only web tech scan using HEAD; resource bodies are never read."""

from __future__ import annotations

import logging
from urllib.parse import urlsplit, urlunsplit

import httpx

from ..http_security import UnsafeHTTPURL, normalize_http_url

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
        safe_url = normalize_http_url(str(url or ""), allow_path=True)
        with httpx.Client(
            timeout=10, follow_redirects=False, trust_env=False
        ) as client:
            response = client.head(safe_url)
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
    except UnsafeHTTPURL as exc:
        return {"error": str(exc)}
    except Exception as exc:
        logger.warning("webscan HEAD error: %s", type(exc).__name__)
        return {"error": type(exc).__name__}
