"""Active HTTP metadata probe. Uses HEAD only and never reads resource bodies."""

from __future__ import annotations

import json
import logging
from typing import Dict

import httpx

from ..http_security import UnsafeHTTPURL, normalize_http_url
from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.http")

SAFE_HEADERS = (
    "content-type",
    "content-length",
    "last-modified",
    "etag",
    "server",
    "x-powered-by",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


class HTTPTentacle(BaseTentacle):
    name = "http"
    mode = "active"
    requires_scope = True

    def run(self, target: str) -> Dict[str, str]:
        timeout = float(self.config.get("HTTP_TIMEOUT", 10)) if self.config else 10.0
        result: Dict[str, str] = {}
        try:
            url = normalize_http_url(
                str(target).strip().rstrip("/"),
                default_scheme="http",
                allow_path=False,
            )
            with httpx.Client(
                http2=True,
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                # 405 is recorded. A GET fallback is deliberately forbidden.
                response = client.head(url)
                headers = {
                    key: str(value)[:4096]
                    for key, value in response.headers.items()
                    if key.lower() in SAFE_HEADERS
                }
                result = {
                    "http_status": str(response.status_code),
                    "http_method": "HEAD",
                    "http_headers": json.dumps(headers, ensure_ascii=False),
                    "http_body_downloaded": "false",
                }
        except UnsafeHTTPURL as exc:
            result = {"http_error": str(exc)}
        except Exception as exc:
            # Avoid echoing target URLs or request details into logs.
            log.debug("HTTP HEAD probe failed: %s", type(exc).__name__)
            result = {"http_error": type(exc).__name__}
        return {"http_info": json.dumps(result, ensure_ascii=False)}


__all__ = ["HTTPTentacle", "SAFE_HEADERS"]
