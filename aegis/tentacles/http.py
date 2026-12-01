# aegis/tentacles/http.py
"""HTTP tentacle – performs a lightweight request and extracts headers,
status, title and favicon SHA‑256.

The request is performed with ``httpx`` (a small dependency) using the
configured ``HTTP_TIMEOUT``.
The output is stored as a JSON string under ``http_info``.
"""

import json
import hashlib
import logging
from typing import Dict

import httpx

from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.http")

class HTTPTentacle(BaseTentacle):
    name = "http"
    mode = "active"
    requires_scope = True

    def run(self, target: str) -> Dict[str, str]:
        url = f"http://{target}"
        timeout = float(self.config.get("HTTP_TIMEOUT", 10)) if self.config else 10.0
        result: Dict[str, str] = {}
        try:
            with httpx.Client(http2=True, timeout=timeout) as client:
                resp = client.get(url)
                resp.raise_for_status()
                headers = dict(resp.headers)
                title = ""
                try:
                    if "text/html" in resp.headers.get("content-type", ""):
                        from bs4 import BeautifulSoup
                        soup = BeautifulSoup(resp.text, "html.parser")
                        title = soup.title.string.strip() if soup.title else ""
                except Exception:
                    pass
                # Favicon SHA-256
                favicon_hash = ""
                try:
                    favicon_resp = client.get(url + "/favicon.ico")
                    if favicon_resp.status_code == 200:
                        favicon_hash = hashlib.sha256(favicon_resp.content).hexdigest()
                except Exception:
                    pass
                result = {
                    "http_status": str(resp.status_code),
                    "http_headers": json.dumps(headers),
                    "http_title": title,
                    "favicon_sha256": favicon_hash,
                }
        except Exception as e:
            log.debug("HTTP scan failed for %s – %s", target, e)
            result = {"http_error": str(e)}
        return {"http_info": json.dumps(result)}

# End of file
