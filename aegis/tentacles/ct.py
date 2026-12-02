# aegis/tentacles/ct.py
"""Certificate Transparency logs tentacle.

It queries the public crt.sh API for a domain and extracts all
unique subdomains.  The results are stored under the key
``"ct_subdomains"`` as a comma‑separated list.
"""

import json
import logging
import time
from typing import Dict
from urllib.parse import urlparse

import requests

from .. import config

MAX_JSON_BYTES = 8 * 1024 * 1024
RETRYABLE_HTTP_STATUSES = {429, 500, 502, 503, 504}


def fetch_json(
    url: str,
    *,
    timeout: float = 10.0,
    retries: int = 2,
    max_bytes: int = MAX_JSON_BYTES,
    headers: dict[str, str] | None = None,
):
    """Fetch bounded JSON from a public HTTPS intelligence endpoint.

    Retry only transient transport failures and rate-limit/server responses.
    Each attempt has a finite connect/read timeout, Retry-After is respected
    within a short cap, and oversized responses are rejected before JSON parse.
    """
    parsed = urlparse(str(url))
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("public-source JSON endpoint must use HTTPS")
    max_bytes = max(1024, min(int(max_bytes), MAX_JSON_BYTES))
    attempts = max(1, min(int(retries) + 1, 4))
    timeout_value = max(1.0, min(float(timeout), 60.0))
    request_headers = {
        "User-Agent": getattr(config, "USER_AGENT", "AEGIS/0.2 (local-recon)"),
        "Accept": "application/json",
    }
    if headers:
        request_headers.update({
            str(key): str(value)
            for key, value in headers.items()
            if key and value is not None
        })

    for attempt in range(attempts):
        response = None
        try:
            response = requests.get(
                url,
                timeout=(min(5.0, timeout_value), timeout_value),
                headers=request_headers,
                stream=True,
            )
            status = int(response.status_code)
            if status in RETRYABLE_HTTP_STATUSES:
                if attempt + 1 < attempts:
                    retry_after = response.headers.get("Retry-After", "")
                    try:
                        delay = float(retry_after)
                    except (TypeError, ValueError):
                        delay = 0.5 * (2 ** attempt)
                    time.sleep(max(0.0, min(delay, 5.0)))
                    continue
            response.raise_for_status()

            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    if int(content_length) > max_bytes:
                        raise ValueError(f"JSON response exceeds {max_bytes} bytes")
                except ValueError as exc:
                    if "exceeds" in str(exc):
                        raise
            chunks = []
            total = 0
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"JSON response exceeds {max_bytes} bytes")
                chunks.append(chunk)
            if not chunks:
                raise ValueError("JSON endpoint returned an empty response")
            return json.loads(b"".join(chunks))
        except (requests.Timeout, requests.ConnectionError):
            if attempt + 1 >= attempts:
                raise
            time.sleep(min(0.5 * (2 ** attempt), 5.0))
        except requests.HTTPError as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status not in RETRYABLE_HTTP_STATUSES or attempt + 1 >= attempts:
                raise
            time.sleep(min(0.5 * (2 ** attempt), 5.0))
        finally:
            if response is not None:
                response.close()
    raise RuntimeError("public-source request exhausted retries")

from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.ct")


def names_from_rows(rows, domain: str):
    """Normalize crt.sh name_value rows to in-scope DNS names and certificates."""
    import ipaddress

    root = domain.strip().lower().rstrip(".")
    found = {}
    for row in rows or []:
        raw = str(row.get("name_value") or "").strip()
        for candidate in raw.splitlines():
            name = candidate.strip().lower().rstrip(".").lstrip("*.")
            if not name or "@" in name or "/" in name:
                continue
            try:
                ipaddress.ip_address(name)
                continue
            except ValueError:
                pass
            if name == root or name.endswith("." + root):
                entry = found.setdefault(name, {"certs": []})
                entry["certs"].append(dict(row))
    for entry in found.values():
        entry["certs"].sort(key=lambda item: str(item.get("id", "")))
    return found


class CTLogsTentacle(BaseTentacle):
    name = "ct_logs"
    mode = "passive"

    def run(self, target: str) -> Dict[str, str]:
        url = "https://crt.sh/?q=%25." + target + "&output=json"
        try:
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            data = resp.json()
            subdomains = {item.get("name_value") for item in data}
            subdomains.discard(None)
            return {"ct_subdomains": ", ".join(sorted(subdomains))}
        except Exception as e:
            log.debug("CT scan failed for %s – %s", target, e)
            return {"ct_error": str(e)}

# End of file
