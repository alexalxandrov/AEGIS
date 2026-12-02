# aegis/tentacles/ct.py
"""Bounded public JSON fetch helper and persistent legacy CT cache reader.

New certificate discovery uses the resumable RFC6962 mirror in ct_mirror.py.
fetch_json remains a generic bounded HTTPS JSON helper for public feeds such as
CISA KEV; it does not implement a CT search API.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

import requests

from .. import config
from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.ct")

MAX_JSON_BYTES = 128 * 1024 * 1024
RETRYABLE_HTTP_STATUSES = {429, 500, 502, 503, 504}


def fetch_json(
    url: str,
    *,
    timeout: float = 15.0,
    retries: int = 2,
    max_bytes: int = 16 * 1024 * 1024,
    headers: dict[str, str] | None = None,
) -> Any:
    """Fetch bounded JSON from a public HTTPS endpoint.

    Retry only transient transport and server failures. Numeric Retry-After
    values are honoured up to a bounded delay. Oversized responses fail loudly.
    """
    parsed = urlparse(str(url))
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("public-source JSON endpoint must use HTTPS")
    max_bytes = max(1024, min(int(max_bytes), MAX_JSON_BYTES))
    attempts = max(1, min(int(retries) + 1, 4))
    timeout_value = max(1.0, min(float(timeout), 60.0))
    request_headers = {
        "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
        "Accept": "application/json",
    }
    if headers:
        request_headers.update({
            str(key): str(value)
            for key, value in headers.items()
            if key and value is not None
        })

    last_error = None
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
            if status in RETRYABLE_HTTP_STATUSES and attempt + 1 < attempts:
                retry_after = response.headers.get("Retry-After", "")
                try:
                    delay = max(0.0, min(float(retry_after), 5.0))
                except (TypeError, ValueError):
                    delay = min(5.0, 0.5 * (2 ** attempt))
                time.sleep(delay)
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
        except (requests.Timeout, requests.ConnectionError, requests.HTTPError) as exc:
            last_error = exc
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if isinstance(exc, requests.HTTPError) and status not in RETRYABLE_HTTP_STATUSES:
                raise
            if attempt + 1 >= attempts:
                raise
            time.sleep(min(0.5 * (2 ** attempt), 5.0))
        finally:
            if response is not None:
                response.close()
    raise last_error or RuntimeError("public-source request exhausted retries")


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


CT_CACHE_TTL_SECONDS = 24 * 60 * 60
CT_CACHE_STALE_FALLBACK_SECONDS = 30 * 24 * 60 * 60


def cache_status(domain: str) -> dict:
    """Inspect the persistent CT cache without contacting crt.sh."""
    root = str(domain or "").strip().lower().rstrip(".")
    if not root or len(root) > 253 or any(ch in root for ch in ("/", "\\", ":", "@")):
        raise ValueError("a bare domain name is required")
    cache_path = Path(config.DATA_DIR).expanduser() / "source_cache.sqlite3"
    if not cache_path.is_file():
        return {"status": "missing", "domain": root, "age_seconds": None}
    connection = sqlite3.connect(str(cache_path), timeout=5)
    try:
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ct_domain_cache'"
        ).fetchone()
        if not table:
            return {"status": "missing", "domain": root, "age_seconds": None}
        row = connection.execute(
            "SELECT fetched_at FROM ct_domain_cache WHERE domain=?", (root,)
        ).fetchone()
        if row is None:
            return {"status": "missing", "domain": root, "age_seconds": None}
        age = max(0.0, time.time() - float(row[0]))
        state = "fresh" if age < CT_CACHE_TTL_SECONDS else (
            "stale" if age <= CT_CACHE_STALE_FALLBACK_SECONDS else "expired"
        )
        return {"status": state, "domain": root, "age_seconds": round(age, 1)}
    finally:
        connection.close()


def cached_rows(domain: str, *, ttl_seconds: int = CT_CACHE_TTL_SECONDS):
    """Read previously stored crt.sh rows without contacting the public service.

    New certificate intelligence should be collected through the resumable
    local CT log mirror. This compatibility reader exists only for historical
    cache rows; it never refreshes or retries the retired per-domain API.
    """
    root = str(domain or "").strip().lower().rstrip(".")
    if not root or len(root) > 253 or any(ch in root for ch in ("/", "\\", ":", "@")):
        raise ValueError("a bare domain name is required")
    cache_path = Path(config.DATA_DIR).expanduser() / "source_cache.sqlite3"
    if not cache_path.is_file():
        return []
    connection = sqlite3.connect(str(cache_path), timeout=20)
    try:
        connection.row_factory = sqlite3.Row
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ct_domain_cache'"
        ).fetchone()
        if not table:
            return []
        row = connection.execute(
            "SELECT payload,fetched_at FROM ct_domain_cache WHERE domain=?",
            (root,),
        ).fetchone()
        if row is None:
            return []
        age = max(0.0, time.time() - float(row["fetched_at"]))
        if age > CT_CACHE_STALE_FALLBACK_SECONDS:
            return []
        try:
            payload = json.loads(row["payload"])
        except (TypeError, ValueError, json.JSONDecodeError):
            return []
        return payload if isinstance(payload, list) else []
    finally:
        connection.close()


class CTLogsTentacle(BaseTentacle):
    name = "ct_logs"
    mode = "passive"

    def run(self, target: str) -> Dict[str, str]:
        try:
            rows = cached_rows(target)
            names = names_from_rows(rows, target)
            return {"ct_subdomains": ", ".join(sorted(names))}
        except Exception as exc:
            log.debug("CT scan failed for %s – %s", target, type(exc).__name__)
            return {"ct_error": str(exc)[:200]}


# End of file

