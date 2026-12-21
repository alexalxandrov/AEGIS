# aegis/tentacles/ct.py
"""Local CT cache reader and bounded public JSON helper.

New certificate-transparency collection uses ct_mirror.py. This module retains
only historic local crt.sh cache reads; it never issues per-domain crt.sh
queries. fetch_json remains a generic bounded HTTPS JSON helper for official
public feeds such as CISA KEV.
"""
from __future__ import annotations

import json
from email.utils import parsedate_to_datetime
import logging
import sqlite3
import time
from pathlib import Path
from typing import Dict
from urllib.parse import urlparse

import requests

from .. import config

log = logging.getLogger("aegis.tentacles.ct")

MAX_JSON_BYTES = 128 * 1024 * 1024
RETRYABLE_HTTP_STATUSES = {429, 500, 502, 503, 504}


def fetch_json(
    url: str,
    *,
    timeout: float = 10.0,
    retries: int = 2,
    max_bytes: int = MAX_JSON_BYTES,
    headers: dict[str, str] | None = None,
):
    """Fetch bounded JSON from a public HTTPS endpoint."""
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
                retry_after = response.headers.get("Retry-After", "")
                try:
                    delay = max(0.0, float(retry_after))
                except (TypeError, ValueError):
                    try:
                        retry_at = parsedate_to_datetime(retry_after)
                        delay = max(0.0, retry_at.timestamp() - time.time())
                    except (TypeError, ValueError, OverflowError):
                        delay = 0.5 * (2 ** attempt)
                response.close()
                response = None
                if attempt + 1 >= attempts or delay > 300:
                    raise RuntimeError(
                        f"public source HTTP {status}; Retry-After={int(delay)}s; "
                        "stopping instead of retrying early"
                    )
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
        except (requests.Timeout, requests.ConnectionError):
            if attempt + 1 >= attempts:
                raise
            time.sleep(min(0.5 * (2 ** attempt), 5.0))
        except requests.HTTPError:
            raise
        finally:
            if response is not None:
                response.close()
    raise RuntimeError("public-source request exhausted retries")


def names_from_rows(rows, domain: str):
    """Normalize historic CT name_value rows to subdomains of the root."""
    import ipaddress

    root = domain.strip().lower().rstrip(".")
    found = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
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


def _validate_root(domain: str) -> str:
    root = str(domain or "").strip().lower().rstrip(".")
    if not root or len(root) > 253 or any(ch in root for ch in ("/", "\\", ":", "@")):
        raise ValueError("a bare domain name is required")
    return root


def cache_status(domain: str) -> dict:
    """Inspect the historical local CT cache without contacting any provider."""
    root = _validate_root(domain)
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
    """Read old crt.sh rows from disk only; never refresh or retry the API."""
    root = _validate_root(domain)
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


from .base import BaseTentacle, SourceHealth


class CTLogsTentacle(BaseTentacle):
    """Backward-compatible local CT cache tentacle; new scans use ct_mirror."""

    def __init__(self, engine=None) -> None:
        super().__init__(engine)
    name = "ct_logs"
    mode = "passive"

    # Command tree: list of (command_name, args) tuples defining execution order.
    # Each command is executed in sequence during run().
    command_tree = [
        ("fetch_cached_rows", None),
        ("parse_and_return_subdomains", None),
    ]

    def _execute_command(self, cmd: str, args: tuple) -> dict:
        """Execute a single command from the tree and return its result."""
        if cmd == "fetch_cached_rows":
            rows = cached_rows(args[0] if args else "")
            names = names_from_rows(rows, args[0] if args else "")
            return {"ct_subdomains": ", ".join(sorted(names))}
        elif cmd == "parse_and_return_subdomains":
            # Already handled in fetch step; no additional work needed
            return {}
        return {}

    def run(self, target: str) -> Dict[str, str]:
        """Traverse the command tree and execute each command in order.

        Returns a merged dict of all command results.
        """
        results: Dict[str, str] = {}
        for cmd, args in self.command_tree:
            if args is None:
                args = (target,)
            result = self._execute_command(cmd, args)
            results.update(result)
        return results

    def health(self, target: str = "") -> SourceHealth:
        """Return the health status of this CT tentacle.

        Checks whether the local CT cache is readable. Returns
        ``SourceHealth.HEALTHY`` when the cache can be read, ``DEGRADED``
        on errors, and ``UNKNOWN`` otherwise.
        """
        try:
            rows = cached_rows(target)
            names_from_rows(rows, target)
            return SourceHealth.HEALTHY
        except Exception as exc:
            if "not found" in str(exc).lower():
                return SourceHealth.UNKNOWN
            return SourceHealth.DEGRADED


__all__ = [
    "fetch_json", "names_from_rows", "cache_status", "cached_rows",
    "CTLogsTentacle", "CT_CACHE_TTL_SECONDS", "CT_CACHE_STALE_FALLBACK_SECONDS",
]
