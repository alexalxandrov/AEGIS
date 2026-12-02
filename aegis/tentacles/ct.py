# aegis/tentacles/ct.py
"""Certificate Transparency logs tentacle.

It queries the public crt.sh API for a domain and extracts all
unique subdomains.  The results are stored under the key
``"ct_subdomains"`` as a comma‑separated list.
"""

import json
import logging
import sqlite3
import time
from pathlib import Path
from typing import Dict
from urllib.parse import urlencode, urlparse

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
    """Return crt.sh rows from persistent SQLite cache, refreshing at most daily.

    A stale result is returned when crt.sh is temporarily unavailable, avoiding
    repeated retries and preserving useful historical CT evidence.
    """
    root = str(domain or "").strip().lower().rstrip(".")
    if not root or len(root) > 253 or any(ch in root for ch in ("/", "\\", ":", "@")):
        raise ValueError("a bare domain name is required")
    now = time.time()
    cache_path = Path(config.DATA_DIR).expanduser() / "source_cache.sqlite3"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(cache_path), timeout=20)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=20000")
    connection.execute(
        """CREATE TABLE IF NOT EXISTS ct_domain_cache (
            domain TEXT PRIMARY KEY,
            payload TEXT NOT NULL,
            fetched_at REAL NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS ct_domain_retry (
            domain TEXT PRIMARY KEY,
            retry_after REAL NOT NULL,
            error TEXT NOT NULL
        )"""
    )
    connection.commit()
    cached = connection.execute(
        "SELECT payload,fetched_at FROM ct_domain_cache WHERE domain=?", (root,)
    ).fetchone()
    stale_rows = None
    fetched_at = None
    if cached:
        try:
            stale_rows = json.loads(cached["payload"])
            fetched_at = float(cached["fetched_at"])
        except (TypeError, ValueError, json.JSONDecodeError):
            stale_rows = None
            fetched_at = None
        if (
            isinstance(stale_rows, list)
            and fetched_at is not None
            and now - fetched_at < max(60, int(ttl_seconds))
        ):
            connection.close()
            return stale_rows

    retry = connection.execute(
        "SELECT retry_after,error FROM ct_domain_retry WHERE domain=?", (root,)
    ).fetchone()
    if retry and float(retry["retry_after"]) > now:
        remaining = int(float(retry["retry_after"]) - now)
        connection.close()
        if (
            isinstance(stale_rows, list)
            and fetched_at is not None
            and now - fetched_at <= CT_CACHE_STALE_FALLBACK_SECONDS
        ):
            log.warning("crt.sh retry backoff active for %s; using stale CT cache", root)
            return stale_rows
        raise RuntimeError(
            f"crt.sh retry backoff active for {root}; next attempt in {remaining}s "
            f"after {retry['error']}"
        )

    url = "https://crt.sh/?" + urlencode({"q": "%." + root, "output": "json"})
    try:
        rows = fetch_json(url, timeout=15, retries=2)
        if not isinstance(rows, list):
            raise ValueError("crt.sh response must be a JSON array")
        payload = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
        connection.execute(
            """INSERT INTO ct_domain_cache(domain,payload,fetched_at) VALUES(?,?,?)
               ON CONFLICT(domain) DO UPDATE SET
                 payload=excluded.payload,fetched_at=excluded.fetched_at""",
            (root, payload, now),
        )
        connection.execute("DELETE FROM ct_domain_retry WHERE domain=?", (root,))
        connection.commit()
        connection.close()
        return rows
    except Exception as exc:
        retry_seconds = 60 * 60
        connection.execute(
            """INSERT INTO ct_domain_retry(domain,retry_after,error) VALUES(?,?,?)
               ON CONFLICT(domain) DO UPDATE SET
                 retry_after=excluded.retry_after,error=excluded.error""",
            (root, time.time() + retry_seconds, type(exc).__name__),
        )
        connection.commit()
        connection.close()
        if (
            isinstance(stale_rows, list)
            and fetched_at is not None
            and now - fetched_at <= CT_CACHE_STALE_FALLBACK_SECONDS
        ):
            log.warning("crt.sh unavailable for %s; using stale CT cache", root)
            return stale_rows
        raise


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
