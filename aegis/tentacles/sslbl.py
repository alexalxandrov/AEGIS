"""Public abuse.ch SSLBL SHA-1 certificate blacklist lookup.

SSLBL's certificate CSV is public and needs no token/account. The publisher
generates it every five minutes and asks consumers not to fetch more often;
AEGIS caches the body for ten minutes. SHA-1 is used only as the feed's
certificate index, not as a signature or cryptographic security primitive.
"""
from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any

from .. import config
from .open_feeds import _get_feed

FEED = {
    "name": "abuse.ch SSLBL certificate blacklist",
    "slug": "sslbl_certificate_sha1",
    "url": "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
    "format": "csv",
    "ttl": 10 * 60,
    "description": "SHA-1 fingerprints of TLS certificates listed by SSLBL as associated with malware/botnet C2",
    "attribution": "abuse.ch SSLBL; https://sslbl.abuse.ch/blacklist/",
}
SHA1_RE = re.compile(r"^[a-f0-9]{40}$", re.IGNORECASE)


def parse_feed(body: str) -> dict[str, dict[str, str]]:
    """Parse the published CSV while ignoring comment and malformed rows."""
    records: dict[str, dict[str, str]] = {}
    for row in csv.reader(io.StringIO(str(body or ""))):
        if not row:
            continue
        if str(row[0]).lstrip().startswith("#"):
            continue
        if len(row) < 3:
            continue
        listing_date = str(row[0]).strip()
        fingerprint = str(row[1]).strip().lower()
        reason = ",".join(str(value).strip() for value in row[2:]).strip()[:300]
        if not SHA1_RE.fullmatch(fingerprint):
            continue
        records[fingerprint] = {
            "sha1_fingerprint": fingerprint,
            "listing_date": listing_date[:40],
            "reason": reason,
        }
    return records


def match_certificates(
    fingerprints,
    *,
    cache_dir: str | Path | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Correlate known TLS certificate SHA-1 fingerprints with public SSLBL."""
    targets = {
        str(value or "").strip().lower()
        for value in (fingerprints or [])
        if SHA1_RE.fullmatch(str(value or "").strip())
    }
    result = {"matches": [], "feed": None, "source_errors": []}
    if not targets:
        return result

    directory = Path(cache_dir or (Path(config.DATA_DIR) / "public_feeds")).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    body, status, error = _get_feed(FEED, directory, timeout)
    result["feed"] = status
    if error:
        result["source_errors"].append(error)
    if body is None:
        return result

    records = parse_feed(body)
    result["feed"]["entries"] = len(records)
    result["matches"] = [
        {
            **records[fingerprint],
            "source": FEED["slug"],
            "feed": FEED["name"],
            "attribution": FEED["attribution"],
            "detail": FEED["description"],
        }
        for fingerprint in sorted(targets & records.keys())
    ]
    return result


__all__ = ["FEED", "SHA1_RE", "parse_feed", "match_certificates"]
