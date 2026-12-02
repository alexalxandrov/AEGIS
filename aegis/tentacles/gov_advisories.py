"""Public government vulnerability and cybersecurity advisory feeds.

No API keys are required. Only publicly published CISA/NSA material is read;
this module does not interact with private systems or restricted intelligence.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .ct import fetch_json
from .. import config

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_ALERTS_URL = "https://www.cisa.gov/cybersecurity-advisories/alerts.xml"
NSA_ADVISORIES_URL = "https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/"
CIA_READING_ROOM_URL = "https://www.cia.gov/readingroom/"


def _fetch_xml(url: str, max_bytes: int = 32 * 1024 * 1024) -> bytes:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("advisory feed must use HTTPS")
    response = requests.get(
        url, timeout=(5, 20),
        headers={"User-Agent": config.USER_AGENT, "Accept": "application/rss+xml, application/xml, text/xml"},
        stream=True,
    )
    try:
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_content(65536):
            if not chunk:
                continue
            body.extend(chunk)
            if len(body) > max_bytes:
                raise ValueError("advisory feed exceeds size limit")
        return bytes(body)
    finally:
        response.close()



def _fetch_html(url: str, max_bytes: int = 32 * 1024 * 1024) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("advisory page must use HTTPS")
    response = requests.get(
        url, timeout=(5, 30),
        headers={"User-Agent": config.USER_AGENT, "Accept": "text/html"},
        stream=True,
    )
    try:
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_content(65536):
            if not chunk:
                continue
            body.extend(chunk)
            if len(body) > max_bytes:
                raise ValueError("advisory HTML page exceeds 32 MiB safety ceiling")
        return bytes(body).decode("utf-8", errors="replace")
    finally:
        response.close()

def _rss_items(xml_bytes: bytes, source: str) -> list[dict]:
    root = ET.fromstring(xml_bytes)
    rows = []
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        description = (item.findtext("description") or "").strip()
        published = (item.findtext("pubDate") or "").strip()
        if not title or not link:
            continue
        parsed = urlparse(link)
        if parsed.scheme != "https" or not parsed.hostname:
            continue
        rows.append({
            "source": source, "title": title[:500], "url": link[:2000],
            "published": published[:120],
            "summary": BeautifulSoup(description, "html.parser").get_text(" ", strip=True)[:4000],
        })
    return rows


def collect_public_advisories() -> dict:
    """Collect CISA KEV, CISA alerts RSS and NSA public advisory-page links."""
    result = {"kev": [], "advisories": [], "cia_documents": [], "source_errors": []}
    try:
        payload = fetch_json(CISA_KEV_URL, timeout=20, retries=2, max_bytes=64 * 1024 * 1024)
        vulnerabilities = payload.get("vulnerabilities", []) if isinstance(payload, dict) else []
        for item in vulnerabilities:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cveID") or "").upper()
            if not cve_id.startswith("CVE-"):
                continue
            result["kev"].append({
                "cve": cve_id,
                "vendor": str(item.get("vendorProject") or "")[:300],
                "product": str(item.get("product") or "")[:300],
                "name": str(item.get("vulnerabilityName") or "")[:500],
                "date_added": str(item.get("dateAdded") or "")[:40],
                "due_date": str(item.get("dueDate") or "")[:40],
                "required_action": str(item.get("requiredAction") or "")[:2000],
                "known_ransomware": str(item.get("knownRansomwareCampaignUse") or "")[:40],
                "notes": str(item.get("notes") or "")[:2000],
                "source_url": CISA_KEV_URL,
            })
    except Exception as exc:
        result["source_errors"].append({"source": "CISA_KEV", "error": type(exc).__name__, "message": str(exc)[:240]})

    try:
        result["advisories"].extend(_rss_items(_fetch_xml(CISA_ALERTS_URL), "CISA"))
    except Exception as exc:
        result["source_errors"].append({"source": "CISA_ALERTS", "error": type(exc).__name__, "message": str(exc)[:240]})

    # NSA publishes this catalogue as a public web page, not a stable public API.
    try:
        page = _fetch_html(NSA_ADVISORIES_URL)
        soup = BeautifulSoup(page, "html.parser")
        found = set()
        for anchor in soup.find_all("a", href=True):
            href = urljoin(NSA_ADVISORIES_URL, anchor["href"])
            parsed = urlparse(href)
            title = anchor.get_text(" ", strip=True)
            if (
                parsed.scheme == "https" and parsed.hostname == "www.nsa.gov"
                and title and any(token in href.lower() for token in ("advis", "cybersecurity", "guidance"))
            ):
                found.add((title[:500], href[:2000]))
        result["advisories"].extend({
            "source": "NSA", "title": title, "url": url,
            "published": "", "summary": "",
        } for title, url in sorted(found))
    except Exception as exc:
        result["source_errors"].append({"source": "NSA", "error": type(exc).__name__, "message": str(exc)[:240]})
    # CIA Reading Room is a public FOIA/declassification archive, not a live
    # operational cyber-intelligence feed. Keep it in a separate collection.
    try:
        page = _fetch_html(CIA_READING_ROOM_URL)
        soup = BeautifulSoup(page, "html.parser")
        keywords = ("cyber", "computer", "cryptograph", "signal", "communication", "intelligence", "technology")
        documents = set()
        for anchor in soup.find_all("a", href=True):
            href = urljoin(CIA_READING_ROOM_URL, anchor["href"])
            parsed = urlparse(href)
            title = anchor.get_text(" ", strip=True)
            if (
                parsed.scheme == "https" and parsed.hostname == "www.cia.gov"
                and "/readingroom/" in parsed.path and title
                and any(word in (title + " " + href).lower() for word in keywords)
            ):
                documents.add((title[:500], href[:2000]))
        result["cia_documents"] = [
            {"source": "CIA_FOIA", "title": title, "url": url}
            for title, url in sorted(documents)
        ]
    except Exception as exc:
        result["source_errors"].append({
            "source": "CIA_FOIA", "error": type(exc).__name__, "message": str(exc)[:240],
        })

    return result


__all__ = [
    "collect_public_advisories", "CISA_KEV_URL", "CISA_ALERTS_URL",
    "NSA_ADVISORIES_URL", "CIA_READING_ROOM_URL",
]
