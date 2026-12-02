from __future__ import annotations

from unittest.mock import patch

from aegis.tentacles import gov_advisories


class FakeResponse:
    def __init__(self, text="", status=200):
        self.text = text
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size=65536):
        body = self.text.encode("utf-8")
        for offset in range(0, len(body), chunk_size):
            yield body[offset:offset + chunk_size]

    def close(self):
        return None


def test_public_advisory_collector_reads_cisa_kev_without_api_key():
    kev = {
        "vulnerabilities": [{
            "cveID": "CVE-2024-12345",
            "vendorProject": "Example",
            "product": "Example Server",
            "vulnerabilityName": "Remote Code Execution",
            "dateAdded": "2024-01-01",
            "dueDate": "2024-02-01",
            "requiredAction": "Apply vendor update",
            "knownRansomwareCampaignUse": "Known",
            "notes": "Test record",
        }]
    }
    rss = b"""<?xml version="1.0"?><rss><channel><item>
      <title>Test advisory</title><link>https://www.cisa.gov/test-advisory</link>
      <description>Public alert</description><pubDate>Tue, 02 Dec 2026 00:00:00 GMT</pubDate>
    </item></channel></rss>"""
    nsa_html = '<html><a href="/Press-Room/Cybersecurity-Advisories-Guidance/test">NSA Advisory</a><a href="/readingroom/docs/cyber-communications">Cyber communications report</a></html>'
    with patch("aegis.tentacles.gov_advisories.fetch_json", return_value=kev), patch(
        "aegis.tentacles.gov_advisories._fetch_xml", return_value=rss
    ), patch(
        "aegis.tentacles.gov_advisories.requests.get", return_value=FakeResponse(nsa_html)
    ):
        result = gov_advisories.collect_public_advisories()

    assert result["kev"][0]["cve"] == "CVE-2024-12345"
    assert result["advisories"][0]["source"] == "CISA"
    assert any(item["source"] == "NSA" for item in result["advisories"])
    assert any(item["source"] == "CIA_FOIA" for item in result["cia_documents"])
    assert result["source_errors"] == []


def test_rss_parser_rejects_non_https_advisory_links():
    rss = b"""<rss><channel><item>
      <title>Unsafe</title><link>http://example.com/advisory</link>
    </item></channel></rss>"""
    assert gov_advisories._rss_items(rss, "test") == []
