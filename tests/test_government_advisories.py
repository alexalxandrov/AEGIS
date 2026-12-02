from unittest.mock import Mock, patch

from aegis.tentacles import gov_advisories


def _rss(count):
    items = []
    for index in range(count):
        items.append(
            "<item>"
            f"<title>Advisory {index}</title>"
            f"<link>https://www.cisa.gov/news-events/alerts/advisory-{index}</link>"
            "<description>Public alert</description>"
            "<pubDate>Tue, 02 Dec 2026 10:00:00 GMT</pubDate>"
            "</item>"
        )
    return ("<rss><channel>" + "".join(items) + "</channel></rss>").encode()


def test_rss_parser_does_not_truncate_large_public_advisory_feed():
    parsed = gov_advisories._rss_items(_rss(750), "CISA")
    assert len(parsed) == 750
    assert parsed[0]["title"] == "Advisory 0"
    assert parsed[-1]["title"] == "Advisory 749"


def test_public_advisory_collector_keeps_all_cisa_kev_entries():
    vulnerabilities = [
        {
            "cveID": f"CVE-2026-{10000 + index}",
            "vendorProject": "Example",
            "product": "Example product",
            "vulnerabilityName": f"Example {index}",
        }
        for index in range(650)
    ]
    response = Mock()
    response.raise_for_status.return_value = None
    response.text = "<html></html>"
    response.close.return_value = None

    with patch.object(
        gov_advisories,
        "fetch_json",
        return_value={"vulnerabilities": vulnerabilities},
    ), patch.object(
        gov_advisories, "_fetch_xml", return_value=_rss(650)
    ), patch.object(
        gov_advisories.requests, "get", return_value=response
    ):
        result = gov_advisories.collect_public_advisories()

    assert len(result["kev"]) == 650
    assert len([row for row in result["advisories"] if row["source"] == "CISA"]) == 650
    assert result["source_errors"] == []
