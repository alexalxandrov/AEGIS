from unittest.mock import patch

from aegis.tentacles.bgp import BGP
from aegis.tentacles.wayback import Wayback


def test_bgp_uses_ripe_prefix_overview_for_ipv4_and_ipv6():
    payload = {
        "data": {
            "resource": "192.0.2.5",
            "block": {"resource": "192.0.2.0/24"},
            "asns": [{"asn": 64500, "holder": "Example ASN"}],
        }
    }
    with patch("aegis.tentacles.bgp.fetch_json", return_value=payload) as fetch:
        result = BGP(None).run("192.0.2.5")
    assert result["bgp_prefix"] == "192.0.2.0/24"
    assert result["bgp_asns"] == [{"asn": 64500, "holder": "Example ASN"}]
    assert "prefix-overview" in fetch.call_args.args[0]

    with patch("aegis.tentacles.bgp.fetch_json", return_value=payload) as fetch:
        BGP(None).run("2001:db8::5")
    assert "resource=2001:db8::5" in fetch.call_args.args[0]


def test_bgp_rejects_non_ip_without_network_request():
    with patch("aegis.tentacles.bgp.fetch_json") as fetch:
        result = BGP(None).run("example.com")
    assert result == {"bgp_error": "target must be an IPv4 or IPv6 address"}
    fetch.assert_not_called()


def test_wayback_tentacle_returns_sorted_archived_hosts():
    with patch.object(Wayback, "hosts", return_value={"z.example.com", "example.com", "a.example.com"}):
        result = Wayback(None).run("example.com")
    assert result == {"wayback_hosts": ["a.example.com", "example.com", "z.example.com"]}



def test_wayback_urls_parses_historical_cdx_records_and_filters_foreign_hosts():
    import json
    from unittest.mock import MagicMock

    payload = [
        ["original", "timestamp", "statuscode", "mimetype"],
        ["https://example.com/admin/login", "20200102030405", "200", "text/html"],
        ["https://sub.example.com/api/v1", "20210102030405", "302", "text/html"],
        ["https://evil.example.net/path", "20210102030405", "200", "text/html"],
    ]
    response = MagicMock()
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    response.read.return_value = json.dumps(payload).encode()
    with patch("aegis.tentacles.wayback.urllib.request.urlopen", return_value=response):
        records = Wayback.urls("example.com")

    assert len(records) == 2
    assert records[0]["url"] == "https://example.com/admin/login"
    assert records[1]["mime"] == "text/html"
