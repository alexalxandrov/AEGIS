from unittest.mock import patch

from aegis import collectors
from aegis.tentacles import local_geoip


def test_local_geoip_collector_preserves_ip_and_dbip_attribution():
    payload = {
        "items": [{
            "ip": "8.8.8.8",
            "country_code": "US",
            "city": "Mountain View",
            "latitude": 37.4229,
            "longitude": -122.085,
            "data_source": "DB-IP Lite",
            "attribution": "IP Geolocation by DB-IP",
            "attribution_url": "https://db-ip.com",
            "license": "CC BY 4.0",
        }],
        "source_errors": [],
    }
    with patch.object(local_geoip, "lookup_many", return_value=payload) as lookup:
        result = collectors.local_geoip_mappings(["8.8.8.8"])

    lookup.assert_called_once_with(["8.8.8.8"])
    assert result[0]["asset_value"] == "8.8.8.8"
    assert result[0]["value"]["city"] == "Mountain View"
    assert result[0]["value"]["attribution_url"] == "https://db-ip.com"
    assert result.source_errors == []
