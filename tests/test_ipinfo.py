from unittest.mock import patch

import pytest

from aegis.tentacles import ipinfo
from aegis import db, runner


def test_ipinfo_legacy_public_lookup_extracts_network_metadata_without_token():
    payload = {
        "ip": "8.8.8.8",
        "hostname": "dns.google",
        "city": "Mountain View",
        "region": "California",
        "country": "US",
        "loc": "37.4056,-122.0775",
        "org": "AS15169 Google LLC",
        "timezone": "America/Los_Angeles",
    }
    with patch.object(ipinfo, "fetch_json", return_value=payload) as fetch:
        result = ipinfo.lookup("8.8.8.8")

    assert fetch.call_count == 1
    assert fetch.call_args.args[0] == "https://ipinfo.io/8.8.8.8/json"
    assert "token=" not in fetch.call_args.args[0]
    assert result == {
        "ip": "8.8.8.8",
        "hostname": "dns.google",
        "asn": "AS15169",
        "org": "AS15169 Google LLC",
        "country": "US",
        "source": "ipinfo_legacy_public",
    }
    assert "loc" not in result
    assert "city" not in result


def test_ipinfo_rejects_private_addresses_before_network():
    with patch.object(ipinfo, "fetch_json") as fetch:
        with pytest.raises(ValueError):
            ipinfo.lookup("192.168.1.10")
    fetch.assert_not_called()


def test_ipinfo_rejects_mismatched_response_ip():
    with patch.object(ipinfo, "fetch_json", return_value={"ip": "1.1.1.1"}):
        with pytest.raises(ValueError):
            ipinfo.lookup("8.8.8.8")


def test_ipinfo_extracts_asn_with_no_org_prefix_noise():
    with patch.object(ipinfo, "fetch_json", return_value={
        "ip": "1.1.1.1",
        "org": "AS13335 Cloudflare, Inc.",
        "country": "AU",
    }):
        result = ipinfo.lookup("1.1.1.1")
    assert result["asn"] == "AS13335"
    assert result["country"] == "AU"



def test_runner_stores_ipinfo_graph_evidence_and_seven_day_cache():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('IPinfo graph test',1)"
        )
        connection.execute(
            "INSERT INTO seed(org_id,kind,value,verified,created) VALUES(1,'ip','8.8.8.8',0,1)"
        )
        connection.commit()
        payload = {
            "ip": "8.8.8.8",
            "hostname": "dns.google",
            "asn": "AS15169",
            "org": "AS15169 Google LLC",
            "country": "US",
            "source": "ipinfo_legacy_public",
        }
        with patch("aegis.collectors.ipinfo_tentacle.lookup", return_value=payload) as lookup:
            first = runner.run_org(
                connection, "IPinfo graph test", real_sources=True,
                enabled_sources={"ipinfo"},
            )
            second = runner.run_org(
                connection, "IPinfo graph test", real_sources=True,
                enabled_sources={"ipinfo"},
            )

        assert lookup.call_count == 1
        assert first["obs_new"] >= 1
        assert second["ipinfo_cached"] == 1
        ip_id = connection.execute(
            "SELECT id FROM asset WHERE kind='ip' AND value='8.8.8.8'"
        ).fetchone()["id"]
        hostname_id = connection.execute(
            "SELECT id FROM asset WHERE kind='domain' AND value='dns.google'"
        ).fetchone()["id"]
        asn_id = connection.execute(
            "SELECT id FROM asset WHERE kind='asn' AND value='AS15169'"
        ).fetchone()["id"]
        relations = {
            row["rel"] for row in connection.execute(
                "SELECT rel FROM edge WHERE src=?", (ip_id,)
            )
        }
        assert "ipinfo_hostname" in relations
        assert "ipinfo_origin_asn" in relations
        assert connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=?",
            (ip_id, hostname_id),
        ).fetchone()
        assert connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=?",
            (ip_id, asn_id),
        ).fetchone()
    finally:
        connection.close()
