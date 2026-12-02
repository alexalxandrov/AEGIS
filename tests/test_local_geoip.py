import csv
import gzip
import ipaddress

from aegis.tentacles import local_geoip


def _fixture(path):
    with gzip.open(path, "wt", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        base = int(ipaddress.IPv4Address("8.8.0.0"))
        for index in range(1000):
            start = str(ipaddress.IPv4Address(base + index * 256))
            end = str(ipaddress.IPv4Address(base + index * 256 + 255))
            writer.writerow([
                start, end, "NA", "US", "California",
                f"City {index}", "37.4229", "-122.085",
            ])
        writer.writerow([
            "2001:4860::",
            "2001:4860:ffff:ffff:ffff:ffff:ffff:ffff",
            "NA", "US", "California", "Mountain View", "37.4229", "-122.085",
        ])


def test_dbip_city_lite_import_and_local_ipv4_ipv6_lookup(tmp_path):
    archive = tmp_path / "dbip-city-lite.csv.gz"
    database = tmp_path / "geo.sqlite3"
    _fixture(archive)

    imported = local_geoip.import_csv_gz(
        archive, path=database, release="2026-12", sha256="fixture-sha256"
    )
    assert imported["ranges"] == 1001
    assert imported["by_family"] == {"4": 1000, "6": 1}

    ipv4 = local_geoip.lookup_many(["8.8.0.8"], path=database)
    ipv6 = local_geoip.lookup_many(["2001:4860:4860::8888"], path=database)

    assert ipv4["items"][0]["city"] == "City 0"
    assert ipv4["items"][0]["country_code"] == "US"
    assert ipv4["items"][0]["latitude"] == 37.4229
    assert ipv6["items"][0]["city"] == "Mountain View"
    assert ipv6["items"][0]["data_source"] == "DB-IP Lite"
    assert ipv6["items"][0]["license"] == "CC BY 4.0"
    assert ipv6["items"][0]["attribution_url"] == "https://db-ip.com"
    assert local_geoip.status(database)["ready"] is True


def test_dbip_lookup_does_not_contact_external_service(tmp_path, monkeypatch):
    archive = tmp_path / "dbip-city-lite.csv.gz"
    database = tmp_path / "geo.sqlite3"
    _fixture(archive)
    local_geoip.import_csv_gz(archive, path=database, release="2026-12")

    def fail(*args, **kwargs):
        raise AssertionError("local GeoIP lookup must never perform HTTP")

    monkeypatch.setattr(local_geoip.requests, "get", fail)
    monkeypatch.setattr(local_geoip.requests, "head", fail)
    result = local_geoip.lookup_many(["8.8.0.8", "2001:4860:4860::8888"], path=database)
    assert len(result["items"]) == 2
    assert result["source_errors"] == []
