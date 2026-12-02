import ipaddress
import sqlite3
from unittest.mock import Mock, patch

from aegis.tentacles import rir_stats


def _delegated_file(path):
    lines = ["2|ripencc|20261202|1002|20261202|+0000"]
    base = int(ipaddress.IPv4Address("8.8.0.1"))
    for index in range(1000):
        ip = str(ipaddress.IPv4Address(base + index))
        lines.append(f"ripencc|US|ipv4|{ip}|1|20200101|allocated|fixture-{index}")
    lines.extend([
        "apnic|US|ipv6|2001:4860::|32|20100101|allocated|v6-fixture",
        "arin|US|asn|15169|1|20000101|allocated|AS-GOOGLE",
    ])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_rir_delegated_import_and_ipv4_ipv6_asn_lookup(tmp_path):
    source = tmp_path / "delegated.txt"
    database = tmp_path / "rir.sqlite3"
    _delegated_file(source)

    result = rir_stats.import_file(source, path=database, sha256="fixture")
    assert result["records"] == 1002
    assert result["by_type"] == {"ipv4": 1000, "ipv6": 1, "asn": 1}

    v4 = rir_stats.lookup_ip("8.8.0.150", path=database)
    v6 = rir_stats.lookup_ip("2001:4860:4860::8888", path=database)
    asn = rir_stats.lookup_asn("AS15169", path=database)

    assert v4["registry"] == "ripencc"
    assert v4["country"] == "US"
    assert v4["extensions"] == "fixture-149"
    assert v6["prefix"] == 32
    assert asn["extensions"] == "AS-GOOGLE"
    assert rir_stats.status(database)["ready"] is True


def test_rir_lookup_excludes_non_global_addresses(tmp_path):
    source = tmp_path / "delegated.txt"
    database = tmp_path / "rir.sqlite3"
    _delegated_file(source)
    rir_stats.import_file(source, path=database)
    assert rir_stats.lookup_ip("127.0.0.1", path=database) is None



def test_existing_unpadded_rir_range_index_is_migrated_in_place(tmp_path):
    database = tmp_path / "old-rir.sqlite3"
    connection = rir_stats._connect(database)
    connection.execute("""
        CREATE TABLE rir_resource (
            registry TEXT NOT NULL,
            country TEXT NOT NULL,
            resource_type TEXT NOT NULL,
            family INTEGER NOT NULL,
            start_num TEXT NOT NULL,
            end_num TEXT NOT NULL,
            prefix INTEGER,
            allocation_date TEXT,
            status TEXT NOT NULL,
            extensions TEXT NOT NULL
        )
    """)
    connection.execute(
        "INSERT INTO rir_resource VALUES(?,?,?,?,?,?,?,?,?,?)",
        ("arin", "US", "ipv4", 4, "134744064", "134744319", 24, "20200101", "allocated", ""),
    )
    connection.commit()
    connection.close()

    # Opening the DB upgrades the old textual sort keys without dropping rows.
    state = rir_stats.status(database)
    assert state["records"] == 1
    connection = sqlite3.connect(database)
    try:
        row = connection.execute(
            "SELECT start_num,end_num FROM rir_resource"
        ).fetchone()
        marker = connection.execute(
            "SELECT value FROM rir_meta WHERE key='index_key_format'"
        ).fetchone()
    finally:
        connection.close()

    assert row == (str(134744064).zfill(39), str(134744319).zfill(39))
    assert marker[0] == "fixed-width-decimal-v1"
    assert rir_stats.lookup_ip("8.8.8.8", path=database)["registry"] == "arin"



def _head(etag):
    response = Mock()
    response.status_code = 200
    response.headers = {"ETag": etag}
    response.close.return_value = None
    return response


def _download_response(body, etag):
    response = Mock()
    response.raise_for_status.return_value = None
    response.headers = {"ETag": etag}
    response.iter_content.return_value = [body]
    response.close.return_value = None
    return response


def test_rir_sync_skips_unchanged_snapshot_using_publisher_etag(tmp_path):
    source = tmp_path / "delegated.txt"
    database = tmp_path / "rir.sqlite3"
    _delegated_file(source)
    payload = source.read_bytes()
    url = "https://fixture.invalid/nro-delegated-stats"

    with patch.object(
        rir_stats.requests, "head", return_value=_head('"rir-snapshot-1"')
    ), patch.object(
        rir_stats.requests, "get", return_value=_download_response(payload, '"rir-snapshot-1"')
    ) as download:
        first = rir_stats.sync(path=database, url=url)
        assert first["status"] == "updated"
        download.assert_called_once()

    with patch.object(
        rir_stats.requests, "head", return_value=_head('"rir-snapshot-1"')
    ), patch.object(
        rir_stats.requests, "get",
        side_effect=AssertionError("unchanged RIR ETag must skip the bulk download"),
    ) as download:
        unchanged = rir_stats.sync(path=database, url=url)
        download.assert_not_called()

    assert unchanged["status"] == "unchanged"
    assert unchanged["bytes"] == 0
    assert rir_stats.status(database)["records"] == 1002
