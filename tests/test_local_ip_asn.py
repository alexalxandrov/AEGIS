import gzip
import ipaddress
from unittest.mock import Mock, patch

from aegis import db, runner, collectors, scope
from aegis.tentacles import local_ip_asn


def _snapshot_bytes():
    rows = []
    base = int(ipaddress.ip_address("8.8.0.1"))
    for index in range(1000):
        address = str(ipaddress.ip_address(base + index))
        rows.append(f"{address}\t{address}\t15169\tUS\tGOOGLE LLC")
    ipv6 = "2001:4860:4860::8888"
    rows.append(f"{ipv6}\t{ipv6}\t15169\tUS\tGOOGLE LLC")
    return gzip.compress(("\n".join(rows) + "\n").encode("utf-8"))


def _response(body):
    response = Mock()
    response.raise_for_status.return_value = None
    response.iter_content.return_value = [body]
    response.close.return_value = None
    return response


def _head(etag):
    response = Mock()
    response.status_code = 200
    response.headers = {"ETag": etag}
    response.close.return_value = None
    return response


def test_snapshot_sync_imports_ipv4_ipv6_and_queries_without_network(tmp_path):
    path = tmp_path / "ip-asn.sqlite3"
    response = _response(_snapshot_bytes())
    with patch.object(local_ip_asn.requests, "head", return_value=_head('"snapshot-1"')) as head, patch.object(
        local_ip_asn.requests, "get", return_value=response
    ) as download:
        result = local_ip_asn.sync(
            path=path, url="https://fixture.invalid/ip2asn.tsv.gz"
        )
        assert result["status"] == "updated"
        assert result["ranges"] == 1001
        download.assert_called_once()

        # The publisher ETag allows a zero-download unchanged check.
        with patch.object(
            local_ip_asn.requests, "get",
            side_effect=AssertionError("unchanged ETag must skip snapshot download"),
        ) as second_download:
            unchanged = local_ip_asn.sync(
                path=path, url="https://fixture.invalid/ip2asn.tsv.gz"
            )
        second_download.assert_not_called()
        assert unchanged["status"] == "unchanged"
        assert unchanged["compressed_bytes"] == 0
    assert head.call_count == 2

    with patch.object(
        local_ip_asn.requests, "get",
        side_effect=AssertionError("lookup must not perform HTTP requests"),
    ):
        found = local_ip_asn.lookup_many(
            ["8.8.0.1", "8.8.0.250", "2001:4860:4860::8888", "1.1.1.1"],
            path=path,
        )

    assert [row["ip"] for row in found["items"]] == [
        "8.8.0.1", "8.8.0.250", "2001:4860:4860::8888",
    ]
    assert all(row["asn"] == 15169 for row in found["items"])
    assert found["unmapped"] == ["1.1.1.1"]
    snapshot = local_ip_asn.status(path)
    assert snapshot["ready"] is True
    assert snapshot["ranges"] == 1001


def test_failed_snapshot_update_keeps_previous_database_intact(tmp_path):
    path = tmp_path / "ip-asn.sqlite3"
    with patch.object(
        local_ip_asn.requests, "head", return_value=_head('"good-snapshot"')
    ), patch.object(
        local_ip_asn.requests, "get", return_value=_response(_snapshot_bytes())
    ):
        local_ip_asn.sync(path=path, url="https://fixture.invalid/good.tsv.gz")

    broken = gzip.compress(b"not-an-ip\tnot-an-ip\t0\tUS\tinvalid\n")
    with patch.object(
        local_ip_asn.requests, "head", return_value=_head('"changed-bad-snapshot"')
    ), patch.object(
        local_ip_asn.requests, "get", return_value=_response(broken)
    ):
        try:
            local_ip_asn.sync(path=path, url="https://fixture.invalid/bad.tsv.gz")
        except ValueError:
            pass
        else:
            raise AssertionError("invalid replacement should be rejected")

    result = local_ip_asn.lookup_many(["8.8.0.1"], path=path)
    assert result["items"][0]["asn"] == 15169
    assert local_ip_asn.status(path)["ranges"] == 1001


def test_local_asn_collector_and_runner_add_graph_provenance():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('Local ASN graph',1)"
        )
        ip_id, _ = runner._insert_asset(
            connection, 1, "ip", "8.8.8.8", scope=scope.THIRD_PARTY
        )
        connection.commit()
        result = collectors.CollectorItems([{
            "key": "local_ip2asn",
            "asset_value": "8.8.8.8",
            "value": {
                "ip": "8.8.8.8",
                "asn": 15169,
                "asn_label": "AS15169",
                "country_code": "US",
                "asn_name": "GOOGLE LLC",
                "source": "local_ip2asn",
                "service": "Local IPtoASN snapshot",
            },
        }])
        with patch(
            "aegis.collectors.local_ip_asn_mappings", return_value=result
        ) as lookup:
            stats = runner.run_org(
                connection, "Local ASN graph", real_sources=True,
                enabled_sources={"local_ip2asn"},
            )

        lookup.assert_called_once_with(["8.8.8.8"])
        assert stats["local_ip2asn_checked"] == 1
        asn = connection.execute(
            "SELECT id,value FROM asset WHERE kind='asn'"
        ).fetchone()
        assert asn["value"] == "AS15169"
        assert connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel='local_ip2asn_origin_asn'",
            (ip_id, asn["id"]),
        ).fetchone()
        evidence = connection.execute(
            "SELECT source,key FROM observation WHERE asset_id=? ORDER BY id DESC LIMIT 1",
            (ip_id,),
        ).fetchone()
        assert evidence["source"] == "intel"
        assert evidence["key"] == "local_ip2asn"
    finally:
        connection.close()
