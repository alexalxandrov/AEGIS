from unittest.mock import patch

from aegis import db, runner, collectors
from aegis.tentacles import team_cymru


class FakeSocket:
    def __init__(self, payload):
        self.payload = payload
        self.sent = b""
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.closed = True

    def settimeout(self, _timeout):
        pass

    def sendall(self, value):
        self.sent += value

    def recv(self, _size):
        if self.payload is None:
            return b""
        value, self.payload = self.payload, None
        return value


def test_parse_team_cymru_verbose_response_validates_ip_and_prefix():
    response = (
        "AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n"
        "15169 | 8.8.8.8 | 8.8.8.0/24 | US | arin | 1992-12-01 | GOOGLE, US\n"
        "999999999999 | 8.8.4.4 | 8.8.4.0/24 | US | arin | 1992-12-01 | invalid ASN\n"
        "15169 | 8.8.4.4 | 1.1.1.0/24 | US | arin | 1992-12-01 | wrong prefix\n"
    )
    rows = [
        team_cymru._parse_record(line)
        for line in response.splitlines()
    ]
    parsed = [row for row in rows if row]
    assert parsed == [{
        "ip": "8.8.8.8",
        "asn": 15169,
        "asn_label": "AS15169",
        "prefix": "8.8.8.0/24",
        "country_code": "US",
        "registry": "arin",
        "allocated": "1992-12-01",
        "asn_name": "GOOGLE, US",
        "source": "team_cymru_ip_asn",
        "service": "Team Cymru IP-to-ASN Mapping",
    }]


def test_lookup_many_groups_ipv4_ipv6_and_filters_non_global_addresses():
    ipv4 = (
        "AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n"
        "15169 | 8.8.8.8 | 8.8.8.0/24 | US | arin | 1992-12-01 | GOOGLE, US\n"
    ).encode()
    ipv6 = (
        "AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n"
        "15169 | 2001:4860:4860::8888 | 2001:4860::/32 | US | arin | 2005-03-14 | GOOGLE, US\n"
    ).encode()
    sockets = [FakeSocket(ipv4), FakeSocket(ipv6)]
    with patch.object(
        team_cymru.socket, "create_connection", side_effect=sockets
    ) as connect:
        result = team_cymru.lookup_many([
            "8.8.8.8",
            "192.168.1.10",
            "2001:4860:4860::8888",
            "8.8.8.8",
        ])

    assert connect.call_count == 2
    assert "8.8.8.8" in sockets[0].sent.decode("ascii")
    assert "2001:4860:4860::8888" in sockets[1].sent.decode("ascii")
    assert all("begin" in item.sent.decode("ascii") and "end" in item.sent.decode("ascii") for item in sockets)
    assert [row["ip"] for row in result["items"]] == [
        "8.8.8.8", "2001:4860:4860::8888",
    ]
    assert result["unmapped"] == []
    assert result["source_errors"] == []


def test_lookup_many_uses_250_only_as_wire_batch_size_and_processes_all_ips():
    assert team_cymru.MAX_ADDRESSES == 250
    addresses = [
        str(__import__("ipaddress").ip_address(0x08080000 + index))
        for index in range(1, 252)
    ]
    sockets = [FakeSocket(b"AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name")
               for _ in range(2)]
    with patch.object(
        team_cymru.socket, "create_connection", side_effect=sockets
    ) as connect:
        result = team_cymru.lookup_many(addresses, limit=250)

    assert connect.call_count == 2
    assert len(result["unmapped"]) == 251
    assert result["source_errors"] == []
    assert sockets[0].sent.decode("ascii").count(chr(10)) == 253
    assert sockets[1].sent.decode("ascii").count(chr(10)) == 4


def test_collector_and_runner_store_team_cymru_graph_evidence_with_four_hour_cache():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('Team Cymru graph',1)"
        )
        ip_id, _ = runner._insert_asset(connection, 1, "ip", "8.8.8.8", "THIRD_PARTY")
        connection.commit()
        record = {
            "ip": "8.8.8.8",
            "asn": 15169,
            "asn_label": "AS15169",
            "prefix": "8.8.8.0/24",
            "country_code": "US",
            "registry": "arin",
            "allocated": "1992-12-01",
            "asn_name": "GOOGLE, US",
            "source": "team_cymru_ip_asn",
            "service": "Team Cymru IP-to-ASN Mapping",
        }
        result = collectors.CollectorItems([{
            "key": "team_cymru",
            "asset_value": "8.8.8.8",
            "value": record,
        }])
        with patch(
            "aegis.collectors.team_cymru_ip_mappings", return_value=result
        ) as lookup:
            first = runner.run_org(
                connection, "Team Cymru graph", real_sources=True,
                enabled_sources={"team_cymru"},
            )
            second = runner.run_org(
                connection, "Team Cymru graph", real_sources=True,
                enabled_sources={"team_cymru"},
            )

        lookup.assert_called_once_with(["8.8.8.8"])
        assert first["team_cymru_checked"] == 1
        assert second["team_cymru_cached"] == 1
        asn = connection.execute(
            "SELECT id,value FROM asset WHERE kind='asn'"
        ).fetchone()
        prefix = connection.execute(
            "SELECT id,value FROM asset WHERE kind='cidr'"
        ).fetchone()
        assert asn["value"] == "as15169"
        assert prefix["value"] == "8.8.8.0/24"
        assert connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel='team_cymru_origin_asn'",
            (ip_id, asn["id"]),
        ).fetchone()
        assert connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel='team_cymru_announced_prefix'",
            (ip_id, prefix["id"]),
        ).fetchone()
        observations = connection.execute(
            "SELECT COUNT(*) FROM observation WHERE asset_id=? AND source='intel' AND key='team_cymru'",
            (ip_id,),
        ).fetchone()[0]
        assert observations == 1
    finally:
        connection.close()
