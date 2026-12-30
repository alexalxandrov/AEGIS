import sqlite3

import dns.rdatatype
import sqlite3

import dns.rdatatype
from aegis.tentacles import dns_history


def test_dns_history_tracks_add_remove_and_keeps_root_boundary(tmp_path):
    path = tmp_path / "aegis.sqlite3"
    answers = {"A": ["192.0.2.10"]}

    def query(name, rrtype, resolvers, timeout):
        if rrtype == "A":
            return "success", answers["A"], 60
        return "negative", [], 0

    first = dns_history.collect(
        ["example.com"], path=path, include_ct=False, include_inventory=False,
        delay_seconds=0, query_fn=query,
    )
    assert first["names"] == 2  # root + _dmarc TXT name
    assert first["current_records"] == 1
    assert first["history_events"] == 1

    answers["A"] = ["192.0.2.11"]
    second = dns_history.collect(
        ["example.com"], path=path, include_ct=False, include_inventory=False,
        delay_seconds=0, query_fn=query,
    )
    assert second["current_records"] == 1
    events = dns_history.history("example.com", "A", path=path)
    assert [event["event_type"] for event in events] == ["added", "removed", "added"]
    assert [event["rdata"] for event in events] == [
        "192.0.2.10", "192.0.2.10", "192.0.2.11"
    ]



def test_negative_dns_ttl_uses_soa_minimum_and_unknown_when_absent():
    class SOARecord:
        minimum = 45

    class SOARRset:
        rdtype = dns.rdatatype.SOA
        ttl = 120

        def __len__(self):
            return 1

        def __getitem__(self, index):
            assert index == 0
            return SOARecord()

    class Response:
        authority = [SOARRset()]

    assert dns_history._negative_cache_ttl(Response()) == 45
    assert dns_history._negative_cache_ttl(object()) is None

    # Legacy collector callbacks use zero as "no negative TTL supplied".
    outcome, records, ttl, error = dns_history._query(
        "missing.example", "A",
        query_fn=lambda *_args: ("negative", [], 0),
    )
    assert (outcome, records, ttl, error) == ("negative", [], None, None)

    # A positive RRset with a real TTL of zero remains explicit and expires now.
    outcome, records, ttl, error = dns_history._query(
        "zero.example", "A",
        query_fn=lambda *_args: ("success", ["192.0.2.1"], 0),
    )
    assert (outcome, records, ttl, error) == (
        "success", ["192.0.2.1"], 0, None
    )

def test_dns_timeout_does_not_mark_records_as_removed(tmp_path):
    path = tmp_path / "aegis.sqlite3"
    def first_query(name, rrtype, resolvers, timeout):
        if rrtype == "A":
            return "success", ["198.51.100.20"], 120
        return "negative", [], 0

    dns_history.collect(
        ["example.net"], path=path, include_ct=False, include_inventory=False,
        delay_seconds=0, query_fn=first_query,
    )

    def failed_query(name, rrtype, resolvers, timeout):
        if rrtype == "A":
            return "error", [], 0, "timeout"
        return "negative", [], 0

    dns_history.collect(
        ["example.net"], path=path, include_ct=False, include_inventory=False,
        delay_seconds=0, query_fn=failed_query,
    )
    events = dns_history.history("example.net", "A", path=path)
    assert [event["event_type"] for event in events] == ["added"]
    assert dns_history.status(path=path)["current_records"] == 1



def test_dns_history_propagates_rr_ttl_to_primary_observation(tmp_path):
    path = tmp_path / "aegis-ttl.sqlite3"
    ttl = {"value": 60}

    def query(name, rrtype, resolvers, timeout):
        if rrtype == "A":
            return "success", ["192.0.2.55"], ttl["value"]
        return "negative", [], 0

    dns_history.collect(
        ["ttl.example"], path=path, include_ct=False, include_inventory=False,
        delay_seconds=0, query_fn=query,
    )
    connection = sqlite3.connect(path)
    try:
        rows = connection.execute(
            """SELECT ttl,last_confirmed FROM observation
               WHERE source='dns_history' AND key='A'"""
        ).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == 60
        first_confirmation = rows[0][1]
        negative = connection.execute(
            """SELECT ttl FROM observation
               WHERE source='dns_history' AND key='TXT'"""
        ).fetchone()
        assert negative is not None
        assert negative[0] is None
    finally:
        connection.close()

    # Same record with a provider-refreshed TTL updates the existing current
    # observation instead of creating a duplicate observation row.
    ttl["value"] = 35
    dns_history.collect(
        ["ttl.example"], path=path, include_ct=False, include_inventory=False,
        delay_seconds=0, query_fn=query,
    )
    connection = sqlite3.connect(path)
    try:
        rows = connection.execute(
            """SELECT ttl,last_confirmed FROM observation
               WHERE source='dns_history' AND key='A'"""
        ).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == 35
        assert rows[0][1] >= first_confirmation
    finally:
        connection.close()

    # An upstream timeout is not a refresh and must not mutate the last known
    # TTL or claim that the RR disappeared.
    def failed_query(name, rrtype, resolvers, timeout):
        if rrtype == "A":
            return "error", [], 0, "timeout"
        return "negative", [], 0

    dns_history.collect(
        ["ttl.example"], path=path, include_ct=False, include_inventory=False,
        delay_seconds=0, query_fn=failed_query,
    )
    connection = sqlite3.connect(path)
    try:
        rows = connection.execute(
            """SELECT ttl FROM observation
               WHERE source='dns_history' AND key='A'"""
        ).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == 35
    finally:
        connection.close()

def test_dns_scope_validation_rejects_suffix_confusion():
    assert dns_history._under_root("www.example.com", "example.com")
    assert not dns_history._under_root("example.com.attacker.test", "example.com")
    assert dns_history.normalize_domain("EXAMPLE.COM.") == "example.com"
