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


def test_dns_scope_validation_rejects_suffix_confusion():
    assert dns_history._under_root("www.example.com", "example.com")
    assert not dns_history._under_root("example.com.attacker.test", "example.com")
    assert dns_history.normalize_domain("EXAMPLE.COM.") == "example.com"
