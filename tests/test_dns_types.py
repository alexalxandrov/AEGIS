import pytest
from aegis.tentacles.dns import TYPES


def test_dns_types_include_new_records():
    # Ensure the extended list contains the new DNSSEC and record types
    required = {"SOA", "CAA", "PTR", "SRV", "DS", "DNSKEY"}
    assert required.issubset(set(TYPES))

class FakeAnswer(list):
    def __init__(self, values, ttl=None):
        super().__init__(values)
        self.rrset = None if ttl is None else type("RRset", (), {"ttl": ttl})()


def test_dns_resolve_returns_minimum_ttl_when_resolvers_agree():
    from aegis.tentacles import dns

    answers = {
        "1.1.1.1": FakeAnswer(["192.0.2.10"], ttl=80),
        "8.8.8.8": FakeAnswer(["192.0.2.10"], ttl=35),
    }
    result = dns.resolve(
        "example.com", "A", resolvers=("1.1.1.1", "8.8.8.8"),
        query_fn=lambda _name, _rtype, resolver: answers[resolver],
    )
    assert result["agree"] is True
    assert result["values"] == ["192.0.2.10"]
    assert result["ttl"] == 35


def test_dns_resolve_ttl_is_unknown_without_rrset_ttl_or_resolver_agreement():
    from aegis.tentacles import dns

    unknown = dns.resolve(
        "example.com", "A", resolvers=("system",),
        query_fn=lambda *_args: FakeAnswer(["192.0.2.10"]),
    )
    assert unknown["ttl"] is None

    disagree = dns.resolve(
        "example.com", "A", resolvers=("1.1.1.1", "8.8.8.8"),
        query_fn=lambda _name, _rtype, resolver: FakeAnswer(
            ["192.0.2.10"] if resolver == "1.1.1.1" else ["192.0.2.11"],
            ttl=60,
        ),
    )
    assert disagree["agree"] is False
    assert disagree["ttl"] is None


class FakeAnswer(list):
    def __init__(self, values, ttl=None):
        super().__init__(values)
        self.rrset = None if ttl is None else type("RRset", (), {"ttl": ttl})()


def test_dns_resolve_returns_minimum_ttl_when_resolvers_agree():
    from aegis.tentacles import dns

    answers = {
        "1.1.1.1": FakeAnswer(["192.0.2.10"], ttl=80),
        "8.8.8.8": FakeAnswer(["192.0.2.10"], ttl=35),
    }
    result = dns.resolve(
        "example.com", "A", resolvers=("1.1.1.1", "8.8.8.8"),
        query_fn=lambda _name, _rtype, resolver: answers[resolver],
    )
    assert result["agree"] is True
    assert result["values"] == ["192.0.2.10"]
    assert result["ttl"] == 35


def test_dns_resolve_ttl_is_unknown_without_rrset_ttl_or_resolver_agreement():
    from aegis.tentacles import dns

    unknown = dns.resolve(
        "example.com", "A", resolvers=("system",),
        query_fn=lambda *_args: FakeAnswer(["192.0.2.10"]),
    )
    assert unknown["ttl"] is None

    disagree = dns.resolve(
        "example.com", "A", resolvers=("1.1.1.1", "8.8.8.8"),
        query_fn=lambda _name, _rtype, resolver: FakeAnswer(
            ["192.0.2.10"] if resolver == "1.1.1.1" else ["192.0.2.11"],
            ttl=60,
        ),
    )
    assert disagree["agree"] is False
    assert disagree["ttl"] is None
