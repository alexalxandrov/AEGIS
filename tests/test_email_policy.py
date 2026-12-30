from __future__ import annotations

from unittest.mock import patch

from aegis.tentacles.email import Email


_RESOLVERS = ("1.1.1.1", "8.8.8.8")


def _answer(values, *, ttl=None, errors=None, agree=True):
    return {
        "values": values,
        "ttl": ttl,
        "agree": agree,
        "per_resolver": {
            resolver: list(values) for resolver in _RESOLVERS
        },
        "errors": errors or {},
    }


def test_email_policy_does_not_promote_disagreeing_dns_answers():
    def resolve(name, _rtype, _resolvers):
        if name == "example.com":
            return {
                "values": ['"v=spf1 -all"'],
                "ttl": None,
                "agree": False,
                "per_resolver": {
                    "1.1.1.1": ['"v=spf1 -all"'],
                    "8.8.8.8": [],
                },
                "errors": {"8.8.8.8": "no_answer"},
            }
        return {
            "values": [],
            "ttl": None,
            "agree": True,
            "per_resolver": {resolver: [] for resolver in _RESOLVERS},
            "errors": {resolver: "no_answer" for resolver in _RESOLVERS},
        }

    with (
        patch("aegis.tentacles.email.config.DNS_RESOLVERS", _RESOLVERS),
        patch("aegis.tentacles.email.dnsmod.resolve", side_effect=resolve),
    ):
        result = Email.check("example.com")

    assert result["spf"]["status"] == "unknown"
    assert result["spf"]["reason"] == "resolver_disagreement"
    assert result["_ttls"]["spf"] is None
    assert result["dmarc"] == {"status": "missing"}
    assert result["_ttls"]["dmarc"] is None


def test_email_policy_uses_only_consensus_txt_ttls_for_positive_and_missing_records():
    def resolve(name, _rtype, _resolvers):
        if name == "example.com":
            # SPF is present in an agreed TXT RRset.
            return _answer(['"v=spf1 -all"', '"verification=ok"'], ttl=120)
        if name == "_dmarc.example.com":
            # The TXT RRset is complete and agreed, but contains no DMARC policy.
            return _answer(['"verification=ok"'], ttl=60)
        if name == "selector1._domainkey.example.com":
            return _answer(['"v=DKIM1; k=rsa"'], ttl=45)
        return {
            "values": [],
            "ttl": None,
            "agree": True,
            "per_resolver": {resolver: [] for resolver in _RESOLVERS},
            "errors": {resolver: "no_answer" for resolver in _RESOLVERS},
        }

    with (
        patch("aegis.tentacles.email.config.DNS_RESOLVERS", _RESOLVERS),
        patch("aegis.tentacles.email.dnsmod.resolve", side_effect=resolve),
    ):
        result = Email.check("example.com")

    assert result["spf"] == "v=spf1 -all"
    assert result["dmarc"] == {"status": "missing"}
    assert result["dkim"] == ["selector1"]
    assert result["_ttls"] == {
        "spf": 120,
        "dmarc": 60,
        "dkim": 45,
    }


def test_email_policy_missing_from_empty_negative_txt_answer_has_unknown_ttl():
    def resolve(_name, _rtype, _resolvers):
        return {
            "values": [],
            "ttl": None,
            "agree": True,
            "per_resolver": {resolver: [] for resolver in _RESOLVERS},
            "errors": {resolver: "no_answer" for resolver in _RESOLVERS},
        }

    with (
        patch("aegis.tentacles.email.config.DNS_RESOLVERS", _RESOLVERS),
        patch("aegis.tentacles.email.dnsmod.resolve", side_effect=resolve),
    ):
        result = Email.check("example.com")

    assert result["spf"] == {"status": "missing"}
    assert result["dmarc"] == {"status": "missing"}
    assert result["_ttls"] == {
        "spf": None,
        "dmarc": None,
        "dkim": None,
    }
