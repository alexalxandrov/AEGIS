from aegis.tentacles import email


RESOLVERS = ("1.1.1.1", "8.8.8.8")


def _complete(values, *, ttl=None):
    return {
        "values": list(values),
        "ttl": ttl,
        "agree": True,
        "per_resolver": {name: list(values) for name in RESOLVERS},
        "errors": {},
    }


def _negative():
    return {
        "values": [],
        "ttl": None,
        "agree": True,
        "per_resolver": {name: [] for name in RESOLVERS},
        "errors": {name: "no_answer" for name in RESOLVERS},
    }


def test_email_policy_preserves_actual_txt_rrset_ttls(monkeypatch):
    def fake_resolve(query_name, record_type, _resolvers):
        assert record_type == "TXT"
        if query_name == "example.com":
            return _complete(['"v=spf1 -all"'], ttl=120)
        if query_name == "_dmarc.example.com":
            return _complete(['"v=DMARC1; p=reject"'], ttl=90)
        if query_name == "google._domainkey.example.com":
            return _complete(['"v=DKIM1; k=rsa"'], ttl=70)
        if query_name == "default._domainkey.example.com":
            return _complete(['"v=DKIM1; k=rsa"'], ttl=30)
        return _negative()

    monkeypatch.setattr(email.dnsmod, "resolve", fake_resolve)
    result = email.Email.check("example.com")

    assert result["spf"] == "v=spf1 -all"
    assert result["dmarc"] == "v=DMARC1; p=reject"
    assert result["dkim"] == ["google", "default"]
    assert result["_ttls"] == {
        "spf": 120,
        "dmarc": 90,
        "dkim": 30,
    }
    assert result["_evaluations"]["spf"]["coverage_complete"] is True
    assert result["_evaluations"]["dmarc"]["coverage_complete"] is True


def test_email_policy_does_not_guess_ttl_for_missing_or_incomplete_answers(monkeypatch):
    def fake_resolve(query_name, record_type, _resolvers):
        assert record_type == "TXT"
        if query_name == "example.com":
            return _negative()
        if query_name == "_dmarc.example.com":
            return _complete(['"v=DMARC1; p=none"'], ttl=None)
        if query_name == "google._domainkey.example.com":
            return _complete(['"v=DKIM1; k=rsa"'], ttl=45)
        return _negative()

    monkeypatch.setattr(email.dnsmod, "resolve", fake_resolve)
    result = email.Email.check("example.com")

    assert result["spf"] == {"status": "missing"}
    assert result["dmarc"] == "v=DMARC1; p=none"
    assert result["dkim"] == ["google"]
    assert result["_ttls"] == {
        "spf": None,
        "dmarc": None,
        "dkim": 45,
    }
    assert result["_evaluations"]["spf"]["coverage_complete"] is True


def test_email_policy_marks_partial_resolver_coverage_unknown_not_missing(monkeypatch):
    def fake_resolve(query_name, record_type, _resolvers):
        assert record_type == "TXT"
        if query_name == "example.com":
            return {
                "values": ['"v=spf1 -all"'],
                "ttl": None,
                "agree": False,
                "per_resolver": {
                    "1.1.1.1": [],
                    "8.8.8.8": ['"v=spf1 -all"'],
                },
                "errors": {"1.1.1.1": "no_answer"},
            }
        return _negative()

    monkeypatch.setattr(email.dnsmod, "resolve", fake_resolve)
    result = email.Email.check("example.com")

    assert result["spf"]["status"] == "unknown"
    assert result["_ttls"]["spf"] is None
    assert result["_evaluations"]["spf"]["coverage_complete"] is False
    assert result["_evaluations"]["spf"]["outcome"] == "unknown"
