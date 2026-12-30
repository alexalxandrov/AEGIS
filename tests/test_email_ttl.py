from aegis.tentacles import email


def test_email_policy_preserves_actual_txt_rrset_ttls(monkeypatch):
    def fake_resolve(query_name, record_type, _resolvers):
        assert record_type == "TXT"
        if query_name == "example.com":
            return {"values": ['"v=spf1 -all"'], "ttl": 120, "errors": {}}
        if query_name == "_dmarc.example.com":
            return {"values": ['"v=DMARC1; p=reject"'], "ttl": 90, "errors": {}}
        if query_name == "google._domainkey.example.com":
            return {"values": ['"v=DKIM1; k=rsa"'], "ttl": 70, "errors": {}}
        if query_name == "default._domainkey.example.com":
            return {"values": ['"v=DKIM1; k=rsa"'], "ttl": 30, "errors": {}}
        return {"values": [], "ttl": None, "errors": {query_name: "no_answer"}}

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


def test_email_policy_does_not_guess_ttl_for_missing_or_incomplete_answers(monkeypatch):
    def fake_resolve(query_name, record_type, _resolvers):
        assert record_type == "TXT"
        if query_name == "example.com":
            return {"values": [], "ttl": None, "errors": {query_name: "no_answer"}}
        if query_name == "_dmarc.example.com":
            return {"values": ['"v=DMARC1; p=none"'], "ttl": None, "errors": {}}
        if query_name == "google._domainkey.example.com":
            return {"values": ['"v=DKIM1; k=rsa"'], "ttl": 45, "errors": {}}
        return {"values": [], "ttl": None, "errors": {query_name: "no_answer"}}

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
