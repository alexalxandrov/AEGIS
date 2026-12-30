from aegis.dns_evidence import classify_dns_rrset_result


def test_positive_rrset_requires_matching_complete_resolver_answers():
    result = classify_dns_rrset_result({
        "agree": True,
        "values": ["192.0.2.10"],
        "per_resolver": {
            "192.0.2.53": ["192.0.2.10"],
            "192.0.2.54": ["192.0.2.10"],
        },
        "errors": {},
    })
    assert result["coverage_complete"] is True
    assert result["outcome"] == "positive"
    assert result["positive_proof"] == "resolver_consensus"
    assert result["negative_proof"] is None


def test_nxdomain_consensus_is_a_negative_proof_only_for_fresh_queries():
    result = classify_dns_rrset_result({
        "agree": True,
        "values": [],
        "per_resolver": {
            "192.0.2.53": [],
            "192.0.2.54": [],
        },
        "errors": {
            "192.0.2.53": "nxdomain",
            "192.0.2.54": "nxdomain",
        },
    })
    assert result["coverage_complete"] is True
    assert result["outcome"] == "negative"
    assert result["negative_proof"] == "nxdomain_consensus"

    cached = classify_dns_rrset_result(
        {
            "agree": True,
            "values": [],
            "per_resolver": {
                "192.0.2.53": [],
                "192.0.2.54": [],
            },
            "errors": {
                "192.0.2.53": "nxdomain",
                "192.0.2.54": "nxdomain",
            },
        },
        cache_info={"cache_hit": True, "age_seconds": 12},
    )
    assert cached["coverage_complete"] is False
    assert cached["outcome"] == "unknown"
    assert cached["negative_proof"] is None


def test_nodata_consensus_is_distinct_from_nxdomain():
    result = classify_dns_rrset_result({
        "agree": True,
        "values": [],
        "per_resolver": {
            "192.0.2.53": [],
            "192.0.2.54": [],
        },
        "errors": {
            "192.0.2.53": "no_answer",
            "192.0.2.54": "no_answer",
        },
    })
    assert result["coverage_complete"] is True
    assert result["outcome"] == "negative"
    assert result["negative_proof"] == "nodata_consensus"


def test_timeout_mixed_answer_and_missing_resolver_outcomes_are_not_absence():
    cases = [
        {
            "agree": False,
            "per_resolver": {"a": [], "b": []},
            "errors": {"a": "nxdomain", "b": "timeout"},
        },
        {
            "agree": False,
            "per_resolver": {"a": ["192.0.2.10"], "b": []},
            "errors": {"b": "nxdomain"},
        },
        {
            "agree": True,
            "per_resolver": {"a": [], "b": []},
            "errors": {"a": "nxdomain"},
        },
        {
            "agree": True,
            "per_resolver": {"a": [], "b": []},
            "errors": {"a": "nxdomain", "b": "no_answer"},
        },
        {
            "agree": True,
            "per_resolver": {"a": [], "b": []},
            "errors": {"a": "no_response", "b": "no_response"},
        },
    ]
    for case in cases:
        evaluated = classify_dns_rrset_result(case)
        assert evaluated["coverage_complete"] is False
        assert evaluated["outcome"] == "unknown"
        assert evaluated["negative_proof"] is None


def test_aaaa_positive_consensus_and_negative_consensus_use_same_complete_proof_contract():
    positive = classify_dns_rrset_result({
        "agree": True,
        "values": ["2001:db8::10"],
        "per_resolver": {
            "192.0.2.53": ["2001:db8::10"],
            "192.0.2.54": ["2001:db8::10"],
        },
        "errors": {},
    })
    assert positive["coverage_complete"] is True
    assert positive["outcome"] == "positive"
    assert positive["positive_proof"] == "resolver_consensus"

    negative = classify_dns_rrset_result({
        "agree": True,
        "values": [],
        "per_resolver": {
            "192.0.2.53": [],
            "192.0.2.54": [],
        },
        "errors": {
            "192.0.2.53": "no_answer",
            "192.0.2.54": "no_answer",
        },
    })
    assert negative["coverage_complete"] is True
    assert negative["outcome"] == "negative"
    assert negative["negative_proof"] == "nodata_consensus"
