from __future__ import annotations

import dns.exception as dns_exception
import dns.resolver as dns_resolver

from aegis.retry import is_transient_exception, retry_call
from aegis.tentacles import dns as dns_tentacle


def test_retry_call_retries_timeout_once_and_returns_success():
    calls = []
    sleeps = []

    def operation():
        calls.append(1)
        if len(calls) == 1:
            raise TimeoutError("temporary timeout")
        return "ok"

    result = retry_call(
        operation,
        sleep=sleeps.append,
        base_delay_seconds=0.2,
        max_delay_seconds=0.5,
    )
    assert result == "ok"
    assert len(calls) == 2
    assert sleeps == [0.2]


def test_retry_call_does_not_retry_permanent_errors():
    calls = []

    def operation():
        calls.append(1)
        raise ValueError("malformed source response")

    try:
        retry_call(operation, sleep=lambda _delay: None)
    except ValueError as exc:
        assert "malformed" in str(exc)
    else:
        raise AssertionError("ValueError must propagate")
    assert len(calls) == 1


def test_retry_call_respects_retry_after_larger_than_retry_budget():
    calls = []

    class TooManyRequests(Exception):
        def __init__(self):
            self.response = type(
                "Response", (), {"status_code": 429, "headers": {"Retry-After": "60"}}
            )()

    def operation():
        calls.append(1)
        raise TooManyRequests()

    try:
        retry_call(
            operation,
            max_attempts=3,
            max_delay_seconds=1,
            sleep=lambda _delay: None,
        )
    except TooManyRequests:
        pass
    else:
        raise AssertionError("publisher backoff should stop this invocation")
    assert len(calls) == 1


def test_dns_resolver_temporary_timeout_recovers_on_single_retry():
    calls = []
    sleeps = []

    def query(_name, _rtype, _resolver):
        calls.append(1)
        if len(calls) == 1:
            raise dns_exception.Timeout()
        return ["192.0.2.10"]

    result = dns_tentacle.resolve(
        "retry.example", "A", ["192.0.2.53"],
        query_fn=query, sleep_fn=sleeps.append,
    )
    assert result["values"] == ["192.0.2.10"]
    assert result["errors"] == {}
    assert result["agree"] is True
    assert result["retry_attempts"] == {"192.0.2.53": 1}
    assert len(calls) == 2
    assert sleeps == [0.15]


def test_dns_nxdomain_and_nodata_are_not_retried():
    calls = []

    def nxdomain(_name, _rtype, _resolver):
        calls.append(1)
        raise dns_resolver.NXDOMAIN()

    result = dns_tentacle.resolve(
        "negative.example", "A", ["system"],
        query_fn=nxdomain, sleep_fn=lambda _delay: None,
    )
    assert result["errors"] == {"system": "nxdomain"}
    assert result["retry_attempts"] == {"system": 0}
    assert len(calls) == 1


def test_dns_persistent_timeout_returns_unknown_not_negative_proof():
    calls = []

    def timeout(_name, _rtype, _resolver):
        calls.append(1)
        raise dns_exception.Timeout()

    result = dns_tentacle.resolve(
        "timeout.example", "A", ["system"],
        query_fn=timeout, sleep_fn=lambda _delay: None,
    )
    assert result["errors"] == {"system": "timeout"}
    assert result["retry_attempts"] == {"system": 1}
    assert result["agree"] is False
    assert len(calls) == 2


def test_mixed_resolver_timeout_after_retry_is_not_authoritative_absence():
    calls: dict[str, int] = {}

    def query(_name, _rtype, resolver):
        calls[resolver] = calls.get(resolver, 0) + 1
        if resolver == "192.0.2.54":
            raise dns_exception.Timeout()
        raise dns_resolver.NXDOMAIN()

    result = dns_tentacle.resolve(
        "mixed.example", "A", ["system", "192.0.2.54"],
        query_fn=query, sleep_fn=lambda _delay: None,
    )
    assert result["errors"] == {
        "system": "nxdomain",
        "192.0.2.54": "timeout",
    }
    assert result["agree"] is False
    assert calls == {"system": 1, "192.0.2.54": 2}
    assert sum(calls.values()) == 3


def test_retry_classifier_is_narrow():
    assert is_transient_exception(TimeoutError())
    assert is_transient_exception(ConnectionError())
    assert is_transient_exception(dns_exception.Timeout())
    assert not is_transient_exception(ValueError())
    assert not is_transient_exception(dns_resolver.NXDOMAIN())
