"""Regression tests for retired provider integrations and local caches.

Rate-limited/credentialed external API wrappers are intentionally absent.
The remaining DNS/email caches are local utility functions.
"""
import importlib.util

import pytest

import aegis.runner as runner


@pytest.mark.parametrize(
    "module_name",
    [
        "aegis.tentacles.shodan",
        "aegis.tentacles.virus_total",
        "aegis.tentacles.abuse_ipdb",
        "aegis.tentacles.intel",
    ],
)
def test_retired_provider_api_modules_are_not_available(module_name):
    assert importlib.util.find_spec(module_name) is None


def test_cached_dns_uses_cache(monkeypatch):
    runner._dns_cache.clear()
    call_count = 0

    def fake_resolve(name, rtype, resolvers):
        nonlocal call_count
        call_count += 1
        return {"agree": True, "values": ["1.2.3.4"], "errors": {}}

    monkeypatch.setattr("aegis.tentacles.dns.resolve", fake_resolve)
    result1 = runner.cached_dns("example.com", "A", tuple())
    assert result1["agree"] is True
    assert call_count == 1

    result2 = runner.cached_dns("example.com", "A", tuple())
    assert result2 is result1
    assert call_count == 1


def test_cached_dns_expiration(monkeypatch):
    runner._dns_cache.clear()
    call_count = 0

    def fake_resolve(name, rtype, resolvers):
        nonlocal call_count
        call_count += 1
        return {"agree": True, "values": ["10.0.0.1"], "errors": {}}

    monkeypatch.setattr("aegis.tentacles.dns.resolve", fake_resolve)
    monkeypatch.setattr(
        runner, "_dns_resolver",
        type("_Resolver", (), {"ttl": 0})(),
        raising=False,
    )

    first = runner.cached_dns("example.com", "A", tuple())
    second = runner.cached_dns("example.com", "A", tuple())
    assert first is not second
    assert call_count == 2


def test_cached_email_uses_cache(monkeypatch):
    runner._email_cache.clear()
    call_count = 0

    def fake_check(value):
        nonlocal call_count
        call_count += 1
        return [{"spam": False}]

    monkeypatch.setattr("aegis.tentacles.email.check", fake_check)
    first = runner.cached_email("test@example.com")
    assert first[0]["spam"] is False
    assert call_count == 1

    second = runner.cached_email("test@example.com")
    assert second is first
    assert call_count == 1
