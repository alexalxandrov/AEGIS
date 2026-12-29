from __future__ import annotations

import pytest

from aegis import scope
from aegis.engine import AEGISEngine
from aegis.tentacles.subtakeover import Subtakeover


@pytest.fixture
def scoped_engine(tmp_path):
    engine = AEGISEngine(tmp_path / "subtakeover.sqlite3", org_name="Takeover tests")
    root_id = engine.get_or_create_asset_id("example.com")
    target_id = engine.get_or_create_asset_id("target.fake")
    scope.set_scope(
        engine.db, root_id, scope.VERIFIED,
        ai_decision="test", method="operator",
    )
    scope.set_scope(
        engine.db, target_id, scope.VERIFIED,
        ai_decision="test", method="operator",
    )
    engine.db.commit()
    yield engine
    engine.db.close()


@pytest.fixture
def mock_dns(monkeypatch):
    monkeypatch.setattr(
        "aegis.tentacles.subtakeover.DNS.resolve",
        lambda self, domain, rtype: {"values": ["target.fake"]},
    )


def test_takeover_https_404(monkeypatch, mock_dns, scoped_engine):
    """A verified CNAME target with HTTPS 404 is classified as a candidate."""
    calls = []

    def status(url):
        calls.append(url)
        return 404 if url.startswith("https://") else 200

    monkeypatch.setattr(Subtakeover, "_status", staticmethod(status))
    result = Subtakeover(scoped_engine).check("example.com")

    assert result[0]["value"] is True
    assert calls == ["https://target.fake", "http://target.fake"]
    assert result[0]["evidence"][0]["method"] == "HEAD"


def test_takeover_fallback_http(monkeypatch, mock_dns, scoped_engine):
    """HTTPS 200 but HTTP 404 is still recorded as a candidate."""
    calls = []

    def status(url):
        calls.append(url)
        return 200 if url.startswith("https://") else 404

    monkeypatch.setattr(Subtakeover, "_status", staticmethod(status))
    result = Subtakeover(scoped_engine).check("example.com")

    assert result[0]["value"] is True
    assert calls == ["https://target.fake", "http://target.fake"]


def test_no_takeover(monkeypatch, mock_dns, scoped_engine):
    """Both HTTPS and HTTP 200 result in no takeover candidate."""
    calls = []

    def status(url):
        calls.append(url)
        return 200

    monkeypatch.setattr(Subtakeover, "_status", staticmethod(status))
    result = Subtakeover(scoped_engine).check("example.com")

    assert result[0]["value"] is False
    assert calls == ["https://target.fake", "http://target.fake"]
