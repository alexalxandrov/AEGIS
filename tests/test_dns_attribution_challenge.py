from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from aegis import attribution, config, db, jobs, scope
from aegis.api.app import create_app


def _inventory():
    connection = db.connect(":memory:")
    org_id = connection.execute(
        "INSERT INTO organization(name,created) VALUES('attribution-test',?)",
        (time.time(),),
    ).lastrowid
    asset_id, _ = db.insert_asset(
        connection, int(org_id), "domain", "control.example", scope=scope.VERIFIED
    )
    return connection, int(org_id), int(asset_id)


def test_challenge_returns_nonce_once_and_stores_only_hash():
    connection, org_id, asset_id = _inventory()
    try:
        challenge = attribution.create_dns_control_challenge(
            connection, asset_id, now=100
        )
        token = challenge["txt_value"].split("=", 1)[1]
        row = connection.execute(
            "SELECT * FROM asset_attribution_challenge WHERE id=?",
            (challenge["id"],),
        ).fetchone()
        assert row["status"] == "pending"
        assert row["txt_name"] == "_aegis-verification.control.example"
        assert row["token_sha256"] == hashlib.sha256(token.encode()).hexdigest()
        assert token not in row["token_sha256"]
        assert token not in row["txt_name"]
        event = connection.execute(
            "SELECT details_json FROM asset_attribution_event WHERE challenge_id=?",
            (challenge["id"],),
        ).fetchone()
        assert token not in event["details_json"]
        assert challenge["token_returned_once"] is True
        assert challenge["expires_at"] == 100 + attribution.CHALLENGE_TTL_SECONDS
    finally:
        connection.close()


def test_challenge_requires_verified_domain_and_rejects_ip_literal():
    connection, _org_id, asset_id = _inventory()
    try:
        connection.execute(
            "UPDATE asset SET scope='CANDIDATE' WHERE id=?", (asset_id,)
        )
        try:
            attribution.create_dns_control_challenge(connection, asset_id, now=100)
        except attribution.AttributionChallengeError as exc:
            assert exc.code == "verified_scope_required"
        else:
            raise AssertionError("CANDIDATE asset must not receive a domain-control challenge")

        connection.execute(
            "UPDATE asset SET scope='VERIFIED',value='192.0.2.10' WHERE id=?",
            (asset_id,),
        )
        try:
            attribution.create_dns_control_challenge(connection, asset_id, now=100)
        except attribution.AttributionChallengeError as exc:
            assert exc.code == "domain_required"
        else:
            raise AssertionError("IP literal must not receive a DNS domain-control challenge")
    finally:
        connection.close()


def test_two_resolver_nonce_consensus_creates_attribution_evidence():
    connection, _org_id, asset_id = _inventory()
    try:
        challenge = attribution.create_dns_control_challenge(
            connection, asset_id, now=100
        )
        token = challenge["txt_value"]

        def query(name, record_type, resolver):
            assert name == "_aegis-verification.control.example"
            assert record_type == "TXT"
            return [f'"{token}"']

        result = attribution.verify_dns_control_challenge(
            connection,
            challenge["id"],
            resolvers=["192.0.2.53", "192.0.2.54"],
            query_fn=query,
            now=200,
        )
        assert result["verified"] is True
        assert result["status"] == "verified"
        assert result["attribution_confidence"] == 0.9
        observation = connection.execute(
            "SELECT * FROM observation WHERE id=?",
            (result["evidence_observation_id"],),
        ).fetchone()
        assert observation["source"] == "dns_control_challenge"
        assert observation["evidence_class"] == "dns_control_challenge"
        assert observation["attribution_confidence"] == 0.9
        assert observation["evidence_ref"] == f"attribution-challenge:{challenge['id']}"
        assert token.split("=", 1)[1] not in observation["value"]
        event = connection.execute(
            "SELECT event_type,outcome FROM asset_attribution_event WHERE challenge_id=? ORDER BY id DESC LIMIT 1",
            (challenge["id"],),
        ).fetchone()
        assert tuple(event) == ("verified", "nonce_consensus")
        assert connection.execute(
            "SELECT status FROM asset_attribution_challenge WHERE id=?",
            (challenge["id"],),
        ).fetchone()["status"] == "verified"
    finally:
        connection.close()


def test_one_resolver_is_not_sufficient_and_does_not_raise_attribution():
    connection, _org_id, asset_id = _inventory()
    try:
        challenge = attribution.create_dns_control_challenge(
            connection, asset_id, now=100
        )
        called = []

        def query(*args):
            called.append(args)
            return [challenge["txt_value"]]

        result = attribution.verify_dns_control_challenge(
            connection, challenge["id"], resolvers=["192.0.2.53"],
            query_fn=query, now=200,
        )
        assert result["verified"] is False
        assert result["reason"] == "at_least_two_resolvers_required"
        assert called == []
        score = connection.execute(
            "SELECT attribution_conf FROM asset WHERE id=?", (asset_id,)
        ).fetchone()[0]
        assert score == 0.0
    finally:
        connection.close()


def test_resolver_disagreement_is_inconclusive_and_does_not_create_evidence():
    connection, _org_id, asset_id = _inventory()
    try:
        challenge = attribution.create_dns_control_challenge(
            connection, asset_id, now=100
        )
        token = challenge["txt_value"]

        def query(_name, _rtype, resolver):
            if resolver == "192.0.2.53":
                return [f'"{token}"']
            return ['"aegis-verification=wrong-token"']

        result = attribution.verify_dns_control_challenge(
            connection, challenge["id"],
            resolvers=["192.0.2.53", "192.0.2.54"],
            query_fn=query, now=200,
        )
        assert result["verified"] is False
        assert result["reason"] == "mismatch"
        assert connection.execute(
            "SELECT COUNT(*) FROM observation WHERE source='dns_control_challenge'"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT attribution_conf FROM asset WHERE id=?", (asset_id,)
        ).fetchone()[0] == 0.0
    finally:
        connection.close()


def test_expired_challenge_never_queries_dns():
    connection, _org_id, asset_id = _inventory()
    try:
        challenge = attribution.create_dns_control_challenge(
            connection, asset_id, now=100, ttl_seconds=60
        )
        called = []
        result = attribution.verify_dns_control_challenge(
            connection, challenge["id"], resolvers=["192.0.2.53", "192.0.2.54"],
            query_fn=lambda *args: called.append(args) or [],
            now=160,
        )
        assert result["status"] == "expired"
        assert result["verified"] is False
        assert called == []
        assert connection.execute(
            "SELECT status FROM asset_attribution_challenge WHERE id=?",
            (challenge["id"],),
        ).fetchone()[0] == "expired"
    finally:
        connection.close()


def test_scope_change_after_challenge_blocks_dns_verification():
    connection, _org_id, asset_id = _inventory()
    try:
        challenge = attribution.create_dns_control_challenge(
            connection, asset_id, now=100
        )
        connection.execute(
            "UPDATE asset SET scope='CANDIDATE' WHERE id=?", (asset_id,)
        )
        called = []
        result = attribution.verify_dns_control_challenge(
            connection, challenge["id"],
            resolvers=["192.0.2.53", "192.0.2.54"],
            query_fn=lambda *args: called.append(args) or [],
            now=200,
        )
        assert result["verified"] is False
        assert result["reason"] == "verified_scope_required"
        assert called == []
        assert connection.execute(
            "SELECT COUNT(*) FROM observation WHERE source='dns_control_challenge'"
        ).fetchone()[0] == 0
    finally:
        connection.close()


def test_attribution_event_history_is_append_only():
    connection, _org_id, asset_id = _inventory()
    try:
        challenge = attribution.create_dns_control_challenge(
            connection, asset_id, now=100
        )
        event = connection.execute(
            "SELECT id FROM asset_attribution_event WHERE challenge_id=?",
            (challenge["id"],),
        ).fetchone()
        try:
            connection.execute(
                "UPDATE asset_attribution_event SET outcome='edited' WHERE id=?",
                (event["id"],),
            )
        except Exception as exc:
            assert "append-only" in str(exc)
        else:
            raise AssertionError("attribution audit events must not be mutable")
        try:
            connection.execute(
                "DELETE FROM asset_attribution_event WHERE id=?", (event["id"],)
            )
        except Exception as exc:
            assert "append-only" in str(exc)
        else:
            raise AssertionError("attribution audit events must not be deletable")
    finally:
        connection.close()


def test_attribution_challenge_api_returns_nonce_once_and_hides_it_from_history(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", Path(tmp_path))
    monkeypatch.setattr(config, "DB_PATH", Path(tmp_path) / "attribution-api.sqlite3")
    monkeypatch.setattr(jobs, "start_scheduler", lambda *args, **kwargs: False)
    monkeypatch.setattr(jobs, "stop_scheduler", lambda *args, **kwargs: None)
    from aegis.api.app import create_app

    client = TestClient(create_app())
    with client:
        org = client.post("/api/orgs", json={"name": "attribution-api"})
        assert org.status_code == 201
        org_id = org.json()["id"]
        seed = client.post(
            f"/api/orgs/{org_id}/seeds",
            json={"kind": "domain", "value": "api-control.example"},
        )
        assert seed.status_code == 201
        asset_id = seed.json()["asset_id"]
        scope_response = client.post(
            f"/api/assets/{asset_id}/scope",
            json={"scope": "VERIFIED", "method": "ui", "note": "Owner authorized this domain."},
        )
        assert scope_response.status_code == 200

        challenge = client.post(f"/api/assets/{asset_id}/attribution-challenges")
        assert challenge.status_code == 201
        token_value = challenge.json()["txt_value"]
        assert challenge.json()["txt_name"] == "_aegis-verification.api-control.example"

        history = client.get(f"/api/assets/{asset_id}/attribution-challenges")
        assert history.status_code == 200
        assert token_value not in history.text
        assert token_value.split("=", 1)[1] not in history.text
        assert "token_sha256" not in history.text
