"""Conservative evidence-class confidence aggregation and persistence."""
from __future__ import annotations

import time
from aegis import db, store
from aegis.confidence import (
    aggregate_asset_confidence,
    classify_runner_observation,
)


def test_repeated_observations_in_one_class_do_not_stack():
    observations = [
        {"evidence_class": "dns", "confidence": 0.6, "attribution_confidence": 0.0},
        {"evidence_class": "DNS", "confidence": 0.8, "attribution_confidence": 0.0},
        {"evidence_class": None, "confidence": 1.0, "attribution_confidence": 1.0},
    ]
    assert aggregate_asset_confidence(observations, now=100) == (0.8, 0.0)


def test_independent_reviewed_classes_combine_existence_only():
    observations = [
        {"evidence_class": "dns", "confidence": 0.8, "attribution_confidence": 0.0},
        {"evidence_class": "certificate_transparency", "confidence": 0.85, "attribution_confidence": 0.0},
    ]
    existence, attribution = aggregate_asset_confidence(observations, now=100)
    assert existence == 0.97
    assert attribution == 0.0


def test_expired_or_invalid_ttl_evidence_does_not_raise_confidence():
    observations = [
        {
            "evidence_class": "old-dns", "confidence": 0.99,
            "attribution_confidence": 0.9, "last_confirmed": 10, "ttl": 20,
        },
        {
            "evidence_class": "invalid-ttl", "confidence": 0.9,
            "attribution_confidence": 0.8, "last_confirmed": 90, "ttl": -1,
        },
        {"evidence_class": "", "confidence": 1.0, "attribution_confidence": 1.0},
    ]
    assert aggregate_asset_confidence(observations, now=100) == (0.0, 0.0)


def test_known_runner_sources_are_classified_without_attribution():
    dns = classify_runner_observation("dns_A", "192.0.2.1")
    ct = classify_runner_observation("ct", "certificates")
    unknown = classify_runner_observation("unknown_vendor", "record")
    assert dns == ("dns_resolver_observation", 0.8, 0.0)
    assert ct == ("certificate_transparency", 0.85, 0.0)
    assert unknown is None


def test_store_path_recomputes_confidence_and_repeat_poll_is_idempotent():
    connection = db.connect(":memory:")
    try:
        org_id = connection.execute(
            "INSERT INTO organization(name,created) VALUES(?,?)",
            ("confidence-test-1", time.time()),
        ).lastrowid
        asset_id, _ = db.insert_asset(
            connection, int(org_id), "domain", "confidence.example"
        )
        changed, first_observation = store.observe_with_id(
            connection, asset_id, "dns_A", "192.0.2.10", "192.0.2.10",
            allow_empty=True,
        )
        assert changed is True
        assert first_observation is not None

        changed, repeated_observation = store.observe_with_id(
            connection, asset_id, "dns_A", "192.0.2.10", "192.0.2.10",
            allow_empty=True,
        )
        assert changed is False
        assert repeated_observation == first_observation

        row = connection.execute(
            "SELECT existence_conf,attribution_conf FROM asset WHERE id=?",
            (asset_id,),
        ).fetchone()
        assert row["existence_conf"] == 0.8
        assert row["attribution_conf"] == 0.0

        store.observe_with_id(
            connection, asset_id, "ct", "names", ["confidence.example"],
            allow_empty=True,
        )
        row = connection.execute(
            "SELECT existence_conf,attribution_conf FROM asset WHERE id=?",
            (asset_id,),
        ).fetchone()
        assert row["existence_conf"] == 0.97
        assert row["attribution_conf"] == 0.0
        assert connection.execute(
            "SELECT COUNT(*) FROM observation WHERE asset_id=?",
            (asset_id,),
        ).fetchone()[0] == 2
    finally:
        connection.close()


def test_database_path_persists_explicit_evidence_class_and_direct_attribution():
    connection = db.connect(":memory:")
    try:
        org_id = connection.execute(
            "INSERT INTO organization(name,created) VALUES(?,?)",
            ("confidence-test-2", time.time()),
        ).lastrowid
        asset_id, _ = db.insert_asset(
            connection, int(org_id), "domain", "explicit-confidence.example"
        )
        db.insert_observation(
            connection,
            asset_id,
            "operator_attestation_fixture",
            "ownership",
            "operator-confirmed",
            source_class="passive",
            confidence=0.9,
            evidence_class="direct_operator_attestation",
            attribution_confidence=0.75,
        )
        row = connection.execute(
            """SELECT evidence_class,confidence,attribution_confidence
               FROM observation WHERE asset_id=?""",
            (asset_id,),
        ).fetchone()
        assert row["evidence_class"] == "direct_operator_attestation"
        assert row["confidence"] == 0.9
        assert row["attribution_confidence"] == 0.75
        asset = connection.execute(
            "SELECT existence_conf,attribution_conf FROM asset WHERE id=?",
            (asset_id,),
        ).fetchone()
        assert asset["existence_conf"] == 0.9
        assert asset["attribution_conf"] == 0.75
    finally:
        connection.close()


def test_direct_db_observation_uses_only_reviewed_source_classification():
    connection = db.connect(":memory:")
    try:
        org_id = connection.execute(
            "INSERT INTO organization(name,created) VALUES(?,?)",
            ("confidence-test-3", time.time()),
        ).lastrowid
        asset_id, _ = db.insert_asset(
            connection, int(org_id), "domain", "direct-db.example"
        )
        db.insert_observation(
            connection, asset_id, "dns_A", "A", "192.0.2.44"
        )
        classified = connection.execute(
            "SELECT evidence_class,confidence,attribution_confidence FROM observation WHERE asset_id=?",
            (asset_id,),
        ).fetchone()
        assert classified["evidence_class"] == "dns_resolver_observation"
        assert classified["confidence"] == 0.8
        assert classified["attribution_confidence"] == 0.0

        unknown_asset, _ = db.insert_asset(
            connection, int(org_id), "domain", "unknown-source.example"
        )
        db.insert_observation(
            connection, unknown_asset, "unreviewed_provider", "record", "value",
        )
        unclassified = connection.execute(
            "SELECT evidence_class FROM observation WHERE asset_id=?",
            (unknown_asset,),
        ).fetchone()
        assert unclassified["evidence_class"] is None
        score = connection.execute(
            "SELECT existence_conf,attribution_conf FROM asset WHERE id=?",
            (unknown_asset,),
        ).fetchone()
        assert tuple(score) == (0.0, 0.0)
    finally:
        connection.close()


def test_repeated_observation_without_new_ttl_does_not_clear_existing_ttl():
    connection = db.connect(":memory:")
    try:
        org_id = connection.execute(
            "INSERT INTO organization(name,created) VALUES(?,?)",
            ("confidence-test-4", time.time()),
        ).lastrowid
        asset_id, _ = db.insert_asset(
            connection, int(org_id), "domain", "ttl-preservation.example"
        )
        db.insert_observation(
            connection, asset_id, "dns_A", "A", "192.0.2.30", ttl=60
        )
        db.insert_observation(
            connection, asset_id, "dns_A", "A", "192.0.2.30"
        )
        row = connection.execute(
            "SELECT ttl FROM observation WHERE asset_id=?",
            (asset_id,),
        ).fetchone()
        assert row["ttl"] == 60

        store.observe_with_id(
            connection, asset_id, "dns_AAAA", "AAAA", "2001:db8::1",
            allow_empty=True, ttl=120,
        )
        store.observe_with_id(
            connection, asset_id, "dns_AAAA", "AAAA", "2001:db8::1",
            allow_empty=True,
        )
        row = connection.execute(
            "SELECT ttl FROM observation WHERE asset_id=? AND source='dns_AAAA'",
            (asset_id,),
        ).fetchone()
        assert row["ttl"] == 120
    finally:
        connection.close()
