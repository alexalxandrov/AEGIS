"""Tests for conservative evidence-class confidence aggregation."""
from aegis import db
from aegis.confidence import aggregate_asset_confidence


def test_repeated_observations_within_one_class_do_not_stack():
    rows = [
        {"evidence_class": "dns", "confidence": 0.6, "attribution_confidence": 0},
        {"evidence_class": "DNS", "confidence": 0.8, "attribution_confidence": 0},
    ]
    existence, attribution = aggregate_asset_confidence(rows, now=100)
    assert existence == 0.8
    assert attribution == 0.0


def test_independent_classes_combine_and_attribution_stays_separate():
    rows = [
        {"evidence_class": "dns", "confidence": 0.6, "attribution_confidence": 0.0},
        {"evidence_class": "ct", "confidence": 0.7, "attribution_confidence": 0.4},
    ]
    existence, attribution = aggregate_asset_confidence(rows, now=100)
    assert existence == 0.88
    assert attribution == 0.4


def test_expired_or_unclassified_evidence_does_not_raise_scores():
    rows = [
        {
            "evidence_class": "old-dns", "confidence": 0.99,
            "attribution_confidence": 0.9, "last_confirmed": 10, "ttl": 20,
        },
        {"evidence_class": None, "confidence": 1.0, "attribution_confidence": 1.0},
    ]
    assert aggregate_asset_confidence(rows, now=100) == (0.0, 0.0)


def test_database_persists_and_recomputes_asset_confidence():
    conn = db.connect(":memory:")
    try:
        org = conn.execute("SELECT id FROM organization LIMIT 1").fetchone()["id"]
        asset_id, _ = db.insert_asset(conn, int(org), "domain", "confidence.example")

        db.insert_observation(
            conn, asset_id, "dns-a", "a", ["192.0.2.10"],
            source_class="passive", evidence_class="dns",
            confidence=0.6,
        )
        row = conn.execute(
            "SELECT existence_conf,attribution_conf FROM asset WHERE id=?",
            (asset_id,),
        ).fetchone()
        assert row["existence_conf"] == 0.6
        assert row["attribution_conf"] == 0.0

        db.insert_observation(
            conn, asset_id, "dns-b", "a", ["192.0.2.10"],
            source_class="passive", evidence_class="dns",
            confidence=0.8,
        )
        db.insert_observation(
            conn, asset_id, "ct", "names", ["confidence.example"],
            source_class="passive", evidence_class="certificate_transparency",
            confidence=0.7, attribution_confidence=0.4,
        )
        row = conn.execute(
            "SELECT existence_conf,attribution_conf FROM asset WHERE id=?",
            (asset_id,),
        ).fetchone()
        assert row["existence_conf"] == 0.94
        assert row["attribution_conf"] == 0.4
    finally:
        conn.close()
