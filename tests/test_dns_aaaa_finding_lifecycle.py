from __future__ import annotations

import json
import time

from aegis import db, diff, store
from aegis.source_evidence import apply_dns_aaaaaaa_lifecycle_policy, record_source_evaluation
from aegis.sources import ensure_registry


def _connection():
    connection = db.connect(":memory:")
    connection.execute(
        "INSERT INTO organization(name,created) VALUES('DNS finding lifecycle',1)"
    )
    org_id = connection.execute(
        "SELECT id FROM organization WHERE name='DNS finding lifecycle'"
    ).fetchone()["id"]
    ensure_registry(connection)
    connection.execute(
        """UPDATE source_registry SET meta_json=?
           WHERE LOWER(name)='dns'""",
        (json.dumps({
            "fixture": "example.com",
            "absence_authoritative": True,
            "absence_authoritative_datasets": ["domain_dns_AAAAAAA_rrset"],
            "negative_proof_classes": [
                "nxdomain_consensus", "nodata_consensus"
            ],
        }),),
    )
    asset_id, _ = store.upsert_asset(
        connection, org_id, "domain", "lifecycle6.example"
    )
    observation_id = connection.execute(
        """INSERT INTO observation(
               asset_id,source,source_class,key,value,
               evidence_hash,first_seen,last_confirmed
           ) VALUES(?,'dns_AAAA','dns','2001:db8::10','"2001:db8::10"',
                    'initial-dns-aaaa',100,100)""",
        (asset_id,),
    ).lastrowid
    created = diff.save(connection, [{
        "asset_id": asset_id,
        "kind": "DNS_AAAA_PRESENT",
        "severity": "info",
        "text": "lifecycle6.example: active AAAAAAA record 2001:db8::10",
        "obs": [observation_id],
        "identity": {"rrtype": "AAAA", "value": "2001:db8::10"},
    }])
    assert len(created) == 1
    finding_id = created[0]["finding_id"]
    finding = connection.execute(
        "SELECT * FROM finding WHERE id=?", (finding_id,)
    ).fetchone()
    assert finding["classification"] == "fact"
    assert finding["proof_class"] == "source_observation"
    assert finding["is_hypothesis"] == 0
    return connection, org_id, asset_id, observation_id, finding_id


def _record_dns_run(
    connection, org_id, asset_id, *,
    started, finished, outcome, negative_proof=None,
    cache_hit=False, coverage_complete=True,
):
    cursor = connection.execute(
        """INSERT INTO scan_run(
               org_id,mode,status,sources_json,created,started,finished
           ) VALUES(?,'passive','done','["dns"]',?,?,?)""",
        (org_id, started - 1, started, finished),
    )
    run_id = int(cursor.lastrowid)
    connection.execute(
        """INSERT INTO scan_task(run_id,source,status,started,finished)
           VALUES(?,'dns','done',?,?)""",
        (run_id, started, finished),
    )
    asset_result = {
        "coverage_complete": coverage_complete,
        "outcome": outcome,
        "resolver_count": 2,
        "cache_hit": cache_hit,
    }
    if outcome == "negative" and negative_proof:
        asset_result["negative_proof"] = negative_proof
    if outcome == "positive":
        asset_result.update({
            "positive_proof": "resolver_consensus",
            "values": ["2001:db8::10"],
        })
    details = {
        "asset_results": {str(asset_id): asset_result},
        "resolver_errors": [],
    }
    evaluation_id = record_source_evaluation(
        connection,
        run_id=run_id,
        source="dns",
        dataset_key="domain_dns_AAAAAAA_rrset",
        asset_ids=[asset_id],
        status="done",
        coverage_complete=coverage_complete,
        absence_authoritative=coverage_complete,
        details=details,
        started=started,
        finished=finished,
    )
    return evaluation_id


def test_dns_aaaaaaa_finding_resolves_only_on_authoritative_negative_and_reopens_on_positive():
    connection, org_id, asset_id, observation_id, finding_id = _connection()
    try:
        negative_evaluation = _record_dns_run(
            connection, org_id, asset_id,
            started=200, finished=201,
            outcome="negative", negative_proof="nodata_consensus",
        )
        negative = apply_dns_aaaaaaa_lifecycle_policy(connection, negative_evaluation)
        assert negative["applied"] is True
        assert negative["resolved_finding_ids"] == [finding_id]
        assert negative["reopened_finding_ids"] == []

        resolved = connection.execute(
            """SELECT state,occurrence_count,resolution_source_evaluation_id,
                      resolution_proof,obs_ids
               FROM finding WHERE id=?""",
            (finding_id,),
        ).fetchone()
        assert resolved["state"] == "resolved"
        assert resolved["occurrence_count"] == 1
        assert resolved["resolution_source_evaluation_id"] == negative_evaluation
        assert resolved["resolution_proof"] == "nodata_consensus"
        assert json.loads(resolved["obs_ids"]) == [observation_id]

        # A new, live positive observation after the negative evaluation
        # reopens this same rule identity and advances the occurrence counter.
        connection.execute(
            "UPDATE observation SET last_confirmed=300.5 WHERE id=?",
            (observation_id,),
        )
        positive_evaluation = _record_dns_run(
            connection, org_id, asset_id,
            started=300, finished=301, outcome="positive",
        )
        positive = apply_dns_aaaaaaa_lifecycle_policy(connection, positive_evaluation)
        assert positive["applied"] is True
        assert positive["resolved_finding_ids"] == []
        assert positive["reopened_finding_ids"] == [finding_id]

        reopened = connection.execute(
            """SELECT state,occurrence_count,resolution_source_evaluation_id,
                      resolution_proof,obs_ids FROM finding WHERE id=?""",
            (finding_id,),
        ).fetchone()
        assert reopened["state"] == "open"
        assert reopened["occurrence_count"] == 2
        assert reopened["resolution_source_evaluation_id"] is None
        assert reopened["resolution_proof"] is None
        assert json.loads(reopened["obs_ids"]) == [observation_id]

        history = connection.execute(
            """SELECT event_type,new_state,occurrence_count,
                      source_evaluation_id,resolution_proof
               FROM finding_event WHERE finding_id=? ORDER BY id""",
            (finding_id,),
        ).fetchall()
        assert [row["event_type"] for row in history] == [
            "created", "source_resolved", "reopened"
        ]
        assert history[1]["new_state"] == "resolved"
        assert history[1]["source_evaluation_id"] == negative_evaluation
        assert history[1]["resolution_proof"] == "nodata_consensus"
        assert history[2]["new_state"] == "open"
        assert history[2]["occurrence_count"] == 2
        assert history[2]["source_evaluation_id"] == negative_evaluation
        assert history[2]["resolution_proof"] == "nodata_consensus"
    finally:
        connection.close()


def test_dns_aaaaaaa_findings_are_not_resolved_by_cached_negative_or_failed_source():
    connection, org_id, asset_id, _observation_id, finding_id = _connection()
    try:
        cached_run = _record_dns_run(
            connection, org_id, asset_id,
            started=200, finished=201,
            outcome="unknown", cache_hit=True, coverage_complete=False,
        )
        denied = apply_dns_aaaaaaa_lifecycle_policy(connection, cached_run)
        assert denied["applied"] is False
        assert connection.execute(
            "SELECT state FROM finding WHERE id=?", (finding_id,)
        ).fetchone()["state"] == "open"

        # A subsequent failed source evaluation supersedes older authority
        # and is never interpreted as proof that the record disappeared.
        failed_run = connection.execute(
            """INSERT INTO scan_run(
                   org_id,mode,status,sources_json,created,started,finished
               ) VALUES(?,'passive','done','["dns"]',299,300,301)""",
            (org_id,),
        ).lastrowid
        connection.execute(
            """INSERT INTO scan_task(run_id,source,status,started,finished)
               VALUES(?,'dns','failed',300,301)""",
            (failed_run,),
        )
        failed_evaluation = record_source_evaluation(
            connection,
            run_id=int(failed_run),
            source="dns",
            dataset_key="domain_dns_AAAAAAA_rrset",
            asset_ids=[asset_id],
            status="failed",
            coverage_complete=False,
            absence_authoritative=False,
            details={"reason": "resolver timeout"},
            started=300,
            finished=301,
        )
        failed = apply_dns_aaaaaaa_lifecycle_policy(connection, failed_evaluation)
        assert failed["applied"] is False
        assert connection.execute(
            "SELECT state FROM finding WHERE id=?", (finding_id,)
        ).fetchone()["state"] == "open"
    finally:
        connection.close()


def test_replaying_older_dns_aaaaaaa_negative_evaluation_cannot_close_after_newer_positive():
    connection, org_id, asset_id, _observation_id, finding_id = _connection()
    try:
        negative_evaluation = _record_dns_run(
            connection, org_id, asset_id,
            started=200, finished=201,
            outcome="negative", negative_proof="nxdomain_consensus",
        )
        positive_evaluation = _record_dns_run(
            connection, org_id, asset_id,
            started=300, finished=301,
            outcome="positive",
        )
        result = apply_dns_aaaaaaa_lifecycle_policy(connection, negative_evaluation)
        assert result["applied"] is True
        assert result["resolved_finding_ids"] == []
        assert result["skipped_findings"] == 1
        assert connection.execute(
            "SELECT state FROM finding WHERE id=?", (finding_id,)
        ).fetchone()["state"] == "open"
        assert positive_evaluation > negative_evaluation
    finally:
        connection.close()
