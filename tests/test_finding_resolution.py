from __future__ import annotations

import json
import time

from aegis import db, diff, sources
from aegis.source_evidence import (
    apply_dns_a_lifecycle_policy,
    record_source_evaluation,
)
from aegis.store import upsert_asset


def _fixture():
    connection = db.connect(":memory:")
    connection.execute("INSERT INTO organization(name) VALUES('finding-resolution')")
    org_id = int(connection.execute(
        "SELECT id FROM organization WHERE name='finding-resolution'"
    ).fetchone()["id"])
    asset_id, _ = upsert_asset(
        connection, org_id, "domain", "lifecycle.example"
    )
    sources.ensure_registry(connection)
    connection.commit()
    return connection, org_id, asset_id


def _dns_a_observation(connection, asset_id, address, *, last_confirmed=None):
    now = time.time()
    cursor = connection.execute(
        """INSERT INTO observation(
               asset_id,source,key,value,evidence_hash,first_seen,last_confirmed
           ) VALUES(?,'dns_A',?,?,?, ?,?)""",
        (
            asset_id, address, json.dumps(address),
            f"fixture-{address}", now - 120,
            now - 120 if last_confirmed is None else last_confirmed,
        ),
    )
    return int(cursor.lastrowid)


def _dns_a_finding(connection, org_id, asset_id, address="192.0.2.44"):
    observation_id = _dns_a_observation(connection, asset_id, address)
    events = [
        event for event in diff.compute(connection, org_id, since=0)
        if event["kind"] == "DNS_A_PRESENT"
        and event["asset_id"] == asset_id
    ]
    assert len(events) == 1
    saved = diff.save(connection, events)
    assert len(saved) == 1
    finding_id = saved[0]["finding_id"]
    row = connection.execute(
        "SELECT * FROM finding WHERE id=?", (finding_id,)
    ).fetchone()
    assert row["classification"] == "fact"
    assert row["proof_class"] == "source_observation"
    assert json.loads(row["obs_ids"]) == [observation_id]
    return finding_id, observation_id


def _record_dns_a_evaluation(
    connection,
    org_id,
    asset_id,
    *,
    outcome="negative",
    status="done",
    coverage_complete=True,
    absence_authoritative=True,
    proof="nxdomain_consensus",
    cache_hit=False,
    resolver_count=2,
    values=None,
    started=None,
    finished=None,
):
    now = time.time()
    task_started = now - 5 if started is None else float(started)
    task_finished = now - 1 if finished is None else float(finished)
    run_cursor = connection.execute(
        """INSERT INTO scan_run(
               org_id,mode,status,sources_json,created,started,finished
           ) VALUES(?,'passive',?,'["dns"]',?,?,?)""",
        (org_id, status, task_started, task_started, task_finished),
    )
    run_id = int(run_cursor.lastrowid)
    connection.execute(
        """INSERT INTO scan_task(run_id,source,status,started,finished)
           VALUES(?,'dns',?,?,?)""",
        (run_id, status, task_started, task_finished),
    )
    result = {
        "outcome": outcome,
        "coverage_complete": coverage_complete,
        "resolver_count": resolver_count,
        "cache_hit": cache_hit,
    }
    if outcome == "negative":
        result["negative_proof"] = proof
    if outcome == "positive":
        result["positive_proof"] = "resolver_consensus"
        result["values"] = list(values or [])
    return record_source_evaluation(
        connection,
        run_id=run_id,
        source="dns",
        dataset_key="domain_dns_A_rrset",
        asset_ids=[asset_id],
        status=status,
        coverage_complete=coverage_complete,
        absence_authoritative=absence_authoritative,
        details={"asset_results": {str(asset_id): result}},
    )


def test_authoritative_dns_a_negative_resolves_only_dns_a_presence_and_is_audited():
    connection, org_id, asset_id = _fixture()
    try:
        finding_id, observation_id = _dns_a_finding(
            connection, org_id, asset_id
        )
        # A historical change fact is not a current-state A-record assertion.
        other = diff.save(connection, [{
            "asset_id": asset_id,
            "kind": "DNS_CHANGE",
            "severity": "medium",
            "text": "Historical DNS A change",
            "obs": [observation_id],
        }])
        other_id = other[0]["finding_id"]
        evaluation_id = _record_dns_a_evaluation(
            connection, org_id, asset_id
        )

        result = apply_dns_a_lifecycle_policy(connection, evaluation_id)
        assert result["applied"] is True
        assert result["resolved_finding_ids"] == [finding_id]
        assert result["reopened_finding_ids"] == []

        resolved = connection.execute(
            """SELECT state,resolution_source_evaluation_id,resolution_proof
               FROM finding WHERE id=?""",
            (finding_id,),
        ).fetchone()
        assert resolved["state"] == "resolved"
        assert resolved["resolution_source_evaluation_id"] == evaluation_id
        assert resolved["resolution_proof"] == "nxdomain_consensus"

        historical = connection.execute(
            "SELECT state FROM finding WHERE id=?", (other_id,)
        ).fetchone()
        assert historical["state"] == "open"

        event = connection.execute(
            """SELECT event_type,source_evaluation_id,resolution_proof,
                      previous_state,new_state
               FROM finding_event WHERE finding_id=?
               ORDER BY id DESC LIMIT 1""",
            (finding_id,),
        ).fetchone()
        assert event["event_type"] == "source_resolved"
        assert event["source_evaluation_id"] == evaluation_id
        assert event["resolution_proof"] == "nxdomain_consensus"
        assert (event["previous_state"], event["new_state"]) == ("open", "resolved")
    finally:
        connection.close()


def test_partial_and_cached_dns_negative_results_never_resolve_a_finding():
    for evaluation_options in (
        {
            "status": "partial",
            "coverage_complete": False,
            "absence_authoritative": False,
            "cache_hit": False,
        },
        {
            "status": "done",
            "coverage_complete": True,
            "absence_authoritative": True,
            "cache_hit": True,
        },
        {
            "status": "done",
            "coverage_complete": True,
            "absence_authoritative": True,
            "cache_hit": False,
            "resolver_count": 1,
        },
    ):
        connection, org_id, asset_id = _fixture()
        try:
            finding_id, _ = _dns_a_finding(connection, org_id, asset_id)
            evaluation_id = _record_dns_a_evaluation(
                connection, org_id, asset_id, **evaluation_options
            )
            result = apply_dns_a_lifecycle_policy(connection, evaluation_id)
            state = connection.execute(
                "SELECT state FROM finding WHERE id=?", (finding_id,)
            ).fetchone()["state"]
            assert state == "open"
            assert result["resolved_finding_ids"] == []
        finally:
            connection.close()


def test_wrong_evidence_source_and_operator_suppression_are_not_auto_resolved():
    connection, org_id, asset_id = _fixture()
    try:
        now = time.time()
        foreign_observation = connection.execute(
            """INSERT INTO observation(
                   asset_id,source,key,value,evidence_hash,first_seen,last_confirmed
               ) VALUES(?,'web','192.0.2.55','"192.0.2.55"','foreign',?,?)""",
            (asset_id, now - 100, now - 100),
        ).lastrowid
        from aegis.finding_identity import finding_identity_key
        identity = finding_identity_key(
            asset_id, "DNS_A_PRESENT",
            {"rrtype": "A", "value": "192.0.2.55"},
        )
        foreign_finding = connection.execute(
            """INSERT INTO finding(
                   asset_id,kind,severity,state,text,obs_ids,created,
                   identity_key,classification,proof_class
               ) VALUES(?,'DNS_A_PRESENT','info','open','wrong source',?,?,
                        ?,'fact','source_observation')""",
            (
                asset_id, json.dumps([foreign_observation]), now, identity,
            ),
        ).lastrowid

        legitimate_id, _ = _dns_a_finding(connection, org_id, asset_id, "192.0.2.56")
        connection.execute(
            "UPDATE finding SET state='accepted' WHERE id=?",
            (legitimate_id,),
        )
        evaluation_id = _record_dns_a_evaluation(
            connection, org_id, asset_id
        )
        result = apply_dns_a_lifecycle_policy(connection, evaluation_id)
        assert result["resolved_finding_ids"] == []
        states = connection.execute(
            "SELECT id,state FROM finding WHERE id IN (?,?) ORDER BY id",
            (foreign_finding, legitimate_id),
        ).fetchall()
        assert [row["state"] for row in states] == ["open", "accepted"]
    finally:
        connection.close()


def test_fresh_positive_dns_a_consensus_reopens_the_same_auto_resolved_finding():
    connection, org_id, asset_id = _fixture()
    try:
        finding_id, observation_id = _dns_a_finding(
            connection, org_id, asset_id, "192.0.2.77"
        )
        negative_id = _record_dns_a_evaluation(
            connection, org_id, asset_id,
            started=time.time() - 40,
            finished=time.time() - 30,
        )
        closed = apply_dns_a_lifecycle_policy(connection, negative_id)
        assert closed["resolved_finding_ids"] == [finding_id]

        positive_started = time.time() + 1
        positive_finished = positive_started + 10
        connection.execute(
            "UPDATE observation SET last_confirmed=? WHERE id=?",
            (positive_started + 1, observation_id),
        )
        positive_id = _record_dns_a_evaluation(
            connection, org_id, asset_id,
            outcome="positive",
            proof=None,
            values=["192.0.2.77"],
            started=positive_started,
            finished=positive_finished,
        )
        reopened = apply_dns_a_lifecycle_policy(connection, positive_id)
        assert reopened["resolved_finding_ids"] == []
        assert reopened["reopened_finding_ids"] == [finding_id]

        row = connection.execute(
            """SELECT state,occurrence_count,resolution_source_evaluation_id,
                      resolution_proof,last_seen,obs_ids
               FROM finding WHERE id=?""",
            (finding_id,),
        ).fetchone()
        assert row["state"] == "open"
        assert row["occurrence_count"] == 2
        assert row["resolution_source_evaluation_id"] is None
        assert row["resolution_proof"] is None
        assert row["last_seen"] == positive_started + 1
        assert json.loads(row["obs_ids"]) == [observation_id]

        event = connection.execute(
            """SELECT event_type,source_evaluation_id,resolution_proof,
                      occurrence_count
               FROM finding_event WHERE finding_id=?
               ORDER BY id DESC LIMIT 1""",
            (finding_id,),
        ).fetchone()
        assert event["event_type"] == "reopened"
        assert event["source_evaluation_id"] == negative_id
        assert event["resolution_proof"] == "nxdomain_consensus"
        assert event["occurrence_count"] == 2
    finally:
        connection.close()



def test_mutated_scan_or_task_timestamp_invalidates_dns_a_closure_authority():
    connection, org_id, asset_id = _fixture()
    try:
        finding_id, _ = _dns_a_finding(connection, org_id, asset_id, "192.0.2.91")
        evaluation_id = _record_dns_a_evaluation(
            connection, org_id, asset_id
        )
        row = connection.execute(
            "SELECT run_id FROM source_evaluation WHERE id=?", (evaluation_id,)
        ).fetchone()
        connection.execute(
            "UPDATE scan_task SET finished=finished+3 WHERE run_id=? AND source='dns'",
            (row["run_id"],),
        )
        result = apply_dns_a_lifecycle_policy(connection, evaluation_id)
        state = connection.execute(
            "SELECT state FROM finding WHERE id=?", (finding_id,)
        ).fetchone()["state"]
        assert result["applied"] is False
        assert result["resolved_finding_ids"] == []
        assert state == "open"

        connection.execute(
            "UPDATE scan_task SET finished=finished-3 WHERE run_id=? AND source='dns'",
            (row["run_id"],),
        )
        connection.execute(
            "UPDATE scan_run SET status='partial' WHERE id=?",
            (row["run_id"],),
        )
        result = apply_dns_a_lifecycle_policy(connection, evaluation_id)
        state = connection.execute(
            "SELECT state FROM finding WHERE id=?", (finding_id,)
        ).fetchone()["state"]
        assert result["applied"] is False
        assert result["resolved_finding_ids"] == []
        assert state == "open"
    finally:
        connection.close()



def test_manual_resolved_finding_is_not_reopened_by_positive_dns_result():
    connection, org_id, asset_id = _fixture()
    try:
        finding_id, observation_id = _dns_a_finding(
            connection, org_id, asset_id, "192.0.2.88"
        )
        connection.execute(
            "UPDATE finding SET state='resolved',resolution_source_evaluation_id=NULL,"
            "resolution_proof=NULL WHERE id=?",
            (finding_id,),
        )
        positive_started = time.time() + 1
        positive_finished = positive_started + 10
        connection.execute(
            "UPDATE observation SET last_confirmed=? WHERE id=?",
            (positive_started + 1, observation_id),
        )
        evaluation_id = _record_dns_a_evaluation(
            connection, org_id, asset_id,
            outcome="positive",
            values=["192.0.2.88"],
            started=positive_started,
            finished=positive_finished,
        )
        result = apply_dns_a_lifecycle_policy(connection, evaluation_id)
        assert result["reopened_finding_ids"] == []
        row = connection.execute(
            "SELECT state,resolution_source_evaluation_id FROM finding WHERE id=?",
            (finding_id,),
        ).fetchone()
        assert row["state"] == "resolved"
        assert row["resolution_source_evaluation_id"] is None
    finally:
        connection.close()
