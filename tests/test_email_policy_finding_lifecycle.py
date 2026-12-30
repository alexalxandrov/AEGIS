from __future__ import annotations

import json

import pytest

from aegis import db, diff, jobs, store
from aegis.source_evidence import apply_email_policy_lifecycle_policy
from aegis.sources import ensure_registry


def _fixture(policy_key: str):
    connection = db.connect(":memory:")
    connection.execute(
        "INSERT INTO organization(name,created) VALUES('Email lifecycle',1)"
    )
    org_id = int(connection.execute(
        "SELECT id FROM organization WHERE name='Email lifecycle'"
    ).fetchone()["id"])
    ensure_registry(connection)
    asset_id, _ = store.upsert_asset(
        connection, org_id, "domain", "mail-lifecycle.example"
    )
    observation_id = connection.execute(
        """INSERT INTO observation(
               asset_id,source,source_class,key,value,evidence_hash,
               first_seen,last_confirmed
           ) VALUES(?,'email','passive',?,?,?,90,90)""",
        (
            asset_id, policy_key, json.dumps({"status": "missing"}),
            f"initial-{policy_key}-missing",
        ),
    ).lastrowid
    finding_kind = "NO_SPF" if policy_key == "spf" else "NO_DMARC"
    created = diff.save(connection, [{
        "asset_id": asset_id,
        "kind": finding_kind,
        "severity": "medium",
        "text": f"mail-lifecycle.example: missing {policy_key.upper()}",
        "obs": [int(observation_id)],
    }])
    assert len(created) == 1
    return connection, org_id, asset_id, int(observation_id), int(created[0]["finding_id"])


def _observation(connection, asset_id, policy_key, value, observed_at, marker):
    cursor = connection.execute(
        """INSERT INTO observation(
               asset_id,source,source_class,key,value,evidence_hash,
               first_seen,last_confirmed
           ) VALUES(?,'email','passive',?,?,?,?,?)""",
        (
            asset_id, policy_key, json.dumps(value), marker,
            observed_at, observed_at,
        ),
    )
    return int(cursor.lastrowid)


def _evaluation(
    connection, org_id, asset_id, policy_key, *,
    started, finished, policy_present, task_status="done", run_status="done",
    resolver_count=2, cache_hit=False,
):
    source_key = f"email_policy_{policy_key}"
    dataset_key = f"domain_email_{policy_key}"
    proof = f"{policy_key}_policy_present_consensus" if policy_present else None
    asset_result = {
        "coverage_complete": True,
        "outcome": "negative" if policy_present else "positive",
        "policy_present": policy_present,
        "negative_proof": proof,
        "resolver_count": resolver_count,
        "cache_hit": cache_hit,
        "records": (
            [f"v={policy_key}1 -all"] if policy_present else []
        ),
    }
    run_id = int(connection.execute(
        """INSERT INTO scan_run(
               org_id,mode,status,sources_json,created,started,finished
           ) VALUES(?,'passive',?,'["email_policy"]',?,?,?)""",
        (org_id, run_status, started - 1, started, finished),
    ).lastrowid)
    connection.execute(
        """INSERT INTO scan_task(run_id,source,status,started,finished)
           VALUES(?,'email_policy',?,?,?)""",
        (run_id, task_status, started, finished),
    )
    result = jobs._record_source_evaluations(
        connection,
        run_id,
        {
            "email_policy": [asset_id],
            source_key: [asset_id],
        },
        {
            dataset_key: {str(asset_id): asset_result},
        },
    )
    selected = [
        item for item in result["recorded"]
        if item["dataset_key"] == dataset_key
    ]
    assert len(selected) == 1, result
    return int(selected[0]["id"])


@pytest.mark.parametrize(
    ("policy_key", "expected_kind"),
    [("spf", "NO_SPF"), ("dmarc", "NO_DMARC")],
)
def test_complete_policy_present_consensus_resolves_only_matching_finding(
    policy_key, expected_kind,
):
    connection, org_id, asset_id, missing_observation, finding_id = _fixture(policy_key)
    try:
        positive_observation = _observation(
            connection,
            asset_id,
            policy_key,
            "v=spf1 -all" if policy_key == "spf" else "v=DMARC1; p=reject",
            100.5,
            f"positive-{policy_key}",
        )
        evaluation_id = _evaluation(
            connection, org_id, asset_id, policy_key,
            started=100, finished=101, policy_present=True,
        )
        result = apply_email_policy_lifecycle_policy(connection, evaluation_id)
        assert result["applied"] is True
        assert result["resolved_finding_ids"] == [finding_id]
        assert result["reopened_finding_ids"] == []

        finding = connection.execute(
            """SELECT state,obs_ids,classification,proof_class,
                      resolution_source_evaluation_id,resolution_proof
               FROM finding WHERE id=?""",
            (finding_id,),
        ).fetchone()
        assert finding["state"] == "resolved"
        assert json.loads(finding["obs_ids"]) == [positive_observation]
        assert finding["classification"] == "warning"
        assert finding["proof_class"] == "rule_derived_from_observation"
        assert finding["resolution_source_evaluation_id"] == evaluation_id
        assert finding["resolution_proof"] == f"{policy_key}_policy_present_consensus"
        history = connection.execute(
            """SELECT event_type,new_state,obs_ids,source_evaluation_id,resolution_proof
               FROM finding_event WHERE finding_id=? ORDER BY id""",
            (finding_id,),
        ).fetchall()
        assert [row["event_type"] for row in history] == [
            "created", "source_resolved"
        ]
        assert history[1]["new_state"] == "resolved"
        assert json.loads(history[1]["obs_ids"]) == [positive_observation]
        assert history[1]["source_evaluation_id"] == evaluation_id
        assert history[1]["resolution_proof"] == f"{policy_key}_policy_present_consensus"
        assert missing_observation != positive_observation
    finally:
        connection.close()


@pytest.mark.parametrize(
    ("policy_key", "expected_kind"),
    [("spf", "NO_SPF"), ("dmarc", "NO_DMARC")],
)
def test_complete_missing_policy_consensus_reopens_same_auto_resolved_identity(
    policy_key, expected_kind,
):
    connection, org_id, asset_id, _missing_observation, finding_id = _fixture(policy_key)
    try:
        positive_observation = _observation(
            connection,
            asset_id,
            policy_key,
            "v=spf1 -all" if policy_key == "spf" else "v=DMARC1; p=reject",
            100.5,
            f"positive-{policy_key}",
        )
        positive_evaluation = _evaluation(
            connection, org_id, asset_id, policy_key,
            started=100, finished=101, policy_present=True,
        )
        closed = apply_email_policy_lifecycle_policy(connection, positive_evaluation)
        assert closed["resolved_finding_ids"] == [finding_id]

        missing_observation = _observation(
            connection,
            asset_id,
            policy_key,
            {"status": "missing"},
            200.5,
            f"missing-again-{policy_key}",
        )
        # The generic diff writer must not reopen a source-resolved email
        # finding on observation IDs alone. The exact policy proof below owns it.
        assert diff.save(connection, [{
            "asset_id": asset_id,
            "kind": expected_kind,
            "severity": "medium",
            "text": f"mail-lifecycle.example: missing {policy_key.upper()}",
            "obs": [missing_observation],
        }]) == []
        still_closed = connection.execute(
            "SELECT state FROM finding WHERE id=?", (finding_id,)
        ).fetchone()
        assert still_closed["state"] == "resolved"

        missing_evaluation = _evaluation(
            connection, org_id, asset_id, policy_key,
            started=200, finished=201, policy_present=False,
        )
        reopened = apply_email_policy_lifecycle_policy(connection, missing_evaluation)
        assert reopened["reopened_finding_ids"] == [finding_id]
        assert reopened["resolved_finding_ids"] == []

        finding = connection.execute(
            """SELECT state,obs_ids,occurrence_count,
                      resolution_source_evaluation_id,resolution_proof
               FROM finding WHERE id=?""",
            (finding_id,),
        ).fetchone()
        assert finding["state"] == "open"
        assert json.loads(finding["obs_ids"]) == [missing_observation]
        assert finding["occurrence_count"] == 2
        assert finding["resolution_source_evaluation_id"] is None
        assert finding["resolution_proof"] is None
        history = connection.execute(
            """SELECT event_type,new_state,occurrence_count,source_evaluation_id,
                      resolution_proof
               FROM finding_event WHERE finding_id=? ORDER BY id""",
            (finding_id,),
        ).fetchall()
        assert [row["event_type"] for row in history] == [
            "created", "source_resolved", "reopened"
        ]
        assert history[1]["source_evaluation_id"] == positive_evaluation
        assert history[1]["resolution_proof"] == f"{policy_key}_policy_present_consensus"
        assert history[2]["source_evaluation_id"] == positive_evaluation
        assert history[2]["resolution_proof"] == f"{policy_key}_policy_present_consensus"
        assert positive_observation != missing_observation
    finally:
        connection.close()


@pytest.mark.parametrize(
    ("task_status", "run_status", "resolver_count", "cache_hit"),
    [
        ("partial", "partial", 2, False),
        ("done", "done", 1, False),
        ("done", "done", 2, True),
    ],
)
@pytest.mark.parametrize(
    ("policy_key", "expected_kind"),
    [("spf", "NO_SPF"), ("dmarc", "NO_DMARC")],
)
def test_partial_single_resolver_or_cached_policy_results_never_resolve_finding(
    policy_key, expected_kind, task_status, run_status, resolver_count, cache_hit,
):
    connection, org_id, asset_id, _observation_id, finding_id = _fixture(policy_key)
    try:
        _observation(
            connection, asset_id, policy_key,
            "v=spf1 -all" if policy_key == "spf" else "v=DMARC1; p=reject",
            300.5, f"incomplete-{policy_key}-{resolver_count}-{cache_hit}",
        )
        evaluation_id = _evaluation(
            connection, org_id, asset_id, policy_key,
            started=300, finished=301, policy_present=True,
            task_status=task_status, run_status=run_status,
            resolver_count=resolver_count, cache_hit=cache_hit,
        )
        result = apply_email_policy_lifecycle_policy(connection, evaluation_id)
        assert result["applied"] is False
        finding = connection.execute(
            "SELECT state,resolution_source_evaluation_id FROM finding WHERE id=?",
            (finding_id,),
        ).fetchone()
        assert finding["state"] == "open"
        assert finding["resolution_source_evaluation_id"] is None
        evaluation = connection.execute(
            """SELECT coverage_complete,absence_authoritative
               FROM source_evaluation WHERE id=?""",
            (evaluation_id,),
        ).fetchone()
        assert evaluation["coverage_complete"] == 0
        assert evaluation["absence_authoritative"] == 0
    finally:
        connection.close()


def test_manually_resolved_email_policy_finding_is_not_auto_reopened():
    policy_key = "spf"
    connection, org_id, asset_id, _missing_observation, finding_id = _fixture(policy_key)
    try:
        connection.execute(
            "UPDATE finding SET state='resolved' WHERE id=?", (finding_id,)
        )
        missing_observation = _observation(
            connection, asset_id, policy_key,
            {"status": "missing"}, 400.5, "manual-resolution-remains-manual",
        )
        evaluation_id = _evaluation(
            connection, org_id, asset_id, policy_key,
            started=400, finished=401, policy_present=False,
        )
        result = apply_email_policy_lifecycle_policy(connection, evaluation_id)
        assert result["reopened_finding_ids"] == []
        row = connection.execute(
            """SELECT state,resolution_source_evaluation_id,occurrence_count
               FROM finding WHERE id=?""",
            (finding_id,),
        ).fetchone()
        assert row["state"] == "resolved"
        assert row["resolution_source_evaluation_id"] is None
        assert row["occurrence_count"] == 1
        assert missing_observation > 0
    finally:
        connection.close()
