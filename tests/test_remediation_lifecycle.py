from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis import config, db, jobs


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA", str(tmp_path))
    monkeypatch.setattr(config, "DATA_DIR", Path(tmp_path))
    monkeypatch.setattr(config, "DB_PATH", Path(tmp_path) / "aegis.db")
    monkeypatch.setattr(jobs, "start_scheduler", lambda *args, **kwargs: False)
    monkeypatch.setattr(jobs, "stop_scheduler", lambda *args, **kwargs: None)
    started = []
    monkeypatch.setattr(jobs, "start_run_async", lambda run_id: started.append(int(run_id)))
    from aegis.api.app import create_app
    return TestClient(create_app()), started


def _finding(client, *, source="dns_A", state="open"):
    response = client.post("/api/orgs", json={"name": "Remediation test"})
    assert response.status_code == 201
    org_id = response.json()["id"]
    response = client.post(
        f"/api/orgs/{org_id}/seeds",
        json={"kind": "domain", "value": "remediate.example"},
    )
    assert response.status_code == 201
    asset_id = response.json()["asset_id"]
    connection = db.connect()
    try:
        now = time.time()
        observation_id = connection.execute(
            """INSERT INTO observation(
                   asset_id,source,key,value,first_seen,last_confirmed,ttl
               ) VALUES(?,?,?,?,?,?,?)""",
            (asset_id, source, "A", "192.0.2.10", now, now, 3600),
        ).lastrowid
        finding_id = connection.execute(
            """INSERT INTO finding(
                   asset_id,kind,type,severity,state,text,obs_ids,created,
                   first_seen,last_seen,classification,proof_class
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                asset_id, "DNS_A_PRESENT", "DNS_A_PRESENT", "high", state,
                "remediation test finding", json.dumps([int(observation_id)]),
                now, now, now, "fact", "source_observation",
            ),
        ).lastrowid
        connection.commit()
    finally:
        connection.close()
    return org_id, asset_id, int(finding_id), int(observation_id)


def test_remediation_plan_transitions_are_audited_and_cannot_be_manually_verified(tmp_path, monkeypatch):
    client, _started = _client(tmp_path, monkeypatch)
    with client:
        _org_id, _asset_id, finding_id, _obs = _finding(client)
        response = client.post(
            f"/api/findings/{finding_id}/remediations",
            json={"owner": "ops", "proposed_action": "Remove the stale DNS A record."},
        )
        assert response.status_code == 201
        remediation = response.json()
        remediation_id = remediation["id"]
        assert remediation["status"] == "planned"

        duplicate = client.post(
            f"/api/findings/{finding_id}/remediations",
            json={"proposed_action": "A second active plan."},
        )
        assert duplicate.status_code == 409

        changed = client.patch(
            f"/api/remediations/{remediation_id}",
            json={"status": "fixed_unverified", "note": "Change applied by operator."},
        )
        assert changed.status_code == 200
        assert changed.json()["status"] == "fixed_unverified"

        forbidden = client.patch(
            f"/api/remediations/{remediation_id}",
            json={"status": "verified"},
        )
        assert forbidden.status_code == 409

        history = client.get(f"/api/remediations/{remediation_id}/history")
        assert history.status_code == 200
        assert [item["event_type"] for item in history.json()["items"]] == [
            "created", "status_changed"
        ]
        assert history.json()["items"][1]["new_status"] == "fixed_unverified"


def test_verification_queues_one_passive_exact_asset_run_and_sets_pending_state(tmp_path, monkeypatch):
    client, started = _client(tmp_path, monkeypatch)
    with client:
        _org_id, asset_id, finding_id, _obs = _finding(client)
        created = client.post(
            f"/api/findings/{finding_id}/remediations",
            json={"proposed_action": "Remove obsolete A record."},
        )
        remediation_id = created.json()["id"]
        client.patch(
            f"/api/remediations/{remediation_id}",
            json={"status": "fixed_unverified", "note": "Change deployed."},
        )

        response = client.post(f"/api/remediations/{remediation_id}/verify")
        assert response.status_code == 202
        result = response.json()
        assert result["finding_id"] == finding_id
        assert result["asset_id"] == asset_id
        assert result["mode"] == "passive"
        assert result["active_scans_started"] is False
        assert result["sources"] == ["dns"]

        connection = db.connect()
        try:
            remediation = connection.execute(
                "SELECT status,verification_run_id FROM remediation WHERE id=?",
                (remediation_id,),
            ).fetchone()
            task = connection.execute(
                "SELECT payload FROM task WHERE run_id=? AND kind='scan'",
                (result["run_id"],),
            ).fetchone()
            payload = json.loads(task["payload"])
            assert remediation["status"] == "verification_pending"
            assert remediation["verification_run_id"] == result["run_id"]
            assert payload["asset_ids"] == [asset_id]
            assert payload["revalidation_finding_id"] == finding_id
            assert payload["remediation_id"] == remediation_id
        finally:
            connection.close()
        assert started == [result["run_id"]]


def _verification_fixture(tmp_path, *, resolution_run_matches=True, authoritative=True):
    connection = db.connect(tmp_path / "verification.sqlite3")
    connection.execute(
        "INSERT INTO organization(id,name,created) VALUES(1,'worker verification',?)",
        (time.time(),),
    )
    asset_id, _ = db.insert_asset(connection, 1, "domain", "worker.example")
    now = time.time()
    observation_id = connection.execute(
        """INSERT INTO observation(
               asset_id,source,key,value,first_seen,last_confirmed
           ) VALUES(?,'dns_A','192.0.2.11','192.0.2.11',?,?)""",
        (asset_id, now, now),
    ).lastrowid
    run_id = connection.execute(
        """INSERT INTO scan_run(org_id,mode,status,stage,sources_json,created,finished)
           VALUES(1,'passive','done','complete','["dns"]',?,?)""",
        (now, now),
    ).lastrowid
    task_payload = {
        "mode": "passive",
        "remediation_id": None,
        "revalidation_finding_id": None,
        "asset_ids": [asset_id],
    }
    source_run_id = run_id if resolution_run_matches else run_id + 100
    evaluation_id = connection.execute(
        """INSERT INTO source_evaluation(
               run_id,org_id,source,dataset_key,asset_ids_json,status,
               coverage_complete,absence_authoritative,started,finished,details_json,created
           ) VALUES(1,1,'dns','domain_dns_A_rrset',?,'done',1,?,?,?, '{}',?)""",
        (
            json.dumps([asset_id]), int(authoritative), now, now, now,
        ),
    ).lastrowid
    # Move the evaluation to a different run when checking exact-run binding.
    if not resolution_run_matches:
        connection.execute(
            "UPDATE source_evaluation SET run_id=? WHERE id=?",
            (source_run_id, evaluation_id),
        )
    finding_id = connection.execute(
        """INSERT INTO finding(
               asset_id,kind,type,severity,state,text,obs_ids,created,
               first_seen,last_seen,classification,proof_class,
               resolution_source_evaluation_id,resolution_proof
           ) VALUES(?,'DNS_A_PRESENT','DNS_A_PRESENT','high','resolved',
                    'verified condition absent',?,?,?,?,'fact','source_observation',?,'resolver_consensus')""",
        (
            asset_id, json.dumps([int(observation_id)]), now, now, now,
            int(evaluation_id),
        ),
    ).lastrowid
    remediation_id = connection.execute(
        """INSERT INTO remediation(
               org_id,finding_id,proposed_action,status,created,updated,verification_run_id
           ) VALUES(1,?,'Remove obsolete DNS record','verification_pending',?,?,?)""",
        (finding_id, now, now, run_id),
    ).lastrowid
    task_payload["remediation_id"] = int(remediation_id)
    task_payload["revalidation_finding_id"] = int(finding_id)
    connection.execute(
        "INSERT INTO task(kind,payload,status,run_id,created) VALUES('scan',?,'done',?,?)",
        (json.dumps(task_payload), run_id, now),
    )
    connection.commit()
    return connection, int(remediation_id), int(finding_id), int(run_id), int(evaluation_id)


def test_worker_marks_verified_only_for_same_run_authoritative_proof(tmp_path):
    connection, remediation_id, _finding_id, run_id, evaluation_id = _verification_fixture(
        tmp_path, resolution_run_matches=True, authoritative=True
    )
    try:
        result = jobs._finish_remediation_verification(
            connection, remediation_id, run_id, "done"
        )
        assert result["status"] == "verified"
        assert result["verified_source_evaluation_id"] == evaluation_id
        row = connection.execute(
            "SELECT status,verified_source_evaluation_id FROM remediation WHERE id=?",
            (remediation_id,),
        ).fetchone()
        assert row["status"] == "verified"
        assert row["verified_source_evaluation_id"] == evaluation_id
        event = connection.execute(
            "SELECT event_type,new_status FROM remediation_event WHERE remediation_id=?",
            (remediation_id,),
        ).fetchone()
        assert tuple(event) == ("verification_verified", "verified")
    finally:
        connection.close()


@pytest.mark.parametrize(
    "same_run,authoritative,expected",
    [(False, True, "failed"), (True, False, "failed")],
)
def test_worker_rejects_resolution_without_same_run_authoritative_proof(
    tmp_path, same_run, authoritative, expected
):
    connection, remediation_id, _finding_id, run_id, _evaluation_id = _verification_fixture(
        tmp_path, resolution_run_matches=same_run, authoritative=authoritative
    )
    try:
        result = jobs._finish_remediation_verification(
            connection, remediation_id, run_id, "done"
        )
        assert result["status"] == expected
        assert connection.execute(
            "SELECT status FROM remediation WHERE id=?", (remediation_id,)
        ).fetchone()["status"] == expected
    finally:
        connection.close()


def test_worker_marks_incomplete_verification_stale(tmp_path):
    connection, remediation_id, _finding_id, run_id, _evaluation_id = _verification_fixture(
        tmp_path
    )
    try:
        result = jobs._finish_remediation_verification(
            connection, remediation_id, run_id, "partial"
        )
        assert result["status"] == "stale"
        assert connection.execute(
            "SELECT status FROM remediation WHERE id=?", (remediation_id,)
        ).fetchone()["status"] == "stale"
    finally:
        connection.close()


def test_remediation_event_is_append_only(tmp_path):
    connection, remediation_id, _finding_id, _run_id, _evaluation_id = _verification_fixture(
        tmp_path
    )
    try:
        event_id = connection.execute(
            "SELECT id FROM remediation_event WHERE remediation_id=?",
            (remediation_id,),
        ).fetchone()
        assert event_id is None  # fixture starts verification without an operator audit event
        connection.execute(
            """INSERT INTO remediation_event(
                   remediation_id,observed_at,event_type,new_status
               ) VALUES(?,?,?,?)""",
            (remediation_id, time.time(), "test", "verification_pending"),
        )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE remediation_event SET note='mutated' WHERE remediation_id=?",
                (remediation_id,),
            )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "DELETE FROM remediation_event WHERE remediation_id=?",
                (remediation_id,),
            )
    finally:
        connection.close()
