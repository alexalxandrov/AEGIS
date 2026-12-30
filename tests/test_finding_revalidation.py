from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from aegis import config, db, jobs, store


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


def _finding(client, *, sources=("dns_A", "web"), state="open", foreign=False):
    organization = client.post(
        "/api/orgs", json={"name": "Finding revalidation"}
    )
    assert organization.status_code == 201
    org_id = organization.json()["id"]
    seed = client.post(
        f"/api/orgs/{org_id}/seeds",
        json={"kind": "domain", "value": "revalidate.example"},
    )
    assert seed.status_code == 201
    asset_id = seed.json()["asset_id"]

    connection = db.connect()
    try:
        observation_ids = []
        if foreign:
            foreign_asset, _ = store.upsert_asset(
                connection, org_id, "domain", "foreign.example"
            )
        for index, source in enumerate(sources):
            owner = foreign_asset if foreign and index == 0 else asset_id
            cursor = connection.execute(
                """INSERT INTO observation(
                       asset_id,source,key,value,first_seen,last_confirmed
                   ) VALUES(?,?,?,?,?,?)""",
                (owner, source, f"key_{index}", json.dumps({"sample": index}), time.time(), time.time()),
            )
            observation_ids.append(int(cursor.lastrowid))
        cursor = connection.execute(
            """INSERT INTO finding(
                   asset_id,kind,severity,state,text,obs_ids,created,first_seen,last_seen
               ) VALUES(?,'REVALIDATION_TEST','high',?,'Revalidation test finding',?,?,?,?)""",
            (asset_id, state, json.dumps(observation_ids), time.time(), time.time(), time.time()),
        )
        finding_id = int(cursor.lastrowid)
        connection.commit()
    finally:
        connection.close()
    return org_id, asset_id, finding_id, observation_ids


def test_revalidation_queues_only_supported_passive_sources_for_exact_asset(tmp_path, monkeypatch):
    client, started = _client(tmp_path, monkeypatch)
    with client:
        _org_id, asset_id, finding_id, _ids = _finding(client)
        response = client.post(f"/api/findings/{finding_id}/revalidate")
        assert response.status_code == 202
        result = response.json()
        assert result["finding_id"] == finding_id
        assert result["asset_id"] == asset_id
        assert result["mode"] == "passive"
        assert result["sources"] == ["dns"]
        assert result["unsupported_sources"] == ["web"]
        assert result["active_scans_started"] is False
        assert result["already_queued"] is False
        assert started == [result["run_id"]]

        connection = db.connect()
        try:
            run = connection.execute(
                "SELECT org_id,mode,status,sources_json FROM scan_run WHERE id=?",
                (result["run_id"],),
            ).fetchone()
            task = connection.execute(
                "SELECT payload FROM task WHERE run_id=? AND kind='scan'",
                (result["run_id"],),
            ).fetchone()
            payload = json.loads(task["payload"])
            assert run["org_id"] == _org_id
            assert run["mode"] == "passive"
            assert run["status"] == "queued"
            assert json.loads(run["sources_json"]) == ["dns"]
            assert payload["asset_ids"] == [asset_id]
            assert payload["revalidation_finding_id"] == finding_id
        finally:
            connection.close()

        # Repeated clicks reuse the queued request instead of queuing another scan.
        again = client.post(f"/api/findings/{finding_id}/revalidate")
        assert again.status_code == 202
        assert again.json()["run_id"] == result["run_id"]
        assert again.json()["already_queued"] is True
        assert started == [result["run_id"]]


@pytest.mark.parametrize("source", ["ti_domain", "dns_passive"])
def test_revalidation_does_not_claim_undispatched_sources_are_supported(tmp_path, monkeypatch, source):
    client, started = _client(tmp_path, monkeypatch)
    with client:
        _org_id, _asset_id, finding_id, _ids = _finding(
            client, sources=(source,)
        )
        response = client.post(f"/api/findings/{finding_id}/revalidate")
        assert response.status_code == 409
        assert response.json()["detail"]["unsupported_sources"] == [source]
        assert started == []


def test_revalidation_refuses_active_only_or_unsupported_evidence(tmp_path, monkeypatch):
    client, started = _client(tmp_path, monkeypatch)
    with client:
        _org_id, _asset_id, finding_id, _ids = _finding(
            client, sources=("web",)
        )
        response = client.post(f"/api/findings/{finding_id}/revalidate")
        assert response.status_code == 409
        detail = response.json()["detail"]
        assert "active-only or unsupported" in detail["message"]
        assert detail["unsupported_sources"] == ["web"]
        assert detail["active_scans_started"] is False
        assert started == []



def test_concurrent_revalidation_requests_share_one_queued_run(tmp_path, monkeypatch):
    client, started = _client(tmp_path, monkeypatch)
    with client:
        _org_id, asset_id, finding_id, _ids = _finding(
            client, sources=("dns_A",)
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            responses = list(executor.map(
                lambda _: client.post(
                    f"/api/findings/{finding_id}/revalidate"
                ),
                range(2),
            ))
        assert [response.status_code for response in responses] == [202, 202]
        results = [response.json() for response in responses]
        assert results[0]["run_id"] == results[1]["run_id"]
        assert sorted(result["already_queued"] for result in results) == [False, True]
        assert all(result["asset_id"] == asset_id for result in results)
        assert started == [results[0]["run_id"]]

        connection = db.connect()
        try:
            assert connection.execute(
                "SELECT COUNT(*) FROM scan_run WHERE org_id=?",
                (_org_id,),
            ).fetchone()[0] == 1
            assert connection.execute(
                """SELECT COUNT(*) FROM task
                   WHERE kind='scan' AND json_extract(payload,'$.revalidation_finding_id')=?""",
                (finding_id,),
            ).fetchone()[0] == 1
        finally:
            connection.close()

@pytest.mark.parametrize("state", ["accepted", "false_positive", "resolved"])
def test_revalidation_refuses_suppressed_or_closed_findings(tmp_path, monkeypatch, state):
    client, started = _client(tmp_path, monkeypatch)
    with client:
        _org_id, _asset_id, finding_id, _ids = _finding(
            client, sources=("dns_A",), state=state
        )
        response = client.post(f"/api/findings/{finding_id}/revalidate")
        assert response.status_code == 409
        assert response.json()["detail"]["state"] == state
        assert started == []


def test_revalidation_refuses_foreign_or_incomplete_evidence_refs(tmp_path, monkeypatch):
    client, started = _client(tmp_path, monkeypatch)
    with client:
        _org_id, _asset_id, finding_id, _ids = _finding(
            client, sources=("dns_A",), foreign=True
        )
        response = client.post(f"/api/findings/{finding_id}/revalidate")
        assert response.status_code == 409
        assert "incomplete or invalid" in response.json()["detail"]["message"]
        assert started == []
