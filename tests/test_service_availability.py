from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from aegis import config, db, jobs
from aegis.api.app import create_app


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA", str(tmp_path))
    monkeypatch.setattr(config, "DATA_DIR", Path(tmp_path))
    monkeypatch.setattr(config, "DB_PATH", Path(tmp_path) / "availability.sqlite3")
    monkeypatch.setattr(jobs, "start_scheduler", lambda *args, **kwargs: False)
    monkeypatch.setattr(jobs, "stop_scheduler", lambda *args, **kwargs: None)
    monkeypatch.setattr(jobs, "kick_queued", lambda *args, **kwargs: 0)
    return TestClient(create_app())


def test_service_availability_api_returns_sample_percentiles_and_truncation(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    with client:
        response = client.post("/api/orgs", json={"name": "availability-api"})
        assert response.status_code == 201
        org_id = response.json()["id"]

        connection = db.connect()
        try:
            service_id, _ = db.insert_asset(
                connection, org_id, "service", "tcp://192.0.2.80:443"
            )
            now = time.time()
            samples = [
                (1, 10.0, 1, "valid", None),
                (0, 100.0, 2, "invalid", "SSLCertVerificationError"),
                (1, 20.0, 1, "error", "SSLError"),
            ]
            for offset, duration, reachable, tls_state, error_class in samples:
                connection.execute(
                    """INSERT INTO service_availability_sample(
                           org_id,service_asset_id,run_id,sample_kind,checked,
                           reachable,probe_duration_ms,tls_state,error_class
                       ) VALUES(?,?,NULL,'service',?,?,?,?,?)""",
                    (
                        org_id, service_id, now - offset * 60,
                        reachable, duration, tls_state, error_class,
                    ),
                )
            connection.commit()
        finally:
            connection.close()

        response = client.get(
            f"/api/orgs/{org_id}/service-availability?hours=24&limit=10"
        )
        assert response.status_code == 200
        result = response.json()
        assert result["total_sample_count"] == 3
        assert result["truncated"] is False
        assert result["summary"]["sample_count"] == 3
        assert result["summary"]["reachable_count"] == 2
        assert result["summary"]["availability_percent"] == 66.67
        assert result["summary"]["p50_ms"] == 20.0
        assert result["summary"]["p95_ms"] == 100.0
        assert result["summary"]["tls_invalid_count"] == 1
        assert result["summary"]["tls_error_count"] == 1
        assert result["services"][0]["service_asset_id"] == service_id
        assert len(result["samples"]) == 3

        limited = client.get(
            f"/api/orgs/{org_id}/service-availability?hours=24&limit=2"
        )
        assert limited.status_code == 200
        assert limited.json()["total_sample_count"] == 3
        assert limited.json()["truncated"] is True
        assert len(limited.json()["samples"]) == 2


def test_service_availability_api_rejects_asset_outside_organization(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    with client:
        org = client.post("/api/orgs", json={"name": "availability-api-2"})
        assert org.status_code == 201
        org_id = org.json()["id"]
        response = client.get(
            f"/api/orgs/{org_id}/service-availability?asset_id=99999"
        )
        assert response.status_code == 404
