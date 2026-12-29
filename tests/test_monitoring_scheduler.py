from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from aegis import config, db, jobs, runner, scope
from aegis.api.app import create_app


def _memory_inventory():
    conn = db.connect(":memory:")
    conn.execute(
        "INSERT INTO organization(id,name,created) VALUES(1,'Monitoring test',1)"
    )
    first, _ = db.insert_asset(conn, 1, "domain", "one.example", scope.CANDIDATE)
    second, _ = db.insert_asset(conn, 1, "domain", "two.example", scope.CANDIDATE)
    conn.commit()
    return conn, first, second


def test_monitoring_schedule_uses_criticality_tier_cadence_and_explicit_active_scope():
    conn, asset_id, _ = _memory_inventory()
    try:
        created = jobs.create_monitoring_schedule(
            conn, 1, asset_id, cadence_tier="critical", mode="passive", now=1000
        )
        assert created["interval_seconds"] == 3600
        assert created["next_run_at"] == 1000
        assert created["mode"] == "passive"
        assert json.loads(created["sources_json"]) == [
            "crt.sh", "dns", "email_policy"
        ]

        with pytest.raises(ValueError, match="VERIFIED"):
            jobs.create_monitoring_schedule(
                conn, 1, asset_id, cadence_tier="high", mode="active", now=1001
            )

        scope.set_scope(
            conn, asset_id, scope.VERIFIED,
            ai_decision="monitoring_schedule_test", method="test",
        )
        conn.commit()
        active = jobs.create_monitoring_schedule(
            conn, 1, asset_id, cadence_tier="high", mode="active", now=1002
        )
        assert active["interval_seconds"] == 21600
        assert active["mode"] == "active"
        assert json.loads(active["sources_json"]) == [
            "crt.sh", "dns", "email_policy", "http_tls", "crawler"
        ]
    finally:
        conn.close()


def test_due_schedule_atomically_creates_one_asset_scoped_durable_scan():
    conn, asset_id, _ = _memory_inventory()
    try:
        schedule = jobs.create_monitoring_schedule(
            conn, 1, asset_id, cadence_tier="standard", mode="passive", now=2000
        )
        with patch("aegis.jobs.start_run_async") as start:
            first = jobs.dispatch_due_schedules(conn, now=2001)
            second = jobs.dispatch_due_schedules(conn, now=2002)

        assert len(first) == 1
        assert second == []
        start.assert_called_once_with(first[0])

        run = jobs.get_run(conn, first[0])
        assert run["status"] == "queued"
        assert run["mode"] == "passive"
        assert run["sources"] == ["crt.sh", "dns", "email_policy"]
        payload = json.loads(
            conn.execute(
                "SELECT payload FROM task WHERE run_id=? AND kind='scan'",
                (first[0],),
            ).fetchone()["payload"]
        )
        assert payload["asset_ids"] == [asset_id]
        assert payload["monitoring_schedule_id"] == schedule["id"]

        refreshed = conn.execute(
            "SELECT next_run_at,last_run_id,last_scheduled_at FROM monitoring_schedule WHERE id=?",
            (schedule["id"],),
        ).fetchone()
        assert refreshed["last_run_id"] == first[0]
        assert refreshed["last_scheduled_at"] == 2001
        assert refreshed["next_run_at"] == 2001 + 86400
    finally:
        conn.close()


def test_due_schedule_waits_for_previous_scan_to_finish_before_dispatching_again():
    conn, asset_id, _ = _memory_inventory()
    try:
        schedule = jobs.create_monitoring_schedule(
            conn, 1, asset_id, cadence_tier="critical", mode="passive", now=3000
        )
        with patch("aegis.jobs.start_run_async"):
            first = jobs.dispatch_due_schedules(conn, now=3001)
        assert len(first) == 1

        conn.execute(
            "UPDATE scan_run SET status='running' WHERE id=?", (first[0],)
        )
        conn.execute(
            "UPDATE monitoring_schedule SET next_run_at=? WHERE id=?",
            (3002, schedule["id"]),
        )
        conn.commit()

        with patch("aegis.jobs.start_run_async") as start:
            assert jobs.dispatch_due_schedules(conn, now=3003) == []
            start.assert_not_called()

        conn.execute(
            "UPDATE scan_run SET status='done' WHERE id=?", (first[0],)
        )
        conn.commit()
        with patch("aegis.jobs.start_run_async") as start:
            second = jobs.dispatch_due_schedules(conn, now=3004)
        assert len(second) == 1
        assert second[0] != first[0]
    finally:
        conn.close()


def test_runner_asset_filter_does_not_collect_other_inventory_targets():
    conn, first_id, second_id = _memory_inventory()
    calls = []

    def fake_ct(_connection, asset):
        calls.append(asset["value"])
        return []

    try:
        runner.run_org(
            conn,
            "Monitoring test",
            ct_fn=fake_ct,
            enabled_sources={"crt.sh"},
            asset_ids=[first_id],
        )
        assert calls == ["one.example"]
        assert conn.execute(
            "SELECT COUNT(*) FROM observation WHERE source='ct'"
        ).fetchone()[0] == 0
        second = conn.execute(
            "SELECT value FROM asset WHERE id=?", (second_id,)
        ).fetchone()
        assert second["value"] == "two.example"
    finally:
        conn.close()


def test_monitoring_schedule_api_enforces_scope_and_supports_crud():
    old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
    try:
        with tempfile.TemporaryDirectory(prefix="aegis-monitoring-api-") as tmp, patch.dict(
            os.environ, {"AEGIS_DATA": tmp}
        ):
            config.DATA_DIR = Path(tmp)
            config.DB_PATH = Path(tmp) / "aegis.db"
            with TestClient(create_app()) as client:
                org = client.post("/api/orgs", json={"name": "Monitoring API"})
                assert org.status_code == 201
                org_id = org.json()["id"]
                seed = client.post(
                    f"/api/orgs/{org_id}/seeds",
                    json={"kind": "domain", "value": "monitor.example"},
                )
                assert seed.status_code == 201
                asset_id = seed.json()["asset_id"]

                invalid_active = client.post(
                    f"/api/assets/{asset_id}/monitoring-schedule",
                    json={"cadence_tier": "critical", "mode": "active"},
                )
                assert invalid_active.status_code == 422

                passive = client.post(
                    f"/api/assets/{asset_id}/monitoring-schedule",
                    json={"cadence_tier": "high", "mode": "passive"},
                )
                assert passive.status_code == 201
                assert passive.json()["interval_seconds"] == 21600
                assert passive.json()["sources"] == ["crt.sh", "dns", "email_policy"]

                listed = client.get(
                    f"/api/orgs/{org_id}/monitoring-schedules"
                )
                assert listed.status_code == 200
                assert len(listed.json()) == 1

                verified = client.post(
                    f"/api/assets/{asset_id}/scope",
                    json={"scope": "VERIFIED", "method": "operator"},
                )
                assert verified.status_code == 200
                active = client.post(
                    f"/api/assets/{asset_id}/monitoring-schedule",
                    json={"cadence_tier": "critical", "mode": "active"},
                )
                assert active.status_code == 201
                assert active.json()["mode"] == "active"

                deleted = client.delete(
                    f"/api/assets/{asset_id}/monitoring-schedule"
                )
                assert deleted.status_code == 200
                assert client.get(
                    f"/api/orgs/{org_id}/monitoring-schedules"
                ).json() == []
    finally:
        config.DB_PATH = old_db_path
        config.DATA_DIR = old_data_dir


def test_ip_monitoring_schedule_uses_passive_ip_sources_and_dispatches_one_asset():
    conn, _, _ = _memory_inventory()
    try:
        ip_id, _ = db.insert_asset(
            conn, 1, "ip", "8.8.8.8", scope.CANDIDATE
        )
        conn.commit()

        schedule = jobs.create_monitoring_schedule(
            conn, 1, ip_id, cadence_tier="high", mode="passive", now=4000
        )
        assert schedule["interval_seconds"] == 21600
        assert json.loads(schedule["sources_json"]) == [
            "dns", "local_ip2asn", "local_rir_stats", "local_geoip", "public_feeds"
        ]
        with patch("aegis.jobs.start_run_async") as start:
            run_ids = jobs.dispatch_due_schedules(conn, now=4002)
        assert len(run_ids) == 1
        start.assert_called_once_with(run_ids[0])
        run = jobs.get_run(conn, run_ids[0])
        assert run["mode"] == "passive"
        assert run["sources"] == [
            "dns", "local_ip2asn", "local_rir_stats", "local_geoip", "public_feeds"
        ]
        payload = json.loads(
            conn.execute(
                "SELECT payload FROM task WHERE run_id=? AND kind='scan'",
                (run_ids[0],),
            ).fetchone()["payload"]
        )
        assert payload["asset_ids"] == [ip_id]
    finally:
        conn.close()


def test_verified_ip_active_schedule_is_scope_gated_and_uses_network_scan():
    conn, _, _ = _memory_inventory()
    try:
        candidate_id, _ = db.insert_asset(
            conn, 1, "ip", "192.0.2.10", scope.CANDIDATE
        )
        verified_id, _ = db.insert_asset(
            conn, 1, "ip", "198.51.100.20", scope.VERIFIED
        )
        conn.commit()

        with pytest.raises(ValueError, match="active monitoring is not authorized"):
            jobs.create_monitoring_schedule(
                conn, 1, candidate_id, cadence_tier="standard", mode="active", now=5000
            )

        schedule = jobs.create_monitoring_schedule(
            conn, 1, verified_id, cadence_tier="critical", mode="active", now=5001
        )
        assert schedule["mode"] == "active"
        assert json.loads(schedule["sources_json"]) == [
            "dns", "local_ip2asn", "local_rir_stats", "local_geoip",
            "public_feeds", "network_scan",
        ]
        with patch("aegis.jobs.start_run_async") as start:
            run_ids = jobs.dispatch_due_schedules(conn, now=5002)
        assert len(run_ids) == 1
        start.assert_called_once_with(run_ids[0])
        run = jobs.get_run(conn, run_ids[0])
        assert run["mode"] == "active"
        assert "network_scan" in run["sources"]
        payload = json.loads(
            conn.execute(
                "SELECT payload FROM task WHERE run_id=? AND kind='scan'",
                (run_ids[0],),
            ).fetchone()["payload"]
        )
        assert payload["asset_ids"] == [verified_id]
    finally:
        conn.close()



def test_service_and_certificate_schedules_require_verified_service_and_ip_parent():
    conn, _, _ = _memory_inventory()
    try:
        ip_id, _ = db.insert_asset(conn, 1, "ip", "127.0.0.1", scope.VERIFIED)
        service_id, _ = db.insert_asset(
            conn, 1, "service", "tcp://127.0.0.1:443", scope.CANDIDATE
        )
        conn.execute(
            "INSERT INTO edge(src,dst,rel,confidence) VALUES(?,?,?,1.0)",
            (ip_id, service_id, "exposes_service"),
        )
        conn.commit()

        with pytest.raises(ValueError, match="not authorized"):
            jobs.create_monitoring_schedule(
                conn, 1, service_id, cadence_tier="high", mode="active", now=6000
            )

        scope.set_scope(
            conn, service_id, scope.VERIFIED,
            ai_decision="service_schedule_test", method="operator",
        )
        conn.commit()
        service_schedule = jobs.create_monitoring_schedule(
            conn, 1, service_id, cadence_tier="high", mode="active", now=6001
        )
        assert json.loads(service_schedule["sources_json"]) == ["service_probe"]

        certificate_id, _ = db.insert_asset(
            conn, 1, "certificate", "a" * 64, scope.CANDIDATE
        )
        conn.execute(
            "INSERT INTO edge(src,dst,rel,confidence) VALUES(?,?,?,1.0)",
            (service_id, certificate_id, "presents_tls_certificate"),
        )
        conn.commit()
        certificate_schedule = jobs.create_monitoring_schedule(
            conn, 1, certificate_id, cadence_tier="critical", mode="active", now=6002
        )
        assert json.loads(certificate_schedule["sources_json"]) == ["service_probe"]

        with patch("aegis.jobs.start_run_async"):
            run_ids = jobs.dispatch_due_schedules(conn, now=6003)
        assert len(run_ids) == 2
        for run_id in run_ids:
            run = jobs.get_run(conn, run_id)
            assert run["mode"] == "active"
            assert run["sources"] == ["service_probe"]
    finally:
        conn.close()


def test_service_monitor_executes_real_tcp_check_against_local_listener():
    conn, _, _ = _memory_inventory()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    accepted = threading.Event()

    def serve_once():
        try:
            connection, _ = listener.accept()
            with connection:
                accepted.set()
        finally:
            listener.close()

    worker = threading.Thread(target=serve_once, daemon=True)
    worker.start()
    try:
        ip_id, _ = db.insert_asset(conn, 1, "ip", "127.0.0.1", scope.VERIFIED)
        service_id, _ = db.insert_asset(
            conn, 1, "service", f"tcp://127.0.0.1:{port}", scope.VERIFIED
        )
        conn.execute(
            "INSERT INTO edge(src,dst,rel,confidence) VALUES(?,?,?,1.0)",
            (ip_id, service_id, "exposes_service"),
        )
        conn.commit()

        result = runner.run_org(
            conn,
            "Monitoring test",
            allow_active=True,
            enabled_sources={"service_probe"},
            asset_ids=[service_id],
        )
        assert accepted.wait(2)
        assert result["services_checked"] == 1
        assert result["source_errors"] == []
        observation = conn.execute(
            """SELECT value FROM observation
               WHERE asset_id=? AND source='service_monitor' AND key='probe'
               ORDER BY id DESC LIMIT 1""",
            (service_id,),
        ).fetchone()
        assert observation is not None
        assert json.loads(observation["value"])["reachable"] is True
    finally:
        listener.close()
        worker.join(timeout=2)
        conn.close()
