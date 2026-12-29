from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from aegis import config, db, jobs, runner, scope, store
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
            "crt.sh", "dns", "email_policy", "sslbl_cert"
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
            "crt.sh", "dns", "email_policy", "sslbl_cert", "http_tls", "crawler"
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
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from aegis import config, db, jobs, runner, scope, store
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
            "crt.sh", "dns", "email_policy", "sslbl_cert"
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
            "crt.sh", "dns", "email_policy", "sslbl_cert", "http_tls", "crawler"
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


def test_service_and_certificate_schedules_enforce_parent_scope_and_mode():
    conn, _, _ = _memory_inventory()
    try:
        parent_candidate, _ = db.insert_asset(
            conn, 1, "ip", "192.0.2.40", scope.CANDIDATE
        )
        parent_verified, _ = db.insert_asset(
            conn, 1, "ip", "198.51.100.40", scope.VERIFIED
        )
        service_candidate, _ = db.insert_asset(
            conn, 1, "service", "tcp://192.0.2.40:443", scope.CANDIDATE
        )
        service_verified, _ = db.insert_asset(
            conn, 1, "service", "tcp://198.51.100.40:443", scope.VERIFIED
        )
        store.edge(conn, parent_candidate, service_candidate, "exposes_service", confidence=0.9)
        store.edge(conn, parent_verified, service_verified, "exposes_service", confidence=0.9)
        fingerprint = "a" * 40
        certificate_id, _ = db.insert_asset(
            conn, 1, "certificate_sha1", fingerprint, scope.THIRD_PARTY
        )
        db.insert_observation(
            conn, certificate_id, "certificate", "sha1_fingerprint", fingerprint
        )
        db.insert_observation(
            conn, certificate_id, "certificate", "metadata",
            {"not_after": "2030-01-01T00:00:00+00:00"},
        )
        conn.commit()

        with pytest.raises(ValueError, match="active monitoring is not authorized"):
            jobs.create_monitoring_schedule(
                conn, 1, service_candidate, cadence_tier="standard", mode="active", now=6000
            )
        service_schedule = jobs.create_monitoring_schedule(
            conn, 1, service_verified, cadence_tier="standard", mode="active", now=6001
        )
        assert json.loads(service_schedule["sources_json"]) == ["service_tcp"]

        with pytest.raises(ValueError, match="active mode"):
            jobs.create_monitoring_schedule(
                conn, 1, service_verified, cadence_tier="standard", mode="passive", now=6002
            )
        with pytest.raises(ValueError, match="passive mode only"):
            jobs.create_monitoring_schedule(
                conn, 1, certificate_id, cadence_tier="standard", mode="active", now=6003
            )
        certificate_schedule = jobs.create_monitoring_schedule(
            conn, 1, certificate_id, cadence_tier="standard", mode="passive", now=6004
        )
        assert json.loads(certificate_schedule["sources_json"]) == [
            "certificate_expiry", "sslbl_cert"
        ]
    finally:
        conn.close()
