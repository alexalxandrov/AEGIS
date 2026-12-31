from __future__ import annotations

import hashlib
import json
import os
import socket
import ssl
import tempfile
import time
import threading
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from aegis import config, db, graph, jobs, runner, scope, store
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


def test_worker_health_api_exposes_scheduler_and_oldest_queued_scan():
    old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
    try:
        with tempfile.TemporaryDirectory(prefix="aegis-worker-health-api-") as tmp, patch.dict(
            os.environ, {"AEGIS_DATA": tmp}
        ):
            config.DATA_DIR = Path(tmp)
            config.DB_PATH = Path(tmp) / "aegis.db"
            with TestClient(create_app()) as client:
                organization = client.post(
                    "/api/orgs", json={"name": "Worker health API"}
                )
                assert organization.status_code == 201
                org_id = organization.json()["id"]

                connection = db.connect()
                try:
                    run_id = jobs.create_run(
                        connection, org_id, mode="passive", source_names=["crt.sh"]
                    )
                    now = time.time()
                    connection.execute(
                        """UPDATE task SET run_after=?,created=?
                           WHERE run_id=? AND kind='scan'""",
                        (now + 3600, now - 180, run_id),
                    )
                    connection.commit()
                finally:
                    connection.close()

                response = client.get("/api/worker-health")
                assert response.status_code == 200
                health = response.json()
                assert health["scheduler"]["running"] is True
                assert health["workers"]["active_count"] == 0
                assert health["queue"]["queued"] == 1
                assert health["queue"]["due"] == 0
                assert health["queue"]["running"] == 0
                assert health["queue"]["expired_leases"] == 0
                assert health["queue"]["oldest_queued_age_seconds"] >= 170
    finally:
        config.DB_PATH = old_db_path
        config.DATA_DIR = old_data_dir


def test_graph_at_api_uses_asset_lifecycle_events_not_current_inventory():
    old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
    try:
        with tempfile.TemporaryDirectory(prefix="aegis-graph-at-api-") as tmp, patch.dict(
            os.environ, {"AEGIS_DATA": tmp}
        ):
            config.DATA_DIR = Path(tmp)
            config.DB_PATH = Path(tmp) / "aegis.db"
            with TestClient(create_app()) as client:
                org = client.post("/api/orgs", json={"name": "Temporal graph API"})
                assert org.status_code == 201
                org_id = org.json()["id"]
                seed = client.post(
                    f"/api/orgs/{org_id}/seeds",
                    json={"kind": "domain", "value": "temporal.example"},
                )
                assert seed.status_code == 201
                asset_id = seed.json()["asset_id"]

                connection = db.connect(config.DB_PATH)
                try:
                    asset = connection.execute(
                        "SELECT first_seen FROM asset WHERE id=?", (asset_id,)
                    ).fetchone()
                    created_at = float(asset["first_seen"])
                    assert graph.Graph(connection).assets_at(
                        created_at + 1, org_id=org_id
                    )
                    assert store.mark_asset_disappeared(
                        connection, asset_id,
                        reason="authoritative fixture disappearance",
                        observed_at=created_at + 10,
                    )
                    connection.commit()
                finally:
                    connection.close()

                before = client.get(
                    f"/api/orgs/{org_id}/graph/at",
                    params={"at": created_at + 5},
                )
                after = client.get(
                    f"/api/orgs/{org_id}/graph/at",
                    params={"at": created_at + 10},
                )
                assert before.status_code == 200
                assert after.status_code == 200
                assert [node["id"] for node in before.json()["nodes"]] == [asset_id]
                assert after.json()["nodes"] == []
                assert before.json()["history_precision"] == "event_timestamps"

                first_page = client.get(
                    f"/api/orgs/{org_id}/graph/diff",
                    params={
                        "from_at": created_at - 1,
                        "to_at": created_at + 10,
                        "limit": 1,
                    },
                )
                assert first_page.status_code == 200
                first_payload = first_page.json()
                assert first_payload["has_more"] is True
                assert first_payload["items"][0]["event_name"] == "created"
                assert first_payload["items"][0]["asset_id"] == asset_id
                assert first_payload["next_cursor"]

                second_page = client.get(
                    f"/api/orgs/{org_id}/graph/diff",
                    params={
                        "from_at": created_at - 1,
                        "to_at": created_at + 10,
                        "limit": 1,
                        "cursor": first_payload["next_cursor"],
                    },
                )
                assert second_page.status_code == 200
                second_payload = second_page.json()
                assert second_payload["has_more"] is False
                assert second_payload["items"][0]["event_name"] == "disappeared"
                assert second_payload["items"][0]["asset_id"] == asset_id

                invalid_range = client.get(
                    f"/api/orgs/{org_id}/graph/diff",
                    params={"from_at": created_at + 10, "to_at": created_at},
                )
                assert invalid_range.status_code == 422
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

        run_id = int(conn.execute(
            """INSERT INTO scan_run(
                   org_id,mode,status,stage,sources_json,created,started
               ) VALUES(1,'active','running','active_probes','["service_probe"]',?,?)""",
            (time.time(), time.time()),
        ).lastrowid)
        result = runner.run_org(
            conn,
            "Monitoring test",
            allow_active=True,
            enabled_sources={"service_probe"},
            asset_ids=[service_id],
            run_id=run_id,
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
        sample = conn.execute(
            """SELECT org_id,service_asset_id,run_id,sample_kind,reachable,
                      probe_duration_ms,tls_state,error_class
               FROM service_availability_sample
               WHERE service_asset_id=? ORDER BY id DESC LIMIT 1""",
            (service_id,),
        ).fetchone()
        assert sample is not None
        assert sample["org_id"] == 1
        assert sample["service_asset_id"] == service_id
        assert sample["run_id"] == run_id
        assert sample["sample_kind"] == "service"
        assert sample["reachable"] == 1
        assert sample["probe_duration_ms"] >= 0
        assert sample["tls_state"] == "not_checked"
    finally:
        listener.close()
        worker.join(timeout=2)
        conn.close()




def test_scope_denied_service_probe_does_not_create_availability_sample():
    conn, _, _ = _memory_inventory()
    try:
        ip_id, _ = db.insert_asset(conn, 1, "ip", "127.0.0.1", scope.VERIFIED)
        service_id, _ = db.insert_asset(
            conn, 1, "service", "tcp://127.0.0.1:9", scope.CANDIDATE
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
        assert result["services_checked"] == 0
        assert any(item["error"] == "ScopeDenied" for item in result["source_errors"])
        assert conn.execute(
            "SELECT COUNT(*) FROM service_availability_sample"
        ).fetchone()[0] == 0
    finally:
        conn.close()


def test_service_tls_state_classification_is_explicit():
    assert runner._service_tls_state({"reachable": True}) == ("not_checked", None)
    assert runner._service_tls_state({"tls": {"valid": True}}) == ("valid", None)
    assert runner._service_tls_state({"tls": {"valid": False, "verification_error": "bad cert"}}) == (
        "invalid", "SSLCertVerificationError"
    )
    assert runner._service_tls_state({"tls": {"valid": False, "error": "SSLError"}}) == (
        "error", "SSLError"
    )


def test_tls_service_probe_performs_real_handshake_and_preserves_sni():
    certificate_pem = """-----BEGIN CERTIFICATE-----
MIIDHzCCAgegAwIBAgIULJj+AxgbIzWP7eVypLWtb60Oi7kwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyOTIxMzIwM1oXDTM2MTIy
NjIxMzIwM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEArxaORuM0zDn34/NaK59fydUFWegAZg/LIYVPHTMTM6Dx
Rwa4Jdr6kQ7XKzetr02Et1wgtrl00KIG03n6CYiQGvxrqnj2PUbtQ8MNqz2dWqmz
fV7jR63iZSF2vnwZ+DzUA+Zf8CjWkICGFlrkd7wPs5nGuHrspcDKiADw0P09Hn3j
vuoYgNnNAJhNDGOU4tnvlEegC3T6jasptw812BgA1750K/P1OHj9NRjefF33SL20
zhRG3lWW19lXDkPbyPNj8ubO+Rw5xfC9q5o1ckz3Xkw6UYOmF6WxmGZ9jO3vi3+t
ehE5r/cQKOEXkJcJoRacH5hprtwmCf9gTtKde6Fe5wIDAQABo2kwZzAdBgNVHQ4E
FgQUzUTLu3oLVUt+k7WHT2x8a4/YCgUwHwYDVR0jBBgwFoAUzUTLu3oLVUt+k7WH
T2x8a4/YCgUwDwYDVR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhvc3Qw
DQYJKoZIhvcNAQELBQADggEBACPw/K8i3fAuu1jKHoMhZfWQxk8pl8fC7Asf+ytB
/3Q5ZMfAPn8BCNOQiS+NbhU/7GirbtttMtTcxetmuvyGqFdU3cg/U4JGkvi3E2LV
lxeWBTz6I5v9t+l8U/rt/uZ6aLeMNA7qAOTf+zJe646IYDFpbZukWlNa4UuJmJTl
l2LvCdL278UzsYWZ7WKsrAhrOmdlKliHV6kvExeNBXUuf2cBtXQGv5FCm5H139LD
jDUM588wlQROJJGlRrqzA59HBBpLNN66lW6v9tstvJLLf/wnw/GzFhgrUsgMQDDs
H3LAHTPaghPRVEjPMhsB7B4nk4bHoxs4dN3XVkx3z1PIhm4=
-----END CERTIFICATE-----
"""
    private_key_pem = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCvFo5G4zTMOffj
81orn1/J1QVZ6ABmD8shhU8dMxMzoPFHBrgl2vqRDtcrN62vTYS3XCC2uXTQogbT
efoJiJAa/GuqePY9Ru1Dww2rPZ1aqbN9XuNHreJlIXa+fBn4PNQD5l/wKNaQgIYW
WuR3vA+zmca4euylwMqIAPDQ/T0efeO+6hiA2c0AmE0MY5Ti2e+UR6ALdPqNqym3
DzXYGADXvnQr8/U4eP01GN58XfdIvbTOFEbeVZbX2VcOQ9vI82Py5s75HDnF8L2r
mjVyTPdeTDpRg6YXpbGYZn2M7e+Lf616ETmv9xAo4ReQlwmhFpwfmGmu3CYJ/2BO
0p17oV7nAgMBAAECggEABhktsMpjzGPjKSK7a/Q2dzve3oLLgMKMELQpTUW6JXzg
P9kRZkAk+hMfliHFAEDISUVW3lvB9deu5S7FHA/ln7WrClpW4/YpzXJociPIl0p8
i0wCyTxakQCEDPPFnnUql/guNJniNKZFWqylHdvZsCfAWYHukYIQNoHR4XWbQLSS
+oIlhacXpun9WgZ8pdbulTkQDsArX4DoX7/p5p9PT94NPVxc/XBiYH0EgBAeKdp/
oNaWW1lS+AK1OaSz8Qn4wy8/vR4ttBRRhj9U9GKZWNKMbY8nGyAaK1bXT6F7kAnO
s2I/N84Ifwqk3MUDHO5ev/APwUjVe6RGR+0F66WAAQKBgQDrgNpTP/yutt1dP+gz
47ZtLwJO/G+DuOvXuYmL22iNwNq004ta9Yn4SMLSprYuKedp0Yt0pP8639LMSKn+
zlhGohCj80Dy9lQXP1kgljijNheDDOZVtY7VofK1aeP3Tudpmx+qnXYhvDB/2D/p
CsGfh4EcpnIsRecuRyQcH/B95wKBgQC+U54fS2liGbIVoPxsxeow4gVSky7LzWOF
WxjrDGZpA3JtUVmvSwD72nXJK93Q+WExMRIut5QnyCL22DnVwWtccDy3/bdfFMSx
zHUPD0UIHBsBbJY2G+XRHAVtsQGJaXNSioA4aYp3uX8brHdwhNHh3jSkzqDXxMtr
R0+k3zH3AQKBgF0WjLYVd9rTu4JtjWpdWzGjQEVacPXfNZIK67yVmKlXjtulNtNY
dRXoJOJBNYff1nI0euw7gAuUh21qV4+5npkk3HEB6S1ggvLBfohr+K1C515MzgsY
/gGhxx9AYPTTgpNy1ryJCzXgfkc6gmCqeMiHNljNzhmD9BKN2k8nrNcHAoGBAIA3
aJCAhw/1a4kymJrWgbxIp3lHegEF7oOKKTE/e0ZHcjC+2wJCLvl75FmP2bDML3Oq
MSuTtJVQOG2+oMels6PkYKM6ouvE2/VDXaC1krWx6Wd+NXtiM+I5VFbfJb/icDQs
5dAbGZMqPbzw5M3CTHoy7ZgRMz3ob3ln4vmY+toBAoGAN4tAqr/F/4A2PBL/9GT4
TQFpL0wFbRs0i0y+C7kmZ4g9nS7u2hSHvWGS7iM0K5wcQELiv9CSeFrcxolCOmN8
ep3N09QY7k7qjyG8SjktXntgR3NeTfP/MK4BMnaKpsSSV3vORsbdvCIVcr5GEIXz
kYMmRO8p3QHCVnC5EZyQdNo=
-----END PRIVATE KEY-----
"""
    with tempfile.TemporaryDirectory(prefix="aegis-test-tls-") as tmp:
        cert_path = Path(tmp) / "cert.pem"
        key_path = Path(tmp) / "key.pem"
        cert_path.write_text(certificate_pem)
        key_path.write_text(private_key_pem)

        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(str(cert_path), str(key_path))
        seen_sni = []
        server_context.set_servername_callback(
            lambda _socket, name, _context: seen_sni.append(name)
        )
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        port = listener.getsockname()[1]
        listener.settimeout(5)

        def serve_tls():
            try:
                for _ in range(2):
                    raw, _ = listener.accept()
                    try:
                        with server_context.wrap_socket(raw, server_side=True):
                            pass
                    except ssl.SSLError:
                        raw.close()
            finally:
                listener.close()

        worker = threading.Thread(target=serve_tls, daemon=True)
        worker.start()
        try:
            conn, _, _ = _memory_inventory()
            ip_id, _ = db.insert_asset(conn, 1, "ip", "127.0.0.1", scope.VERIFIED)
            domain_id, _ = db.insert_asset(conn, 1, "domain", "localhost", scope.VERIFIED)
            service_id, _ = db.insert_asset(
                conn, 1, "service", f"tcp://127.0.0.1:{port}", scope.VERIFIED
            )
            fingerprint = hashlib.sha256(
                ssl.PEM_cert_to_DER_cert(certificate_pem)
            ).hexdigest()
            certificate_id, _ = db.insert_asset(
                conn, 1, "certificate", fingerprint, scope.CANDIDATE
            )
            conn.execute(
                "INSERT INTO edge(src,dst,rel,confidence) VALUES(?,?,?,1.0)",
                (ip_id, service_id, "exposes_service"),
            )
            conn.execute(
                "INSERT INTO edge(src,dst,rel,confidence) VALUES(?,?,?,1.0)",
                (domain_id, ip_id, "resolves_to"),
            )
            conn.execute(
                "INSERT INTO edge(src,dst,rel,confidence) VALUES(?,?,?,1.0)",
                (service_id, certificate_id, "presents_tls_certificate"),
            )
            conn.commit()

            result = runner.run_org(
                conn, "Monitoring test", allow_active=True,
                enabled_sources={"service_probe"}, asset_ids=[certificate_id],
            )
            worker.join(timeout=6)
            assert result["certificates_checked"] == 1
            assert result["source_errors"] == []
            assert seen_sni == ["localhost", "localhost"]
            observation = conn.execute(
                """SELECT value FROM observation
                   WHERE asset_id=? AND source='service_monitor'
                     AND key='certificate_check' ORDER BY id DESC LIMIT 1""",
                (certificate_id,),
            ).fetchone()
            assert observation is not None
            payload = json.loads(observation["value"])
            assert payload["certificate_match"] is True
            assert payload["observed_sha256"] == fingerprint
            conn.close()
        finally:
            listener.close()
            worker.join(timeout=2)
