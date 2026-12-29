from __future__ import annotations

import datetime
from unittest.mock import patch

from aegis import db, diff, runner, scope, sources, store
from aegis.tentacles.service import check_tcp_endpoint


def _conn():
    connection = db.connect(":memory:")
    connection.execute(
        "INSERT INTO organization(id,name,created) VALUES(1,'Service certificate tests',1)"
    )
    connection.commit()
    return connection


def test_network_scan_creates_candidate_service_assets_only_for_same_ip_tcp_results():
    connection = _conn()
    try:
        ip_id, _ = db.insert_asset(
            connection, 1, "ip", "192.0.2.10", scope.VERIFIED
        )
        connection.commit()
        scan_results = [
            {"host": "192.0.2.10", "port": 443, "protocol": "tcp", "service": "https"},
            {"host": "192.0.2.11", "port": 80, "protocol": "tcp", "service": "http"},
            {"host": "192.0.2.10", "port": 53, "protocol": "udp", "service": "domain"},
            {"host": "not-an-ip", "port": 70000, "protocol": "tcp", "service": "bad"},
        ]
        with patch(
            "aegis.tentacles.network_scan.run_network_scan",
            return_value=scan_results,
        ):
            stats = runner.run_org(
                connection,
                "Service certificate tests",
                allow_active=True,
                real_sources=True,
                enabled_sources={"network_scan"},
                asset_ids=[ip_id],
            )
        rows = connection.execute(
            "SELECT id,value,scope FROM asset WHERE org_id=1 AND kind='service'"
        ).fetchall()
        assert len(rows) == 1
        assert rows[0]["value"] == "tcp://192.0.2.10:443"
        assert rows[0]["scope"] == scope.CANDIDATE
        edge = connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel='exposes_service'",
            (ip_id, rows[0]["id"]),
        ).fetchone()
        assert edge is not None
        assert stats["service_assets_new"] == 1
    finally:
        connection.close()


def test_service_tcp_checks_only_selected_service_and_requires_verified_parent():
    connection = _conn()
    try:
        parent_one, _ = db.insert_asset(
            connection, 1, "ip", "192.0.2.20", scope.VERIFIED
        )
        parent_two, _ = db.insert_asset(
            connection, 1, "ip", "198.51.100.20", scope.CANDIDATE
        )
        service_one, _ = db.insert_asset(
            connection, 1, "service", "tcp://192.0.2.20:443", scope.VERIFIED
        )
        service_two, _ = db.insert_asset(
            connection, 1, "service", "tcp://198.51.100.20:8443", scope.VERIFIED
        )
        store.edge(connection, parent_one, service_one, "exposes_service", confidence=0.95)
        store.edge(connection, parent_two, service_two, "exposes_service", confidence=0.95)
        connection.commit()

        with patch(
            "aegis.tentacles.service.check_tcp_endpoint",
            return_value={"reachable": True, "transport": "tcp", "port": 443},
        ) as probe:
            result = runner.run_org(
                connection,
                "Service certificate tests",
                allow_active=True,
                real_sources=True,
                enabled_sources={"service_tcp"},
                asset_ids=[service_one],
            )
        probe.assert_called_once_with("192.0.2.20", 443)
        assert result["service_tcp_checked"] == 1

        with patch("aegis.tentacles.service.check_tcp_endpoint") as denied_probe:
            denied = runner.run_org(
                connection,
                "Service certificate tests",
                allow_active=True,
                real_sources=True,
                enabled_sources={"service_tcp"},
                asset_ids=[service_two],
            )
        denied_probe.assert_not_called()
        assert denied["active_scope_denied"] == 1
    finally:
        connection.close()


def test_tcp_probe_uses_one_literal_ip_and_port_without_application_payload():
    with patch("aegis.tentacles.service.socket.create_connection") as connect:
        result = check_tcp_endpoint("192.0.2.30", 9443)
    connect.assert_called_once_with(("192.0.2.30", 9443), timeout=3.0)
    assert result == {
        "reachable": True,
        "transport": "tcp",
        "host": "192.0.2.30",
        "port": 9443,
    }


def test_tls_probe_creates_passively_schedulable_certificate_asset():
    connection = _conn()
    try:
        domain_id, _ = db.insert_asset(
            connection, 1, "domain", "cert.example", scope.VERIFIED
        )
        connection.commit()
        not_after = (
            datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(days=20)
        ).isoformat()
        tls = {
            "sha1_fingerprint": "a" * 40,
            "sha256_fingerprint": "b" * 64,
            "issuer": "CN=Test CA",
            "subject": "CN=cert.example",
            "not_after": not_after,
            "san": ["cert.example"],
            "valid": True,
        }
        with (
            patch("aegis.runner.web_tentacle.probe_https", return_value={"http": {"status": 200}, "tls": tls}),
            patch("aegis.runner.web_tentacle.probe_http", return_value={"status": 301, "location": "https://cert.example"}),
        ):
            stats = runner.run_org(
                connection,
                "Service certificate tests",
                allow_active=True,
                real_sources=True,
                enabled_sources={"http_tls"},
                asset_ids=[domain_id],
            )
        certificate = connection.execute(
            "SELECT id,value,scope FROM asset WHERE org_id=1 AND kind='certificate_sha1'"
        ).fetchone()
        assert certificate is not None
        assert certificate["value"] == "a" * 40
        assert certificate["scope"] == scope.THIRD_PARTY
        metadata = connection.execute(
            """SELECT value FROM observation WHERE asset_id=?
               AND source='certificate' AND key='metadata' ORDER BY id DESC LIMIT 1""",
            (certificate["id"],),
        ).fetchone()
        assert metadata is not None
        edge = connection.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel='presents_tls_certificate'",
            (domain_id, certificate["id"]),
        ).fetchone()
        assert edge is not None
        assert stats["assets_new"] >= 1
    finally:
        connection.close()


def test_certificate_schedule_uses_only_selected_fingerprint_and_records_expiry():
    connection = _conn()
    try:
        not_after = (
            datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(days=20)
        ).isoformat()
        selected_fingerprint = "c" * 40
        other_fingerprint = "d" * 40
        selected_id, _ = db.insert_asset(
            connection, 1, "certificate_sha1", selected_fingerprint, scope.THIRD_PARTY
        )
        other_id, _ = db.insert_asset(
            connection, 1, "certificate_sha1", other_fingerprint, scope.THIRD_PARTY
        )
        for asset_id, fingerprint in (
            (selected_id, selected_fingerprint),
            (other_id, other_fingerprint),
        ):
            store.observe(connection, asset_id, "certificate", "sha1_fingerprint", fingerprint)
            store.observe(
                connection, asset_id, "certificate", "metadata",
                {"not_after": not_after},
            )
        connection.commit()

        with patch(
            "aegis.runner.collectors.sslbl_certificate_matches",
            return_value=[],
        ) as feed:
            stats = runner.run_org(
                connection,
                "Service certificate tests",
                real_sources=True,
                enabled_sources={"certificate_expiry", "sslbl_cert"},
                asset_ids=[selected_id],
            )
            feed.assert_called_once()
            assert feed.call_args.args[0] == [selected_fingerprint]
            assert stats["certificate_expiry_checked"] == 1
            # The global feed cache must not be reused for a fingerprint that
            # was not included in the earlier per-certificate request.
            runner.run_org(
                connection,
                "Service certificate tests",
                real_sources=True,
                enabled_sources={"certificate_expiry", "sslbl_cert"},
                asset_ids=[other_id],
            )
            assert feed.call_count == 2
            assert feed.call_args.args[0] == [other_fingerprint]
            runner.run_org(
                connection,
                "Service certificate tests",
                real_sources=True,
                enabled_sources={"certificate_expiry", "sslbl_cert"},
                asset_ids=[other_id],
            )
            assert feed.call_count == 2
        expiry = connection.execute(
            """SELECT id,value FROM observation WHERE asset_id=?
               AND source='certificate' AND key='expiry_status' ORDER BY id DESC LIMIT 1""",
            (selected_id,),
        ).fetchone()
        assert expiry is not None
        assert '"expiry_bucket": "8-30"' in expiry["value"]
        events = diff.static_checks(connection, 1)
        assert any(
            event["asset_id"] == selected_id and event["kind"] == "CERT_EXPIRING"
            for event in events
        )
    finally:
        connection.close()


def test_unreachable_service_produces_an_evidence_backed_finding_event():
    connection = _conn()
    try:
        service_id, _ = db.insert_asset(
            connection, 1, "service", "tcp://192.0.2.55:443", scope.VERIFIED
        )
        store.observe(
            connection, service_id, "service_tcp", "connectivity",
            {
                "reachable": False,
                "transport": "tcp",
                "host": "192.0.2.55",
                "port": 443,
                "error": "TimeoutError",
            },
        )
        connection.commit()
        events = diff.static_checks(connection, 1)
        finding = next(
            event for event in events
            if event["asset_id"] == service_id and event["kind"] == "SERVICE_UNREACHABLE"
        )
        assert finding["severity"] == "medium"
        assert len(finding["obs"]) == 1
    finally:
        connection.close()


def test_source_registry_health_checks_do_not_probe_service_or_certificate_targets():
    service_source = next(
        item for item in sources.REGISTRY
        if item["name"] == "TCP service reachability"
    )
    certificate_source = next(
        item for item in sources.REGISTRY
        if item["name"] == "Certificate expiry assessment"
    )
    service_ok, service_note = sources.check_source(service_source)
    certificate_ok, certificate_note = sources.check_source(certificate_source)
    assert service_ok and "no target connection" in service_note
    assert certificate_ok and "no target connection" in certificate_note
