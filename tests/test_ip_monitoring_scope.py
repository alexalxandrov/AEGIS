from __future__ import annotations

from unittest.mock import patch

from aegis import db, runner, scope


def test_ip_asset_scoped_passive_enrichment_does_not_touch_other_inventory_ips():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'IP schedule scope',1)"
        )
        selected_id, _ = db.insert_asset(
            connection, 1, "ip", "8.8.8.8", scope.CANDIDATE
        )
        db.insert_asset(
            connection, 1, "ip", "1.1.1.1", scope.CANDIDATE
        )
        connection.commit()

        seen = {}

        def capture(name):
            def run(values, **kwargs):
                seen[name] = list(values)
                return []
            return run

        with (
            patch("aegis.runner.collectors.local_ip_asn_mappings", side_effect=capture("asn")),
            patch("aegis.runner.collectors.local_rir_stats_mappings", side_effect=capture("rir")),
            patch("aegis.runner.collectors.local_geoip_mappings", side_effect=capture("geoip")),
            patch("aegis.runner.collectors.public_feed_matches", side_effect=capture("feeds")),
            patch("aegis.runner.cached_dns", return_value={"values": [], "errors": {}}),
        ):
            runner.run_org(
                connection,
                "IP schedule scope",
                real_sources=True,
                enabled_sources={
                    "dns", "local_ip2asn", "local_rir_stats",
                    "local_geoip", "public_feeds",
                },
                asset_ids=[selected_id],
            )

        assert seen == {
            "asn": ["8.8.8.8"],
            "rir": ["8.8.8.8"],
            "geoip": ["8.8.8.8"],
            "feeds": ["8.8.8.8"],
        }
    finally:
        connection.close()


def test_active_ip_runner_never_scans_unselected_verified_inventory():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'Active IP scope',1)"
        )
        selected_id, _ = db.insert_asset(
            connection, 1, "ip", "192.0.2.10", scope.VERIFIED
        )
        db.insert_asset(
            connection, 1, "ip", "192.0.2.11", scope.VERIFIED
        )
        connection.commit()
        seen = []

        def fake_scan(value):
            seen.append(value)
            return {"open_ports": [], "services": []}

        with patch("aegis.runner.tentacles.network_scan.run_network_scan", side_effect=fake_scan):
            runner.run_org(
                connection,
                "Active IP scope",
                allow_active=True,
                enabled_sources={"network_scan"},
                asset_ids=[selected_id],
            )
        assert seen == ["192.0.2.10"]
    finally:
        connection.close()
