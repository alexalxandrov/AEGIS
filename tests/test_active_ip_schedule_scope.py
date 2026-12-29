from __future__ import annotations

from unittest.mock import patch

from aegis import db, runner, scope


def test_active_ip_run_scans_only_the_verified_asset_ids_in_the_job():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'Active IP scope',1)"
        )
        selected_id, _ = db.insert_asset(
            connection, 1, "ip", "192.0.2.10", scope.VERIFIED
        )
        db.insert_asset(
            connection, 1, "ip", "198.51.100.20", scope.VERIFIED
        )
        connection.commit()

        scanned = []

        def fake_scan(target):
            scanned.append(target)
            return []

        with patch(
            "aegis.tentacles.network_scan.run_network_scan",
            side_effect=fake_scan,
        ):
            result = runner.run_org(
                connection,
                "Active IP scope",
                allow_active=True,
                real_sources=True,
                enabled_sources={"network_scan"},
                asset_ids=[selected_id],
            )

        assert scanned == ["192.0.2.10"]
        assert result["network_scan_checked"] == 1
    finally:
        connection.close()
