from unittest.mock import Mock, patch

import starter


def _snapshot(ready=True):
    return {"ready": ready}


def test_sync_local_all_runs_each_bulk_snapshot_sequentially():
    events = []
    results = {
        "asn": {"status": "updated"},
        "rir": {"status": "updated"},
        "geoip": {"status": "unchanged"},
        "osv": {"status": "updated"},
        "nvd": {"status": "updated"},
        "epss": {"status": "updated"},
    }

    def task(name):
        def run():
            events.append(name)
            return results[name]
        return run

    with (
        patch("aegis.tentacles.local_ip_asn.sync", side_effect=task("asn")),
        patch("aegis.tentacles.rir_stats.sync", side_effect=task("rir")),
        patch("aegis.tentacles.local_geoip.sync", side_effect=task("geoip")),
        patch("aegis.tentacles.local_osv_db.sync", side_effect=task("osv")),
        patch("aegis.tentacles.local_vuln_db.sync_nvd_recent", side_effect=task("nvd")) as nvd,
        patch("aegis.tentacles.local_vuln_db.sync_epss", side_effect=task("epss")),
        patch("aegis.tentacles.local_vuln_db.sync_nvd_full") as nvd_full,
        patch("aegis.tentacles.local_ip_asn.status", return_value=_snapshot()),
        patch("aegis.tentacles.rir_stats.status", return_value=_snapshot()),
        patch("aegis.tentacles.local_geoip.status", return_value=_snapshot()),
        patch("aegis.tentacles.local_osv_db.status", return_value=_snapshot()),
        patch("aegis.tentacles.local_vuln_db.status", return_value=_snapshot()),
    ):
        result = starter.sync_local_all()

    assert events == ["asn", "rir", "geoip", "osv", "nvd", "epss"]
    assert result["status"] == "updated"
    assert result["errors"] == {}
    assert result["full_nvd_history"] is False
    nvd.assert_called_once()
    nvd_full.assert_not_called()


def test_sync_local_all_full_uses_full_nvd_snapshot_and_continues_after_error():
    events = []

    def record(name, failure=None):
        def run():
            events.append(name)
            if failure:
                raise RuntimeError(failure)
            return {"status": "updated"}
        return run

    with (
        patch("aegis.tentacles.local_ip_asn.sync", side_effect=record("asn")),
        patch("aegis.tentacles.rir_stats.sync", side_effect=record("rir", "network down")),
        patch("aegis.tentacles.local_geoip.sync", side_effect=record("geoip")),
        patch("aegis.tentacles.local_osv_db.sync", side_effect=record("osv")),
        patch("aegis.tentacles.local_vuln_db.sync_nvd_recent") as recent,
        patch("aegis.tentacles.local_vuln_db.sync_nvd_full", side_effect=record("nvd-full")),
        patch("aegis.tentacles.local_vuln_db.sync_epss", side_effect=record("epss")),
        patch("aegis.tentacles.local_ip_asn.status", return_value=_snapshot()),
        patch("aegis.tentacles.rir_stats.status", return_value=_snapshot()),
        patch("aegis.tentacles.local_geoip.status", return_value=_snapshot()),
        patch("aegis.tentacles.local_osv_db.status", return_value=_snapshot()),
        patch("aegis.tentacles.local_vuln_db.status", return_value=_snapshot()),
    ):
        result = starter.sync_local_all(full_intel=True)

    assert events == ["asn", "rir", "geoip", "osv", "nvd-full", "epss"]
    assert result["status"] == "partial"
    assert result["full_nvd_history"] is True
    assert result["errors"]["rir_stats"]["error"] == "RuntimeError"
    recent.assert_not_called()
