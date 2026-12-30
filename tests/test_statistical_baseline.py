from __future__ import annotations

import sqlite3
import time

import pytest

from aegis import baseline, db


def test_robust_profile_detects_large_deviation_from_zero_mad_series():
    profile = baseline.robust_profile([1, 1, 1, 1, 1, 1])
    assert profile["status"] == "ready"
    assert profile["mad"] == 0
    result = baseline.evaluate_value(20, profile)
    assert result["status"] == "anomaly"
    assert result["direction"] == "above"
    assert result["robust_z_score"] > 3.5


def test_robust_profile_does_not_claim_anomaly_with_insufficient_samples():
    profile = baseline.robust_profile([0, 4, 2, 1])
    assert profile["status"] == "insufficient_data"
    result = baseline.evaluate_value(1000, profile)
    assert result["status"] == "insufficient_data"


def _add_day(connection, org_id, day, *, assets=1, observations=1):
    finished = day * 86400 + 12 * 3600
    run_cursor = connection.execute(
        """INSERT INTO scan_run(
               org_id,mode,status,stage,sources_json,created,finished
           ) VALUES(?,'passive','done','complete','["dns"]',?,?)""",
        (org_id, finished - 60, finished),
    )
    connection.execute(
        """INSERT INTO scan_task(run_id,source,status,started,finished)
           VALUES(?,'dns','done',?,?)""",
        (int(run_cursor.lastrowid), finished - 60, finished),
    )
    for index in range(assets):
        value = f"asset-{day}-{index}.example"
        cursor = connection.execute(
            """INSERT INTO asset(org_id,kind,value,first_seen,last_seen,is_alive)
               VALUES(?,'domain',?,?,?,1)""",
            (org_id, value, finished, finished, finished),
        )
        asset_id = int(cursor.lastrowid)
        for obs_index in range(observations):
            connection.execute(
                """INSERT INTO observation(
                       asset_id,source,key,value,first_seen,last_confirmed
                   ) VALUES(?,'dns','A','192.0.2.1',?,?)""",
                (asset_id, finished, finished),
            )
    connection.commit()


def test_capture_baseline_uses_completed_scan_days_and_holds_out_latest_day(tmp_path):
    connection = db.connect(tmp_path / "baseline.sqlite3")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'baseline-org',?)",
            (time.time(),),
        )
        for day in range(90, 96):
            _add_day(connection, 1, day, assets=1, observations=1)
        _add_day(connection, 1, 96, assets=8, observations=0)

        snapshot = baseline.capture_snapshot(
            connection, 1, window_days=14, now=100 * 86400 + 3600
        )
        assert snapshot["status"] == "ready"
        assert len(snapshot["sample_days"]) == 6
        assert snapshot["metrics"]["evaluation_day"] == baseline._date_for_day(96)
        assert snapshot["metrics"]["profiles"]["assets_added"]["median"] == 1
        assert snapshot["metrics"]["evaluation_values"]["assets_added"] == 8
        assert snapshot["metrics"]["anomalies"]["assets_added"]["status"] == "anomaly"
        assert snapshot["metrics"]["anomalies"]["observations_changed"]["status"] == "normal"
    finally:
        connection.close()


def test_capture_baseline_marks_sparse_history_insufficient_and_snapshot_is_append_only(tmp_path):
    connection = db.connect(tmp_path / "baseline-sparse.sqlite3")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'sparse-org',?)",
            (time.time(),),
        )
        _add_day(connection, 1, 99, assets=1, observations=1)
        snapshot = baseline.capture_snapshot(
            connection, 1, window_days=14, now=100 * 86400 + 3600
        )
        assert snapshot["status"] == "insufficient_data"
        assert snapshot["metrics"]["profiles"]["assets_added"]["status"] == "insufficient_data"
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE baseline_snapshot SET status='ready' WHERE id=?",
                (snapshot["id"],),
            )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "DELETE FROM baseline_snapshot WHERE id=?",
                (snapshot["id"],),
            )
    finally:
        connection.close()


def test_capture_baseline_rejects_out_of_range_window(tmp_path):
    connection = db.connect(tmp_path / "baseline-window.sqlite3")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('window-org',?)",
            (time.time(),),
        )
        with pytest.raises(ValueError):
            baseline.capture_snapshot(connection, 1, window_days=6)
        with pytest.raises(ValueError):
            baseline.capture_snapshot(connection, 1, window_days=15)
    finally:
        connection.close()
