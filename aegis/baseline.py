"""Versioned, explainable robust-statistics baselines for organization telemetry.

Only days with a successfully completed scan are considered samples. Missing scan
days are unknown, not zero activity. The most recent completed scan day is held
out for evaluation so a snapshot never scores its own training observations.
"""
from __future__ import annotations

import json
import statistics
import time
from datetime import datetime, timezone
from typing import Any

MIN_SAMPLE_DAYS = 5
ANOMALY_THRESHOLD = 3.5
METRIC_NAMES = (
    "assets_added",
    "observations_changed",
    "findings_created",
    "dns_observations",
    "service_assets_added",
)


def _day_start(timestamp: float) -> int:
    return int(float(timestamp) // 86400)


def _date_for_day(day: int) -> str:
    return datetime.fromtimestamp(int(day) * 86400, tz=timezone.utc).date().isoformat()


def robust_profile(values: list[int | float], *, min_samples: int = MIN_SAMPLE_DAYS) -> dict[str, Any]:
    clean = [float(value) for value in values if isinstance(value, (int, float))]
    if len(clean) < min_samples:
        return {
            "status": "insufficient_data",
            "sample_count": len(clean),
            "minimum_samples": min_samples,
            "median": None,
            "mad": None,
            "robust_sigma": None,
            "lower_bound": None,
            "upper_bound": None,
        }
    median = float(statistics.median(clean))
    mad = float(statistics.median([abs(value - median) for value in clean]))
    # A zero MAD is common for sparse count metrics. Use a conservative floor
    # so a single new event does not become an anomaly, while large deviations
    # remain detectable and explainable.
    effective_mad = mad if mad > 0 else max(1.0, abs(median) * 0.05)
    robust_sigma = 1.4826 * effective_mad
    spread = ANOMALY_THRESHOLD * robust_sigma
    return {
        "status": "ready",
        "sample_count": len(clean),
        "minimum_samples": min_samples,
        "median": median,
        "mad": mad,
        "robust_sigma": robust_sigma,
        "lower_bound": max(0.0, median - spread),
        "upper_bound": median + spread,
        "threshold": ANOMALY_THRESHOLD,
    }


def evaluate_value(value: int | float, profile: dict[str, Any]) -> dict[str, Any]:
    if profile.get("status") != "ready":
        return {
            "status": "insufficient_data",
            "value": value,
            "message": "At least five successfully sampled days are required.",
        }
    median = float(profile["median"])
    sigma = float(profile["robust_sigma"])
    delta = float(value) - median
    z_score = (delta / sigma) if sigma > 0 else 0.0
    anomalous = (
        float(value) < float(profile["lower_bound"])
        or float(value) > float(profile["upper_bound"])
    )
    direction = "above" if delta > 0 else "below" if delta < 0 else "normal"
    return {
        "status": "anomaly" if anomalous else "normal",
        "value": value,
        "median": median,
        "mad": profile["mad"],
        "robust_z_score": z_score,
        "direction": direction,
        "lower_bound": profile["lower_bound"],
        "upper_bound": profile["upper_bound"],
        "message": (
            f"Observed {value}; expected robust interval "
            f"{profile['lower_bound']:.2f}–{profile['upper_bound']:.2f} "
            f"around median {median:.2f}."
        ),
    }


def _daily_counts(connection, org_id: int, table: str, timestamp_column: str, where: str = "", params=()):
    allowed = {
        ("asset", "first_seen"),
        ("observation", "first_seen"),
        ("finding", "created"),
    }
    if (table, timestamp_column) not in allowed:
        raise ValueError("unsupported baseline aggregation")
    join = ""
    if table == "observation":
        join = " JOIN asset a ON a.id=o.asset_id "
        alias = "o"
        org_clause = "a.org_id=?"
    elif table == "finding":
        join = " JOIN asset a ON a.id=f.asset_id "
        alias = "f"
        org_clause = "a.org_id=?"
    else:
        alias = "a"
        org_clause = "a.org_id=?"
    sql = (
        f"SELECT CAST({alias}.{timestamp_column}/86400 AS INTEGER) AS day,COUNT(*) AS amount "
        f"FROM {table} {alias}{join} WHERE {org_clause} "
        f"AND {alias}.{timestamp_column} IS NOT NULL {where} "
        f"GROUP BY day"
    )
    result = {}
    for row in connection.execute(sql, (int(org_id), *params)):
        result[int(row["day"])] = int(row["amount"])
    return result


def capture_snapshot(
    connection, org_id: int, *, window_days: int = 14, now: float | None = None
) -> dict[str, Any]:
    """Capture a versioned baseline from up to 14 prior successful scan days."""
    if isinstance(window_days, bool) or not isinstance(window_days, int) or not 7 <= window_days <= 14:
        raise ValueError("window_days must be an integer between 7 and 14")
    current_time = time.time() if now is None else float(now)
    today = _day_start(current_time)
    earliest_day = today - window_days
    scan_days = [
        int(row["day"])
        for row in connection.execute(
            """SELECT DISTINCT CAST(finished/86400 AS INTEGER) AS day
               FROM scan_run
               WHERE org_id=? AND status='done' AND finished IS NOT NULL
                 AND finished>=? AND finished<? ORDER BY day ASC""",
            (int(org_id), earliest_day * 86400, (today + 1) * 86400),
        )
    ]
    if not scan_days:
        evaluation_day = None
        sample_days: list[int] = []
    else:
        evaluation_day = scan_days[-1]
        sample_days = [day for day in scan_days[:-1] if day < evaluation_day][-window_days:]

    maps = {
        "assets_added": _daily_counts(connection, org_id, "asset", "first_seen"),
        "observations_changed": _daily_counts(connection, org_id, "observation", "first_seen"),
        "findings_created": _daily_counts(connection, org_id, "finding", "created"),
        "dns_observations": _daily_counts(
            connection, org_id, "observation", "first_seen",
            "AND lower(o.source) IN ('dns','dns_history','passive_dns')",
        ),
        "service_assets_added": _daily_counts(
            connection, org_id, "asset", "first_seen", "AND lower(a.kind)='service'",
        ),
    }
    source_day_rows = connection.execute(
        """SELECT DISTINCT CAST(r.finished/86400 AS INTEGER) AS day,lower(st.source) AS source
           FROM scan_run r JOIN scan_task st ON st.run_id=r.id
           WHERE r.org_id=? AND r.status='done' AND r.finished IS NOT NULL
             AND st.status='done' AND r.finished>=? AND r.finished<?
        """,
        (int(org_id), earliest_day * 86400, (today + 1) * 86400),
    ).fetchall()
    sources_by_day: dict[int, set[str]] = {}
    for source_row in source_day_rows:
        sources_by_day.setdefault(int(source_row["day"]), set()).add(str(source_row["source"]))

    metric_days = {
        "assets_added": sample_days,
        "observations_changed": sample_days,
        "findings_created": sample_days,
        "dns_observations": [
            day for day in sample_days
            if sources_by_day.get(day, set()) & {"dns", "dns_history", "passive_dns"}
        ],
        "service_assets_added": [
            day for day in sample_days
            if "network_scan" in sources_by_day.get(day, set())
        ],
    }
    evaluation_sources = sources_by_day.get(evaluation_day, set()) if evaluation_day is not None else set()
    series = {
        metric: [
            {"day": _date_for_day(day), "value": int(maps[metric].get(day, 0))}
            for day in metric_days[metric]
        ]
        for metric in METRIC_NAMES
    }
    profiles = {
        metric: robust_profile([item["value"] for item in series[metric]])
        for metric in METRIC_NAMES
    }
    evaluation_values = {}
    for metric in METRIC_NAMES:
        required_sources = {
            "dns_observations": {"dns", "dns_history", "passive_dns"},
            "service_assets_added": {"network_scan"},
        }.get(metric, set())
        sampled = not required_sources or bool(evaluation_sources & required_sources)
        evaluation_values[metric] = (
            int(maps[metric].get(evaluation_day, 0))
            if evaluation_day is not None and sampled else None
        )
    anomalies = {}
    for metric, value in evaluation_values.items():
        if value is None:
            anomalies[metric] = {
                "status": "not_sampled",
                "value": None,
                "message": "The corresponding source did not complete on the evaluation day.",
            }
        else:
            anomalies[metric] = evaluate_value(value, profiles[metric])

    status = "ready" if len(sample_days) >= MIN_SAMPLE_DAYS else "insufficient_data"
    created = current_time
    cursor = connection.execute(
        """INSERT INTO baseline_snapshot(
               org_id,window_days,status,evaluation_day,sample_days_json,
               series_json,metrics_json,created,created_by
           ) VALUES(?,?,?,?,?,?,?,?,?)""",
        (
            int(org_id), int(window_days), status, evaluation_day,
            json.dumps([_date_for_day(day) for day in sample_days]),
            json.dumps(series, sort_keys=True),
            json.dumps({
                "profiles": profiles,
                "metric_sample_days": {
                    metric: [_date_for_day(day) for day in metric_days[metric]]
                    for metric in METRIC_NAMES
                },
                "evaluation_day": _date_for_day(evaluation_day) if evaluation_day is not None else None,
                "evaluation_values": evaluation_values,
                "anomalies": anomalies,
                "minimum_sample_days": MIN_SAMPLE_DAYS,
                "anomaly_threshold": ANOMALY_THRESHOLD,
            }, sort_keys=True),
            created, "operator",
        ),
    )
    connection.commit()
    return get_snapshot(connection, int(cursor.lastrowid))


def get_snapshot(connection, snapshot_id: int) -> dict[str, Any]:
    row = connection.execute(
        "SELECT * FROM baseline_snapshot WHERE id=?", (int(snapshot_id),)
    ).fetchone()
    if row is None:
        raise KeyError(snapshot_id)
    result = dict(row)
    for source, target, fallback in (
        ("sample_days_json", "sample_days", []),
        ("series_json", "series", {}),
        ("metrics_json", "metrics", {}),
    ):
        try:
            result[target] = json.loads(result.pop(source) or json.dumps(fallback))
        except (TypeError, ValueError, json.JSONDecodeError):
            result[target] = fallback
    return result


def latest_snapshot(connection, org_id: int) -> dict[str, Any] | None:
    row = connection.execute(
        """SELECT id FROM baseline_snapshot
           WHERE org_id=? ORDER BY created DESC,id DESC LIMIT 1""",
        (int(org_id),),
    ).fetchone()
    return get_snapshot(connection, int(row["id"])) if row else None
