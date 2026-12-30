"""Conservative source-coverage evidence for future finding stale/closure decisions.

This module records whether a source completed a precisely scoped evaluation.
It does not resolve or mutate findings. Negative-evidence authority is opt-in
and requires explicit source-registry metadata plus a complete successful run.
"""
from __future__ import annotations

import json
import time
from typing import Any


_TERMINAL_STATUSES = frozenset({
    "done", "partial", "failed", "skipped", "cancelled",
})


def _asset_id_list(asset_ids: Any) -> list[int]:
    if not isinstance(asset_ids, (list, tuple, set)):
        raise ValueError("asset_ids must be a non-empty collection of positive integers")
    result: list[int] = []
    for value in asset_ids:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("asset_ids must contain only positive integers")
        if value in result:
            raise ValueError("asset_ids must be unique")
        result.append(value)
    if not result:
        raise ValueError("asset_ids must be a non-empty collection of positive integers")
    return sorted(result)


def _source_authoritative_negative_proofs(conn, source: str) -> frozenset[str]:
    row = conn.execute(
        "SELECT meta_json FROM source_registry WHERE LOWER(name)=?",
        (source,),
    ).fetchone()
    if row is None:
        return frozenset()
    try:
        metadata = json.loads(row["meta_json"] or "{}")
    except (TypeError, ValueError, json.JSONDecodeError):
        return frozenset()
    if not isinstance(metadata, dict) or metadata.get("absence_authoritative") is not True:
        return frozenset()
    values = metadata.get("negative_proof_classes")
    if not isinstance(values, list):
        return frozenset()
    return frozenset(
        str(value).strip().lower()
        for value in values
        if isinstance(value, str) and str(value).strip()
    )


def _source_authoritative_datasets(conn, source: str) -> frozenset[str]:
    row = conn.execute(
        "SELECT meta_json FROM source_registry WHERE LOWER(name)=?",
        (source,),
    ).fetchone()
    if row is None:
        return frozenset()
    try:
        metadata = json.loads(row["meta_json"] or "{}")
    except (TypeError, ValueError, json.JSONDecodeError):
        return frozenset()
    if not isinstance(metadata, dict) or metadata.get("absence_authoritative") is not True:
        return frozenset()
    values = metadata.get("absence_authoritative_datasets")
    if not isinstance(values, list):
        return frozenset()
    return frozenset(
        str(value).strip()
        for value in values
        if isinstance(value, str) and str(value).strip() and str(value).strip() != "*"
    )


def _source_declares_authoritative_absence(conn, source: str) -> bool:
    return bool(_source_authoritative_negative_proofs(conn, source))


def _asset_result_proofs(
    ids: list[int], details: dict[str, Any] | None
) -> dict[str, dict[str, Any]]:
    """Validate a complete per-asset result map before absence authority is stored."""
    if not isinstance(details, dict):
        raise ValueError("authoritative absence requires per-asset result details")
    results = details.get("asset_results")
    if not isinstance(results, dict):
        raise ValueError("authoritative absence requires details.asset_results")
    expected = {str(value) for value in ids}
    if set(results) != expected:
        raise ValueError("asset_results must cover exactly the evaluated asset set")
    normalized: dict[str, dict[str, Any]] = {}
    for asset_key in sorted(expected, key=int):
        result = results[asset_key]
        if not isinstance(result, dict):
            raise ValueError("each asset result must be an object")
        if result.get("coverage_complete") is not True:
            raise ValueError("each asset result must certify complete coverage")
        outcome = str(result.get("outcome") or "").strip().lower()
        if outcome not in {"positive", "negative"}:
            raise ValueError("each asset result outcome must be positive or negative")
        proof = str(result.get("negative_proof") or "").strip()
        if outcome == "negative" and not proof:
            raise ValueError("negative asset result requires an explicit negative_proof")
        normalized[asset_key] = {
            **result,
            "outcome": outcome,
            "negative_proof": proof or None,
        }
    return normalized


def record_source_evaluation(
    conn,
    *,
    run_id: int,
    source: str,
    dataset_key: str,
    asset_ids: Any,
    status: str,
    coverage_complete: bool = False,
    absence_authoritative: bool = False,
    details: dict[str, Any] | None = None,
    started: float | None = None,
    finished: float | None = None,
) -> int:
    """Append one exact asset-set evaluation result; never alter a finding.

    absence_authoritative=True is accepted only when the source registry
    explicitly opts in, the scan run is globally done, and the source reports
    a complete successful evaluation for every asset in the provided set.
    Callers must not infer this flag from an empty response or absence of errors.
    """
    if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
        raise ValueError("run_id must be a positive integer")
    source_name = str(source or "").strip().lower()
    dataset = str(dataset_key or "").strip()
    if not source_name or not dataset or dataset == "*":
        raise ValueError("source and an exact dataset_key are required")
    status_value = str(status or "").strip().lower()
    if status_value not in _TERMINAL_STATUSES:
        raise ValueError("status must be a terminal source-task status")
    ids = _asset_id_list(asset_ids)
    if not isinstance(coverage_complete, bool) or not isinstance(absence_authoritative, bool):
        raise ValueError("coverage_complete and absence_authoritative must be booleans")
    if coverage_complete and status_value != "done":
        raise ValueError("only a done source result may claim complete coverage")
    if absence_authoritative:
        if not coverage_complete or status_value != "done":
            raise ValueError("authoritative absence requires a complete done result")
        if not _source_declares_authoritative_absence(conn, source_name):
            raise ValueError("source registry does not declare authoritative absence")
        if dataset not in _source_authoritative_datasets(conn, source_name):
            raise ValueError(
                "dataset is not declared for authoritative absence by the source registry"
            )
    run = conn.execute(
        "SELECT org_id,status,started,finished,sources_json FROM scan_run WHERE id=?",
        (run_id,),
    ).fetchone()
    if run is None:
        raise ValueError("scan run does not exist")
    if absence_authoritative and run["status"] != "done":
        raise ValueError("authoritative absence requires a globally completed scan run")
    try:
        selected_sources = json.loads(run["sources_json"] or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        selected_sources = []
    if source_name not in {
        str(value).strip().lower() for value in selected_sources
        if isinstance(value, str)
    }:
        raise ValueError("source was not selected for this scan run")
    source_task = conn.execute(
        "SELECT status,started,finished FROM scan_task WHERE run_id=? AND source=?",
        (run_id, source_name),
    ).fetchone()
    if source_task is None:
        raise ValueError("source task does not exist for this scan run")
    if str(source_task["status"] or "").lower() != status_value:
        raise ValueError("source evaluation status must match the persisted scan_task status")
    if source_task["finished"] is None:
        raise ValueError("source task must have a persisted terminal timestamp")
    task_started = float(source_task["started"] or run["started"] or now)
    task_finished = float(source_task["finished"])
    if started is not None and abs(float(started) - task_started) > 0.001:
        raise ValueError("source evaluation start time must match the persisted scan_task")
    if finished is not None and abs(float(finished) - task_finished) > 0.001:
        raise ValueError("source evaluation finish time must match the persisted scan_task")
    placeholders = ",".join("?" for _ in ids)
    asset_count = conn.execute(
        f"SELECT COUNT(*) FROM asset WHERE org_id=? AND id IN ({placeholders})",
        [int(run["org_id"]), *ids],
    ).fetchone()[0]
    if int(asset_count) != len(ids):
        raise ValueError("every scoped asset must belong to the scan organization")
    if absence_authoritative:
        asset_results = _asset_result_proofs(ids, details)
        allowed_proofs = _source_authoritative_negative_proofs(conn, source_name)
        for asset_result in asset_results.values():
            if (
                asset_result["outcome"] == "negative"
                and asset_result["negative_proof"] not in allowed_proofs
            ):
                raise ValueError(
                    "negative_proof is not declared by the source registry"
                )
        details = {**(details or {}), "asset_results": asset_results}

    now = time.time()
    start_at = task_started
    finish_at = task_finished
    if finish_at < start_at:
        raise ValueError("finished cannot precede started")
    if details is not None and not isinstance(details, dict):
        raise ValueError("details must be a JSON object")
    details_json = json.dumps(
        details or {}, sort_keys=True, ensure_ascii=False, default=str
    )
    cursor = conn.execute(
        """INSERT INTO source_evaluation(
               run_id,org_id,source,dataset_key,asset_ids_json,status,
               coverage_complete,absence_authoritative,started,finished,
               details_json,created
           ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            run_id, int(run["org_id"]), source_name, dataset,
            json.dumps(ids), status_value, int(coverage_complete),
            int(absence_authoritative), start_at, finish_at,
            details_json, now,
        ),
    )
    return int(cursor.lastrowid)


def evaluate_absence_authority(
    conn,
    *,
    asset_id: int,
    source: str,
    dataset_key: str,
    run_id: int | None = None,
) -> dict[str, Any]:
    """Explain whether the latest matching source evaluation can prove absence.

    This is a gate for a future closure policy, not a resolution operation.
    A newer partial/failed/skipped result for the same asset/dataset supersedes
    an older complete result and makes the answer non-authoritative.
    """
    if isinstance(asset_id, bool) or not isinstance(asset_id, int) or asset_id <= 0:
        raise ValueError("asset_id must be a positive integer")
    source_name = str(source or "").strip().lower()
    dataset = str(dataset_key or "").strip()
    if not source_name or not dataset or dataset == "*":
        raise ValueError("source and an exact dataset_key are required")
    params: list[Any] = [source_name, dataset]
    query = (
        """SELECT e.*,r.status scan_status
           FROM source_evaluation e
           JOIN scan_run r ON r.id=e.run_id
           WHERE e.source=? AND e.dataset_key=?"""
    )
    if run_id is not None:
        if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
            raise ValueError("run_id must be a positive integer")
        query += " AND e.run_id=?"
        params.append(run_id)
    query += " ORDER BY e.finished DESC,e.id DESC"
    rows = conn.execute(query, params).fetchall()
    for row in rows:
        try:
            scoped_ids = json.loads(row["asset_ids_json"] or "[]")
        except (TypeError, ValueError, json.JSONDecodeError):
            scoped_ids = []
        if not isinstance(scoped_ids, list) or asset_id not in scoped_ids:
            continue

        decision = {
            "authorized": False,
            "reason": "source evaluation is not authoritative and complete",
            "evaluation_id": int(row["id"]),
            "run_id": int(row["run_id"]),
            "source": source_name,
            "dataset_key": dataset,
            "status": row["status"],
            "scan_status": row["scan_status"],
            "coverage_complete": bool(row["coverage_complete"]),
            "absence_authoritative": bool(row["absence_authoritative"]),
            "asset_ids": scoped_ids,
        }
        if row["status"] != "done":
            decision["reason"] = "source evaluation did not finish successfully"
            return decision
        if row["scan_status"] != "done":
            decision["reason"] = "scan run is not globally complete"
            return decision
        if not bool(row["coverage_complete"]):
            decision["reason"] = "source did not certify complete coverage"
            return decision
        if not bool(row["absence_authoritative"]):
            decision["reason"] = "source result is not marked authoritative"
            return decision
        if not _source_declares_authoritative_absence(conn, source_name):
            decision["reason"] = "source registry does not declare authoritative absence"
            return decision
        if dataset not in _source_authoritative_datasets(conn, source_name):
            decision["reason"] = "dataset is not declared for authoritative absence by the source registry"
            return decision
        try:
            details = json.loads(row["details_json"] or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            details = {}
        asset_results = details.get("asset_results") if isinstance(details, dict) else None
        asset_result = (
            asset_results.get(str(asset_id))
            if isinstance(asset_results, dict) else None
        )
        if not isinstance(asset_result, dict):
            decision["reason"] = "no per-asset result is recorded for this evaluation"
            return decision
        if asset_result.get("coverage_complete") is not True:
            decision["reason"] = "per-asset result did not certify complete coverage"
            decision["asset_result"] = asset_result
            return decision
        outcome = str(asset_result.get("outcome") or "").strip().lower()
        decision["asset_result"] = asset_result
        if outcome != "negative":
            decision["reason"] = (
                "source returned a positive result; there is no absence to resolve"
                if outcome == "positive"
                else "per-asset result is not a conclusive negative"
            )
            return decision
        negative_proof = str(asset_result.get("negative_proof") or "").strip()
        if not negative_proof:
            decision["reason"] = "negative result has no explicit proof marker"
            return decision
        if negative_proof not in _source_authoritative_negative_proofs(
            conn, source_name
        ):
            decision["reason"] = "negative proof class is not declared by the source registry"
            return decision
        decision["authorized"] = True
        decision["negative_proof"] = negative_proof
        decision["reason"] = "complete authoritative negative result covers this asset and dataset"
        return decision

    return {
        "authorized": False,
        "reason": "no source evaluation covers this asset and dataset",
        "evaluation_id": None,
        "run_id": run_id,
        "source": source_name,
        "dataset_key": dataset,
        "status": None,
        "scan_status": None,
        "coverage_complete": False,
        "absence_authoritative": False,
        "asset_ids": [],
    }


def source_result_authorizes_absence(conn, **kwargs) -> bool:
    """Boolean wrapper for policies that need only the conservative gate."""
    return bool(evaluate_absence_authority(conn, **kwargs)["authorized"])
