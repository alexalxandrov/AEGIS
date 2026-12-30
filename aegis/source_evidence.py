"""Conservative source-coverage evidence for future finding stale/closure decisions.

This module records whether a source completed a precisely scoped evaluation.
It does not resolve or mutate findings. Negative-evidence authority is opt-in
and requires explicit source-registry metadata plus a complete successful run.
"""
from __future__ import annotations

import ipaddress
import json
import time
from typing import Any

from .finding_identity import finding_identity_key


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


def _source_registry_metadata(conn, source: str) -> dict[str, Any]:
    """Resolve a source slug to its registry row without weakening dataset gates.

    Some registry entries use a human-readable display name (for example
    "Email policy") while scan tasks persist the normalized slug
    ("email_policy"). Compare only the explicit space/underscore form.
    """
    target = str(source or "").strip().lower()
    if not target:
        return {}
    rows = conn.execute(
        "SELECT name,meta_json FROM source_registry ORDER BY name"
    ).fetchall()
    for row in rows:
        if str(row["name"] or "").strip().lower() == target:
            try:
                value = json.loads(row["meta_json"] or "{}")
            except (TypeError, ValueError, json.JSONDecodeError):
                return {}
            return value if isinstance(value, dict) else {}
    normalized_target = target.replace("_", " ")
    for row in rows:
        if str(row["name"] or "").strip().lower().replace("_", " ") == normalized_target:
            try:
                value = json.loads(row["meta_json"] or "{}")
            except (TypeError, ValueError, json.JSONDecodeError):
                return {}
            return value if isinstance(value, dict) else {}
    return {}


def _source_authoritative_negative_proofs(conn, source: str) -> frozenset[str]:
    metadata = _source_registry_metadata(conn, source)
    if not metadata or metadata.get("absence_authoritative") is not True:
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
    metadata = _source_registry_metadata(conn, source)
    if not metadata or metadata.get("absence_authoritative") is not True:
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



def _latest_evaluation_matches_asset(
    conn, *, evaluation_id: int, asset_id: int, source: str, dataset_key: str
) -> bool:
    rows = conn.execute(
        """SELECT id,asset_ids_json FROM source_evaluation
           WHERE source=? AND dataset_key=?
           ORDER BY finished DESC,id DESC""",
        (source, dataset_key),
    ).fetchall()
    for row in rows:
        try:
            ids = json.loads(row["asset_ids_json"] or "[]")
        except (TypeError, ValueError, json.JSONDecodeError):
            ids = []
        if isinstance(ids, list) and asset_id in ids:
            return int(row["id"]) == int(evaluation_id)
    return False


def _dns_a_observation_for_finding(conn, *, asset_id: int, finding_row):
    """Return the one exact AAAA-record observation that defines a DNS_A_PRESENT identity."""
    try:
        obs_ids = json.loads(finding_row["obs_ids"] or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    if (
        not isinstance(obs_ids, list) or len(obs_ids) != 1
        or isinstance(obs_ids[0], bool) or not isinstance(obs_ids[0], int)
        or obs_ids[0] <= 0
    ):
        return None
    observation = conn.execute(
        """SELECT id,asset_id,source,key,value,last_confirmed
           FROM observation WHERE id=? AND asset_id=?""",
        (obs_ids[0], asset_id),
    ).fetchone()
    if observation is None or str(observation["source"] or "").lower() != "dns_a":
        return None
    try:
        address = ipaddress.ip_address(str(observation["key"]).strip())
        payload = json.loads(observation["value"])
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    if address.version != 4 or str(payload).strip() != str(address):
        return None
    expected_identity = finding_identity_key(
        asset_id, "DNS_A_PRESENT", {"rrtype": "A", "value": str(address)}
    )
    if finding_row["identity_key"] != expected_identity:
        return None
    return {**dict(observation), "address": str(address)}


def _normalise_positive_a_values(values: Any) -> list[str] | None:
    if not isinstance(values, (list, tuple)) or not values:
        return None
    addresses = []
    for value in values:
        try:
            address = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return None
        if address.version != 4:
            return None
        canonical = str(address)
        if canonical in addresses:
            return None
        addresses.append(canonical)
    return sorted(addresses)


def apply_dns_a_lifecycle_policy(conn, evaluation_id: int) -> dict[str, Any]:
    """Apply the first narrowly scoped authoritative DNS AAAA lifecycle policy.

    Only DNS_A_PRESENT facts backed by one exact, same-asset dns_A observation
    are eligible. NXDOMAIN/NODATA consensus resolves them. A later fresh,
    complete positive resolver consensus reopens the same identity. Historical
    DNS_NEW/DNS_CHANGE findings and every other rule family are never touched.
    This function never interprets TTL expiry, missing tasks or source failures
    as negative evidence.
    """
    if isinstance(evaluation_id, bool) or not isinstance(evaluation_id, int) or evaluation_id <= 0:
        raise ValueError("evaluation_id must be a positive integer")
    row = conn.execute(
        """SELECT e.*,r.status scan_status,r.org_id run_org_id,
                  t.status task_status,t.started task_started,t.finished task_finished
           FROM source_evaluation e
           JOIN scan_run r ON r.id=e.run_id
           LEFT JOIN scan_task t ON t.run_id=e.run_id AND t.source=e.source
           WHERE e.id=?""",
        (evaluation_id,),
    ).fetchone()
    empty = {
        "evaluation_id": evaluation_id,
        "resolved_finding_ids": [],
        "reopened_finding_ids": [],
        "skipped_findings": 0,
    }
    if row is None:
        return {**empty, "applied": False, "reason": "source evaluation does not exist"}
    source = str(row["source"] or "").strip().lower()
    dataset = str(row["dataset_key"] or "").strip()
    if source != "dns" or dataset != "domain_dns_A_rrset":
        return {**empty, "applied": False, "reason": "no lifecycle policy is registered for this source dataset"}
    if (
        row["status"] != "done" or row["scan_status"] != "done"
        or row["task_status"] != "done" or row["task_started"] is None
        or row["task_finished"] is None or row["started"] is None
        or row["finished"] is None or not bool(row["coverage_complete"])
        or not bool(row["absence_authoritative"])
    ):
        return {**empty, "applied": False, "reason": "source evaluation is not complete and authoritative"}
    if (
        abs(float(row["finished"]) - float(row["task_finished"])) > 0.001
        or abs(float(row["started"]) - float(row["task_started"])) > 0.001
    ):
        return {**empty, "applied": False, "reason": "source evaluation does not match the persisted task timestamps"}
    if (
        not _source_declares_authoritative_absence(conn, source)
        or dataset not in _source_authoritative_datasets(conn, source)
    ):
        return {**empty, "applied": False, "reason": "source registry does not authorize this dataset"}
    try:
        asset_ids = json.loads(row["asset_ids_json"] or "[]")
        details = json.loads(row["details_json"] or "{}")
    except (TypeError, ValueError, json.JSONDecodeError):
        return {**empty, "applied": False, "reason": "source evaluation scope/details are malformed"}
    if (
        not isinstance(asset_ids, list) or not asset_ids
        or any(isinstance(value, bool) or not isinstance(value, int) or value <= 0 for value in asset_ids)
        or len(set(asset_ids)) != len(asset_ids)
        or not isinstance(details, dict)
        or not isinstance(details.get("asset_results"), dict)
        or set(details["asset_results"]) != {str(value) for value in asset_ids}
    ):
        return {**empty, "applied": False, "reason": "source evaluation does not contain an exact per-asset result set"}

    summary = {**empty, "applied": True, "reason": "evaluation validated"}
    allowed_negative_proofs = _source_authoritative_negative_proofs(conn, source)
    started = float(row["task_started"] or row["started"] or 0)
    finished = float(row["finished"])
    for asset_id in sorted(asset_ids):
        asset = conn.execute(
            "SELECT id,org_id,kind FROM asset WHERE id=?",
            (asset_id,),
        ).fetchone()
        if (
            asset is None or int(asset["org_id"]) != int(row["org_id"])
            or str(asset["kind"] or "").lower() != "domain"
            or not _latest_evaluation_matches_asset(
                conn, evaluation_id=evaluation_id, asset_id=asset_id,
                source=source, dataset_key=dataset,
            )
        ):
            summary["skipped_findings"] += 1
            continue
        result = details["asset_results"].get(str(asset_id))
        if not isinstance(result, dict) or result.get("coverage_complete") is not True:
            summary["skipped_findings"] += 1
            continue
        try:
            resolver_count = int(result.get("resolver_count"))
        except (TypeError, ValueError):
            resolver_count = 0
        if (
            resolver_count < 2 or result.get("cache_hit") is not False
        ):
            summary["skipped_findings"] += 1
            continue
        outcome = str(result.get("outcome") or "").strip().lower()
        if outcome == "negative":
            proof = str(result.get("negative_proof") or "").strip()
            if proof not in allowed_negative_proofs:
                summary["skipped_findings"] += 1
                continue
            decision = evaluate_absence_authority(
                conn, asset_id=asset_id, source=source, dataset_key=dataset
            )
            if (
                not decision.get("authorized")
                or int(decision.get("evaluation_id") or 0) != evaluation_id
                or decision.get("negative_proof") != proof
            ):
                summary["skipped_findings"] += 1
                continue
            findings = conn.execute(
                """SELECT id,obs_ids,identity_key FROM finding
                   WHERE asset_id=? AND UPPER(kind)='DNS_A_PRESENT'
                     AND state IN ('open','baseline')
                     AND classification='fact'
                     AND proof_class='source_observation'
                     AND COALESCE(is_hypothesis,0)=0
                     AND resolution_source_evaluation_id IS NULL
                   ORDER BY id""",
                (asset_id,),
            ).fetchall()
            for finding in findings:
                evidence = _dns_a_observation_for_finding(
                    conn, asset_id=asset_id, finding_row=finding
                )
                # If an AAAA observation was refreshed during/after this negative
                # evaluation, a concurrent positive check supersedes closure.
                if (
                    evidence is None or evidence.get("last_confirmed") is None
                    or float(evidence["last_confirmed"]) >= started
                    or float(evidence["last_confirmed"]) > finished
                ):
                    summary["skipped_findings"] += 1
                    continue
                updated = conn.execute(
                    """UPDATE finding
                       SET state='resolved',resolution_source_evaluation_id=?,
                           resolution_proof=?
                       WHERE id=? AND state IN ('open','baseline')
                         AND resolution_source_evaluation_id IS NULL""",
                    (evaluation_id, proof, finding["id"]),
                )
                if updated.rowcount == 1:
                    summary["resolved_finding_ids"].append(int(finding["id"]))
        elif outcome == "positive":
            if str(result.get("positive_proof") or "").strip() != "resolver_consensus":
                summary["skipped_findings"] += 1
                continue
            values = _normalise_positive_a_values(result.get("values"))
            if values is None:
                summary["skipped_findings"] += 1
                continue
            for address in values:
                observation = conn.execute(
                    """SELECT id,last_confirmed FROM observation
                       WHERE asset_id=? AND source='dns_A' AND key=?
                       ORDER BY id DESC LIMIT 1""",
                    (asset_id, address),
                ).fetchone()
                if (
                    observation is None or observation["last_confirmed"] is None
                    or float(observation["last_confirmed"]) < started
                    or float(observation["last_confirmed"]) > finished + 1.0
                ):
                    continue
                identity_key = finding_identity_key(
                    asset_id, "DNS_A_PRESENT",
                    {"rrtype": "A", "value": address},
                )
                finding = conn.execute(
                    """SELECT id,obs_ids,identity_key,occurrence_count,
                              resolution_source_evaluation_id
                       FROM finding
                       WHERE asset_id=? AND UPPER(kind)='DNS_A_PRESENT'
                         AND identity_key=? AND state='resolved'
                         AND resolution_source_evaluation_id IS NOT NULL
                         AND classification='fact'
                         AND proof_class='source_observation'
                         AND COALESCE(is_hypothesis,0)=0
                       LIMIT 1""",
                    (asset_id, identity_key),
                ).fetchone()
                if finding is None:
                    continue
                previous_evaluation = conn.execute(
                    """SELECT e.source,e.dataset_key,e.status,e.coverage_complete,
                              e.absence_authoritative,e.details_json,r.status scan_status,
                              t.status task_status,t.started task_started,t.finished task_finished,
                              e.started,e.finished
                       FROM source_evaluation e
                       JOIN scan_run r ON r.id=e.run_id
                       LEFT JOIN scan_task t ON t.run_id=e.run_id AND t.source=e.source
                       WHERE e.id=?""",
                    (finding["resolution_source_evaluation_id"],),
                ).fetchone()
                if (
                    previous_evaluation is None
                    or previous_evaluation["source"] != "dns"
                    or previous_evaluation["dataset_key"] != "domain_dns_A_rrset"
                    or previous_evaluation["status"] != "done"
                    or previous_evaluation["scan_status"] != "done"
                    or previous_evaluation["task_status"] != "done"
                    or previous_evaluation["task_started"] is None
                    or previous_evaluation["task_finished"] is None
                    or previous_evaluation["started"] is None
                    or previous_evaluation["finished"] is None
                    or abs(
                        float(previous_evaluation["started"])
                        - float(previous_evaluation["task_started"])
                    ) > 0.001
                    or abs(
                        float(previous_evaluation["finished"])
                        - float(previous_evaluation["task_finished"])
                    ) > 0.001
                    or not bool(previous_evaluation["coverage_complete"])
                    or not bool(previous_evaluation["absence_authoritative"])
                ):
                    summary["skipped_findings"] += 1
                    continue
                try:
                    previous_details = json.loads(
                        previous_evaluation["details_json"] or "{}"
                    )
                except (TypeError, ValueError, json.JSONDecodeError):
                    previous_details = {}
                previous_result = (
                    previous_details.get("asset_results", {}).get(str(asset_id))
                    if isinstance(previous_details, dict)
                    and isinstance(previous_details.get("asset_results"), dict)
                    else None
                )
                if (
                    not isinstance(previous_result, dict)
                    or previous_result.get("coverage_complete") is not True
                    or previous_result.get("outcome") != "negative"
                    or previous_result.get("negative_proof")
                        not in allowed_negative_proofs
                ):
                    summary["skipped_findings"] += 1
                    continue
                previous_evidence = _dns_a_observation_for_finding(
                    conn, asset_id=asset_id, finding_row=finding
                )
                if (
                    previous_evidence is None
                    or int(previous_evidence["id"]) != int(observation["id"])
                ):
                    summary["skipped_findings"] += 1
                    continue
                occurrence = max(1, int(finding["occurrence_count"] or 1)) + 1
                updated = conn.execute(
                    """UPDATE finding
                       SET state='open',occurrence_count=?,last_seen=?,
                           resolution_source_evaluation_id=NULL,resolution_proof=NULL
                       WHERE id=? AND state='resolved'
                         AND resolution_source_evaluation_id IS NOT NULL""",
                    (occurrence, float(observation["last_confirmed"]), finding["id"]),
                )
                if updated.rowcount == 1:
                    summary["reopened_finding_ids"].append(int(finding["id"]))
        else:
            summary["skipped_findings"] += 1

    return summary


def _dns_aaaa_observation_for_finding(conn, *, asset_id: int, finding_row):
    """Return the one exact AAAA-record observation that defines a DNS_AAAA_PRESENT identity."""
    try:
        obs_ids = json.loads(finding_row["obs_ids"] or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    if (
        not isinstance(obs_ids, list) or len(obs_ids) != 1
        or isinstance(obs_ids[0], bool) or not isinstance(obs_ids[0], int)
        or obs_ids[0] <= 0
    ):
        return None
    observation = conn.execute(
        """SELECT id,asset_id,source,key,value,last_confirmed
           FROM observation WHERE id=? AND asset_id=?""",
        (obs_ids[0], asset_id),
    ).fetchone()
    if observation is None or str(observation["source"] or "").lower() != "dns_aaaa":
        return None
    try:
        address = ipaddress.ip_address(str(observation["key"]).strip())
        payload = json.loads(observation["value"])
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    if address.version != 6 or str(payload).strip() != str(address):
        return None
    expected_identity = finding_identity_key(
        asset_id, "DNS_AAAA_PRESENT", {"rrtype": "AAAA", "value": str(address)}
    )
    if finding_row["identity_key"] != expected_identity:
        return None
    return {**dict(observation), "address": str(address)}


def _normalise_positive_aaaa_values(values: Any) -> list[str] | None:
    if not isinstance(values, (list, tuple)) or not values:
        return None
    addresses = []
    for value in values:
        try:
            address = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return None
        if address.version != 6:
            return None
        canonical = str(address)
        if canonical in addresses:
            return None
        addresses.append(canonical)
    return sorted(addresses)


def apply_dns_aaaa_lifecycle_policy(conn, evaluation_id: int) -> dict[str, Any]:
    """Apply the first narrowly scoped authoritative DNS AAAA lifecycle policy.

    Only DNS_AAAA_PRESENT facts backed by one exact, same-asset dns_AAAA observation
    are eligible. NXDOMAIN/NODATA consensus resolves them. A later fresh,
    complete positive resolver consensus reopens the same identity. Historical
    DNS_NEW/DNS_CHANGE findings and every other rule family are never touched.
    This function never interprets TTL expiry, missing tasks or source failures
    as negative evidence.
    """
    if isinstance(evaluation_id, bool) or not isinstance(evaluation_id, int) or evaluation_id <= 0:
        raise ValueError("evaluation_id must be a positive integer")
    row = conn.execute(
        """SELECT e.*,r.status scan_status,r.org_id run_org_id,
                  t.status task_status,t.started task_started,t.finished task_finished
           FROM source_evaluation e
           JOIN scan_run r ON r.id=e.run_id
           LEFT JOIN scan_task t ON t.run_id=e.run_id AND t.source=e.source
           WHERE e.id=?""",
        (evaluation_id,),
    ).fetchone()
    empty = {
        "evaluation_id": evaluation_id,
        "resolved_finding_ids": [],
        "reopened_finding_ids": [],
        "skipped_findings": 0,
    }
    if row is None:
        return {**empty, "applied": False, "reason": "source evaluation does not exist"}
    source = str(row["source"] or "").strip().lower()
    dataset = str(row["dataset_key"] or "").strip()
    if source != "dns" or dataset != "domain_dns_AAAA_rrset":
        return {**empty, "applied": False, "reason": "no lifecycle policy is registered for this source dataset"}
    if (
        row["status"] != "done" or row["scan_status"] != "done"
        or row["task_status"] != "done" or row["task_started"] is None
        or row["task_finished"] is None or row["started"] is None
        or row["finished"] is None or not bool(row["coverage_complete"])
        or not bool(row["absence_authoritative"])
    ):
        return {**empty, "applied": False, "reason": "source evaluation is not complete and authoritative"}
    if (
        abs(float(row["finished"]) - float(row["task_finished"])) > 0.001
        or abs(float(row["started"]) - float(row["task_started"])) > 0.001
    ):
        return {**empty, "applied": False, "reason": "source evaluation does not match the persisted task timestamps"}
    if (
        not _source_declares_authoritative_absence(conn, source)
        or dataset not in _source_authoritative_datasets(conn, source)
    ):
        return {**empty, "applied": False, "reason": "source registry does not authorize this dataset"}
    try:
        asset_ids = json.loads(row["asset_ids_json"] or "[]")
        details = json.loads(row["details_json"] or "{}")
    except (TypeError, ValueError, json.JSONDecodeError):
        return {**empty, "applied": False, "reason": "source evaluation scope/details are malformed"}
    if (
        not isinstance(asset_ids, list) or not asset_ids
        or any(isinstance(value, bool) or not isinstance(value, int) or value <= 0 for value in asset_ids)
        or len(set(asset_ids)) != len(asset_ids)
        or not isinstance(details, dict)
        or not isinstance(details.get("asset_results"), dict)
        or set(details["asset_results"]) != {str(value) for value in asset_ids}
    ):
        return {**empty, "applied": False, "reason": "source evaluation does not contain an exact per-asset result set"}

    summary = {**empty, "applied": True, "reason": "evaluation validated"}
    allowed_negative_proofs = _source_authoritative_negative_proofs(conn, source)
    started = float(row["task_started"] or row["started"] or 0)
    finished = float(row["finished"])
    for asset_id in sorted(asset_ids):
        asset = conn.execute(
            "SELECT id,org_id,kind FROM asset WHERE id=?",
            (asset_id,),
        ).fetchone()
        if (
            asset is None or int(asset["org_id"]) != int(row["org_id"])
            or str(asset["kind"] or "").lower() != "domain"
            or not _latest_evaluation_matches_asset(
                conn, evaluation_id=evaluation_id, asset_id=asset_id,
                source=source, dataset_key=dataset,
            )
        ):
            summary["skipped_findings"] += 1
            continue
        result = details["asset_results"].get(str(asset_id))
        if not isinstance(result, dict) or result.get("coverage_complete") is not True:
            summary["skipped_findings"] += 1
            continue
        try:
            resolver_count = int(result.get("resolver_count"))
        except (TypeError, ValueError):
            resolver_count = 0
        if (
            resolver_count < 2 or result.get("cache_hit") is not False
        ):
            summary["skipped_findings"] += 1
            continue
        outcome = str(result.get("outcome") or "").strip().lower()
        if outcome == "negative":
            proof = str(result.get("negative_proof") or "").strip()
            if proof not in allowed_negative_proofs:
                summary["skipped_findings"] += 1
                continue
            decision = evaluate_absence_authority(
                conn, asset_id=asset_id, source=source, dataset_key=dataset
            )
            if (
                not decision.get("authorized")
                or int(decision.get("evaluation_id") or 0) != evaluation_id
                or decision.get("negative_proof") != proof
            ):
                summary["skipped_findings"] += 1
                continue
            findings = conn.execute(
                """SELECT id,obs_ids,identity_key FROM finding
                   WHERE asset_id=? AND UPPER(kind)='DNS_AAAA_PRESENT'
                     AND state IN ('open','baseline')
                     AND classification='fact'
                     AND proof_class='source_observation'
                     AND COALESCE(is_hypothesis,0)=0
                     AND resolution_source_evaluation_id IS NULL
                   ORDER BY id""",
                (asset_id,),
            ).fetchall()
            for finding in findings:
                evidence = _dns_aaaa_observation_for_finding(
                    conn, asset_id=asset_id, finding_row=finding
                )
                # If an AAAA observation was refreshed during/after this negative
                # evaluation, a concurrent positive check supersedes closure.
                if (
                    evidence is None or evidence.get("last_confirmed") is None
                    or float(evidence["last_confirmed"]) >= started
                    or float(evidence["last_confirmed"]) > finished
                ):
                    summary["skipped_findings"] += 1
                    continue
                updated = conn.execute(
                    """UPDATE finding
                       SET state='resolved',resolution_source_evaluation_id=?,
                           resolution_proof=?
                       WHERE id=? AND state IN ('open','baseline')
                         AND resolution_source_evaluation_id IS NULL""",
                    (evaluation_id, proof, finding["id"]),
                )
                if updated.rowcount == 1:
                    summary["resolved_finding_ids"].append(int(finding["id"]))
        elif outcome == "positive":
            if str(result.get("positive_proof") or "").strip() != "resolver_consensus":
                summary["skipped_findings"] += 1
                continue
            values = _normalise_positive_aaaa_values(result.get("values"))
            if values is None:
                summary["skipped_findings"] += 1
                continue
            for address in values:
                observation = conn.execute(
                    """SELECT id,last_confirmed FROM observation
                       WHERE asset_id=? AND source='dns_AAAA' AND key=?
                       ORDER BY id DESC LIMIT 1""",
                    (asset_id, address),
                ).fetchone()
                if (
                    observation is None or observation["last_confirmed"] is None
                    or float(observation["last_confirmed"]) < started
                    or float(observation["last_confirmed"]) > finished + 1.0
                ):
                    continue
                identity_key = finding_identity_key(
                    asset_id, "DNS_AAAA_PRESENT",
                    {"rrtype": "AAAA", "value": address},
                )
                finding = conn.execute(
                    """SELECT id,obs_ids,identity_key,occurrence_count,
                              resolution_source_evaluation_id
                       FROM finding
                       WHERE asset_id=? AND UPPER(kind)='DNS_AAAA_PRESENT'
                         AND identity_key=? AND state='resolved'
                         AND resolution_source_evaluation_id IS NOT NULL
                         AND classification='fact'
                         AND proof_class='source_observation'
                         AND COALESCE(is_hypothesis,0)=0
                       LIMIT 1""",
                    (asset_id, identity_key),
                ).fetchone()
                if finding is None:
                    continue
                previous_evaluation = conn.execute(
                    """SELECT e.source,e.dataset_key,e.status,e.coverage_complete,
                              e.absence_authoritative,e.details_json,r.status scan_status,
                              t.status task_status,t.started task_started,t.finished task_finished,
                              e.started,e.finished
                       FROM source_evaluation e
                       JOIN scan_run r ON r.id=e.run_id
                       LEFT JOIN scan_task t ON t.run_id=e.run_id AND t.source=e.source
                       WHERE e.id=?""",
                    (finding["resolution_source_evaluation_id"],),
                ).fetchone()
                if (
                    previous_evaluation is None
                    or previous_evaluation["source"] != "dns"
                    or previous_evaluation["dataset_key"] != "domain_dns_AAAA_rrset"
                    or previous_evaluation["status"] != "done"
                    or previous_evaluation["scan_status"] != "done"
                    or previous_evaluation["task_status"] != "done"
                    or previous_evaluation["task_started"] is None
                    or previous_evaluation["task_finished"] is None
                    or previous_evaluation["started"] is None
                    or previous_evaluation["finished"] is None
                    or abs(
                        float(previous_evaluation["started"])
                        - float(previous_evaluation["task_started"])
                    ) > 0.001
                    or abs(
                        float(previous_evaluation["finished"])
                        - float(previous_evaluation["task_finished"])
                    ) > 0.001
                    or not bool(previous_evaluation["coverage_complete"])
                    or not bool(previous_evaluation["absence_authoritative"])
                ):
                    summary["skipped_findings"] += 1
                    continue
                try:
                    previous_details = json.loads(
                        previous_evaluation["details_json"] or "{}"
                    )
                except (TypeError, ValueError, json.JSONDecodeError):
                    previous_details = {}
                previous_result = (
                    previous_details.get("asset_results", {}).get(str(asset_id))
                    if isinstance(previous_details, dict)
                    and isinstance(previous_details.get("asset_results"), dict)
                    else None
                )
                if (
                    not isinstance(previous_result, dict)
                    or previous_result.get("coverage_complete") is not True
                    or previous_result.get("outcome") != "negative"
                    or previous_result.get("negative_proof")
                        not in allowed_negative_proofs
                ):
                    summary["skipped_findings"] += 1
                    continue
                previous_evidence = _dns_aaaa_observation_for_finding(
                    conn, asset_id=asset_id, finding_row=finding
                )
                if (
                    previous_evidence is None
                    or int(previous_evidence["id"]) != int(observation["id"])
                ):
                    summary["skipped_findings"] += 1
                    continue
                occurrence = max(1, int(finding["occurrence_count"] or 1)) + 1
                updated = conn.execute(
                    """UPDATE finding
                       SET state='open',occurrence_count=?,last_seen=?,
                           resolution_source_evaluation_id=NULL,resolution_proof=NULL
                       WHERE id=? AND state='resolved'
                         AND resolution_source_evaluation_id IS NOT NULL""",
                    (occurrence, float(observation["last_confirmed"]), finding["id"]),
                )
                if updated.rowcount == 1:
                    summary["reopened_finding_ids"].append(int(finding["id"]))
        else:
            summary["skipped_findings"] += 1

    return summary

def source_result_authorizes_absence(conn, **kwargs) -> bool:
    """Boolean wrapper for policies that need only the conservative gate."""
    return bool(evaluate_absence_authority(conn, **kwargs)["authorized"])

def _email_policy_observation(
    conn, *, asset_id: int, policy_key: str, policy_present: bool,
    started: float, finished: float,
):
    """Return the latest exact same-asset SPF/DMARC observation in this run."""
    row = conn.execute(
        """SELECT id,asset_id,source,key,value,last_confirmed
           FROM observation
           WHERE asset_id=? AND source='email' AND key=?
           ORDER BY id DESC LIMIT 1""",
        (asset_id, policy_key),
    ).fetchone()
    if row is None or row["last_confirmed"] is None:
        return None
    observed_at = float(row["last_confirmed"])
    if observed_at < float(started) or observed_at > float(finished) + 1.0:
        return None
    try:
        value = json.loads(row["value"])
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    prefix = "v=spf1" if policy_key == "spf" else "v=dmarc1"
    if policy_present:
        if not isinstance(value, str) or not value.strip().lower().startswith(prefix):
            return None
    elif not isinstance(value, dict) or value.get("status") != "missing":
        return None
    return {**dict(row), "decoded_value": value}


def _email_policy_finding_matches_missing_observation(
    conn, *, finding_row, asset_id: int, policy_key: str,
) -> bool:
    """Require the finding to be the exact rule backed by a missing-policy observation."""
    expected_kind = "NO_SPF" if policy_key == "spf" else "NO_DMARC"
    if (
        str(finding_row["kind"] or "").upper() != expected_kind
        or finding_row["identity_key"] != finding_identity_key(asset_id, expected_kind)
    ):
        return False
    try:
        obs_ids = json.loads(finding_row["obs_ids"] or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    if (
        not isinstance(obs_ids, list) or len(obs_ids) != 1
        or isinstance(obs_ids[0], bool) or not isinstance(obs_ids[0], int)
        or obs_ids[0] <= 0
    ):
        return False
    row = conn.execute(
        """SELECT asset_id,source,key,value FROM observation
           WHERE id=? AND asset_id=?""",
        (obs_ids[0], asset_id),
    ).fetchone()
    if (
        row is None or row["source"] != "email"
        or row["key"] != policy_key
    ):
        return False
    try:
        value = json.loads(row["value"])
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    return isinstance(value, dict) and value.get("status") == "missing"


def _previous_email_policy_resolution_is_valid(
    conn, *, evaluation_id: int, asset_id: int, dataset_key: str,
    expected_proof: str,
) -> bool:
    """A finding may recur only after this exact dataset previously closed it."""
    row = conn.execute(
        """SELECT e.*,r.status scan_status,t.status task_status,
                  t.started task_started,t.finished task_finished
           FROM source_evaluation e
           JOIN scan_run r ON r.id=e.run_id
           LEFT JOIN scan_task t ON t.run_id=e.run_id AND t.source=e.source
           WHERE e.id=?""",
        (evaluation_id,),
    ).fetchone()
    if (
        row is None
        or row["source"] != "email_policy"
        or row["dataset_key"] != dataset_key
        or row["status"] != "done"
        or row["scan_status"] != "done"
        or row["task_status"] != "done"
        or row["task_started"] is None
        or row["task_finished"] is None
        or row["started"] is None
        or row["finished"] is None
        or not bool(row["coverage_complete"])
        or not bool(row["absence_authoritative"])
        or abs(float(row["started"]) - float(row["task_started"])) > 0.001
        or abs(float(row["finished"]) - float(row["task_finished"])) > 0.001
    ):
        return False
    if dataset_key not in _source_authoritative_datasets(conn, "email_policy"):
        return False
    if expected_proof not in _source_authoritative_negative_proofs(conn, "email_policy"):
        return False
    try:
        asset_ids = json.loads(row["asset_ids_json"] or "[]")
        details = json.loads(row["details_json"] or "{}")
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    if not isinstance(asset_ids, list) or asset_id not in asset_ids:
        return False
    result = (
        details.get("asset_results", {}).get(str(asset_id))
        if isinstance(details, dict) and isinstance(details.get("asset_results"), dict)
        else None
    )
    resolver_count = result.get("resolver_count") if isinstance(result, dict) else None
    return (
        isinstance(result, dict)
        and result.get("coverage_complete") is True
        and result.get("outcome") == "negative"
        and result.get("negative_proof") == expected_proof
        and isinstance(resolver_count, int)
        and not isinstance(resolver_count, bool)
        and resolver_count >= 2
        and result.get("cache_hit") is False
    )


def apply_email_policy_lifecycle_policy(conn, evaluation_id: int) -> dict[str, Any]:
    """Resolve/reopen only NO_SPF or NO_DMARC from their exact fresh TXT proof.

    This uses separate per-policy datasets. The aggregate email-policy run and
    bounded DKIM selector list never grant lifecycle authority. TTL expiry,
    timeouts, disagreement, partial tasks and missing source evaluations do not
    close a finding.
    """
    if isinstance(evaluation_id, bool) or not isinstance(evaluation_id, int) or evaluation_id <= 0:
        raise ValueError("evaluation_id must be a positive integer")
    row = conn.execute(
        """SELECT e.*,r.status scan_status,r.org_id run_org_id,
                  t.status task_status,t.started task_started,t.finished task_finished
           FROM source_evaluation e
           JOIN scan_run r ON r.id=e.run_id
           LEFT JOIN scan_task t ON t.run_id=e.run_id AND t.source=e.source
           WHERE e.id=?""",
        (evaluation_id,),
    ).fetchone()
    summary = {
        "evaluation_id": evaluation_id,
        "applied": False,
        "resolved_finding_ids": [],
        "reopened_finding_ids": [],
        "skipped_findings": 0,
    }
    if row is None:
        return {**summary, "reason": "source evaluation does not exist"}
    source = str(row["source"] or "").strip().lower()
    dataset_key = str(row["dataset_key"] or "").strip()
    policy_by_dataset = {
        "domain_email_spf": ("spf", "NO_SPF", "spf_policy_present_consensus"),
        "domain_email_dmarc": ("dmarc", "NO_DMARC", "dmarc_policy_present_consensus"),
    }
    if source != "email_policy" or dataset_key not in policy_by_dataset:
        return {**summary, "reason": "no lifecycle policy is registered for this source dataset"}
    policy_key, finding_kind, expected_proof = policy_by_dataset[dataset_key]
    if (
        row["status"] != "done" or row["scan_status"] != "done"
        or row["task_status"] != "done"
        or row["task_started"] is None or row["task_finished"] is None
        or row["started"] is None or row["finished"] is None
        or not bool(row["coverage_complete"])
        or not bool(row["absence_authoritative"])
        or abs(float(row["started"]) - float(row["task_started"])) > 0.001
        or abs(float(row["finished"]) - float(row["task_finished"])) > 0.001
    ):
        return {**summary, "reason": "email policy evaluation is not complete and authoritative"}
    if (
        dataset_key not in _source_authoritative_datasets(conn, source)
        or expected_proof not in _source_authoritative_negative_proofs(conn, source)
    ):
        return {**summary, "reason": "source registry does not authorize this policy dataset"}
    try:
        asset_ids = json.loads(row["asset_ids_json"] or "[]")
        details = json.loads(row["details_json"] or "{}")
    except (TypeError, ValueError, json.JSONDecodeError):
        return {**summary, "reason": "source evaluation scope/details are malformed"}
    if (
        not isinstance(asset_ids, list) or not asset_ids
        or any(isinstance(value, bool) or not isinstance(value, int) or value <= 0 for value in asset_ids)
        or len(set(asset_ids)) != len(asset_ids)
        or not isinstance(details, dict)
        or not isinstance(details.get("asset_results"), dict)
        or set(details["asset_results"]) != {str(value) for value in asset_ids}
    ):
        return {**summary, "reason": "source evaluation does not contain an exact per-asset result set"}

    started = float(row["task_started"])
    finished = float(row["task_finished"])
    proof_allowlist = _source_authoritative_negative_proofs(conn, source)
    summary["applied"] = True
    summary["reason"] = "per-policy resolver consensus validated"
    for asset_id in sorted(asset_ids):
        asset = conn.execute(
            "SELECT id,org_id,kind FROM asset WHERE id=?", (asset_id,)
        ).fetchone()
        if (
            asset is None
            or int(asset["org_id"]) != int(row["org_id"])
            or str(asset["kind"] or "").lower() != "domain"
            or not _latest_evaluation_matches_asset(
                conn, evaluation_id=evaluation_id, asset_id=asset_id,
                source=source, dataset_key=dataset_key,
            )
        ):
            summary["skipped_findings"] += 1
            continue
        result = details["asset_results"].get(str(asset_id))
        if (
            not isinstance(result, dict)
            or result.get("coverage_complete") is not True
            or result.get("outcome") not in {"positive", "negative"}
            or isinstance(result.get("resolver_count"), bool)
            or not isinstance(result.get("resolver_count"), int)
            or result.get("resolver_count") < 2
            or result.get("cache_hit") is not False
        ):
            summary["skipped_findings"] += 1
            continue
        outcome = result["outcome"]
        if outcome == "negative":
            if (
                result.get("policy_present") is not True
                or result.get("negative_proof") != expected_proof
                or expected_proof not in proof_allowlist
            ):
                summary["skipped_findings"] += 1
                continue
            decision = evaluate_absence_authority(
                conn, asset_id=asset_id, source=source, dataset_key=dataset_key
            )
            if (
                not decision.get("authorized")
                or int(decision.get("evaluation_id") or 0) != evaluation_id
                or decision.get("negative_proof") != expected_proof
            ):
                summary["skipped_findings"] += 1
                continue
            observation = _email_policy_observation(
                conn, asset_id=asset_id, policy_key=policy_key,
                policy_present=True, started=started, finished=finished,
            )
            if observation is None:
                summary["skipped_findings"] += 1
                continue
            findings = conn.execute(
                """SELECT id,kind,state,obs_ids,identity_key,classification,proof_class,
                          is_hypothesis,resolution_source_evaluation_id
                   FROM finding
                   WHERE asset_id=? AND UPPER(kind)=?
                     AND state IN ('open','baseline')
                     AND classification='warning'
                     AND proof_class='rule_derived_from_observation'
                     AND COALESCE(is_hypothesis,0)=0
                     AND resolution_source_evaluation_id IS NULL
                   ORDER BY id""",
                (asset_id, finding_kind),
            ).fetchall()
            for finding in findings:
                if not _email_policy_finding_matches_missing_observation(
                    conn, finding_row=finding, asset_id=asset_id,
                    policy_key=policy_key,
                ):
                    summary["skipped_findings"] += 1
                    continue
                updated = conn.execute(
                    """UPDATE finding
                       SET state='resolved',obs_ids=?,
                           resolution_source_evaluation_id=?,resolution_proof=?
                       WHERE id=? AND state IN ('open','baseline')
                         AND resolution_source_evaluation_id IS NULL""",
                    (
                        json.dumps([int(observation["id"])]),
                        evaluation_id, expected_proof, int(finding["id"]),
                    ),
                )
                if updated.rowcount == 1:
                    summary["resolved_finding_ids"].append(int(finding["id"]))
        else:
            if (
                result.get("policy_present") is not False
                or result.get("negative_proof") is not None
            ):
                summary["skipped_findings"] += 1
                continue
            observation = _email_policy_observation(
                conn, asset_id=asset_id, policy_key=policy_key,
                policy_present=False, started=started, finished=finished,
            )
            if observation is None:
                summary["skipped_findings"] += 1
                continue
            findings = conn.execute(
                """SELECT id,obs_ids,identity_key,occurrence_count,
                          resolution_source_evaluation_id,resolution_proof
                   FROM finding
                   WHERE asset_id=? AND UPPER(kind)=?
                     AND state='resolved'
                     AND resolution_source_evaluation_id IS NOT NULL
                     AND classification='warning'
                     AND proof_class='rule_derived_from_observation'
                     AND COALESCE(is_hypothesis,0)=0
                   ORDER BY id""",
                (asset_id, finding_kind),
            ).fetchall()
            for finding in findings:
                if finding["identity_key"] != finding_identity_key(asset_id, finding_kind):
                    summary["skipped_findings"] += 1
                    continue
                previous_id = finding["resolution_source_evaluation_id"]
                if finding["resolution_proof"] != expected_proof:
                    summary["skipped_findings"] += 1
                    continue
                if not _previous_email_policy_resolution_is_valid(
                    conn, evaluation_id=int(previous_id), asset_id=asset_id,
                    dataset_key=dataset_key, expected_proof=expected_proof,
                ):
                    summary["skipped_findings"] += 1
                    continue
                occurrence = max(1, int(finding["occurrence_count"] or 1)) + 1
                updated = conn.execute(
                    """UPDATE finding
                       SET state='open',obs_ids=?,occurrence_count=?,last_seen=?,
                           resolution_source_evaluation_id=NULL,resolution_proof=NULL
                       WHERE id=? AND state='resolved'
                         AND resolution_source_evaluation_id=?""",
                    (
                        json.dumps([int(observation["id"])]),
                        occurrence, float(observation["last_confirmed"]),
                        int(finding["id"]), int(previous_id),
                    ),
                )
                if updated.rowcount == 1:
                    summary["reopened_finding_ids"].append(int(finding["id"]))
    return summary
