import ast
import inspect
import json
import sqlite3
import time

import pytest

from aegis import db, jobs, runner, store
from aegis.source_evidence import (
    evaluate_absence_authority,
    record_source_evaluation,
    source_result_authorizes_absence,
)


def _fixture():
    connection = db.connect(":memory:")
    connection.execute("INSERT INTO organization(name) VALUES('source-evidence')")
    org_id = connection.execute(
        "SELECT id FROM organization WHERE name='source-evidence'"
    ).fetchone()["id"]
    first_asset, _ = store.upsert_asset(
        connection, org_id, "domain", "authoritative.example"
    )
    second_asset, _ = store.upsert_asset(
        connection, org_id, "domain", "different.example"
    )
    connection.execute(
        """INSERT INTO source_registry(name,meta_json)
           VALUES(
               'trusted_dns',
               '{"absence_authoritative":true,"absence_authoritative_datasets":["dns_A","dns_AAAA","dns_MX"],"negative_proof_classes":["nxdomain_consensus","nodata_consensus"]}'
           )"""
    )
    connection.execute(
        """INSERT INTO source_registry(name,meta_json)
           VALUES('ordinary_feed','{"absence_authoritative":false}')"""
    )
    connection.commit()
    return connection, org_id, first_asset, second_asset


def _run(
    connection, org_id, status="done", source="trusted_dns",
    source_status=None,
):
    now = time.time()
    task_status = source_status or status
    cursor = connection.execute(
        """INSERT INTO scan_run(
               org_id,mode,status,sources_json,created,started,finished
           ) VALUES(?,'passive',?,?, ?,?,?)""",
        (org_id, status, json.dumps([source]), now - 30, now - 30, now),
    )
    run_id = int(cursor.lastrowid)
    connection.execute(
        """INSERT INTO scan_task(run_id,source,status,started,finished)
           VALUES(?,?,?,?,?)""",
        (run_id, source, task_status, now - 30, now),
    )
    connection.commit()
    return run_id


def test_only_complete_authoritative_asset_scoped_result_can_support_absence():
    connection, org_id, first_asset, second_asset = _fixture()
    try:
        run_id = _run(connection, org_id, status="done")
        evaluation_id = record_source_evaluation(
            connection,
            run_id=run_id,
            source="trusted_dns",
            dataset_key="dns_A",
            asset_ids=[first_asset],
            status="done",
            coverage_complete=True,
            absence_authoritative=True,
            details={
                "asset_results": {
                    str(first_asset): {
                        "outcome": "negative",
                        "coverage_complete": True,
                        "negative_proof": "nxdomain_consensus",
                    }
                },
                "resolver_errors": [],
            },
        )
        run_detail = jobs.get_run(connection, run_id)
        assert len(run_detail["source_evaluations"]) == 1
        assert run_detail["source_evaluations"][0]["asset_ids"] == [first_asset]
        assert run_detail["source_evaluations"][0]["details"] == {
            "asset_results": {
                str(first_asset): {
                    "outcome": "negative",
                    "coverage_complete": True,
                    "negative_proof": "nxdomain_consensus",
                }
            },
            "resolver_errors": [],
        }
        assert run_detail["source_evaluations"][0]["absence_authoritative"] is True
        result = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_A",
        )
        assert result["authorized"] is True
        assert result["evaluation_id"] == evaluation_id
        assert result["run_id"] == run_id
        assert source_result_authorizes_absence(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_A",
        )

        wrong_asset = evaluate_absence_authority(
            connection,
            asset_id=second_asset,
            source="trusted_dns",
            dataset_key="dns_A",
        )
        wrong_dataset = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_AAAA",
        )
        assert wrong_asset["authorized"] is False
        assert wrong_dataset["authorized"] is False
    finally:
        connection.close()


def test_authority_does_not_follow_from_coverage_without_per_asset_negative_proof():
    connection, org_id, first_asset, second_asset = _fixture()
    try:
        run_id = _run(connection, org_id, status="done")
        with pytest.raises(ValueError, match="per-asset result details"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
                absence_authoritative=True,
            )
        with pytest.raises(ValueError, match="exactly the evaluated asset set"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset, second_asset],
                status="done",
                coverage_complete=True,
                absence_authoritative=True,
                details={
                    "asset_results": {
                        str(first_asset): {
                            "outcome": "negative",
                            "coverage_complete": True,
                            "negative_proof": "nxdomain_consensus",
                        }
                    }
                },
            )
        with pytest.raises(ValueError, match="negative_proof"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
                absence_authoritative=True,
                details={
                    "asset_results": {
                        str(first_asset): {
                            "outcome": "negative",
                            "coverage_complete": True,
                        }
                    }
                },
            )
    finally:
        connection.close()


def test_positive_or_incomplete_per_asset_result_never_authorizes_absence():
    connection, org_id, first_asset, _ = _fixture()
    try:
        positive_run = _run(connection, org_id, status="done")
        record_source_evaluation(
            connection,
            run_id=positive_run,
            source="trusted_dns",
            dataset_key="dns_A",
            asset_ids=[first_asset],
            status="done",
            coverage_complete=True,
            absence_authoritative=True,
            details={
                "asset_results": {
                    str(first_asset): {
                        "outcome": "positive",
                        "coverage_complete": True,
                    }
                }
            },
        )
        positive = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_A",
        )
        assert positive["authorized"] is False
        assert positive["reason"].startswith("source returned a positive result")

        later_run = _run(connection, org_id, status="done")
        record_source_evaluation(
            connection,
            run_id=later_run,
            source="trusted_dns",
            dataset_key="dns_A",
            asset_ids=[first_asset],
            status="done",
            coverage_complete=False,
            absence_authoritative=False,
            details={
                "asset_results": {
                    str(first_asset): {
                        "outcome": "negative",
                        "coverage_complete": False,
                        "negative_proof": "nxdomain_consensus",
                    }
                }
            },
        )
        incomplete = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_A",
        )
        assert incomplete["authorized"] is False
        assert incomplete["reason"] == "source did not certify complete coverage"
    finally:
        connection.close()


def test_negative_proof_must_be_declared_by_source_registry():
    connection, org_id, first_asset, _ = _fixture()
    try:
        run_id = _run(connection, org_id, status="done")
        with pytest.raises(ValueError, match="not declared by the source registry"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
                absence_authoritative=True,
                details={
                    "asset_results": {
                        str(first_asset): {
                            "outcome": "negative",
                            "coverage_complete": True,
                            "negative_proof": "empty_result_list",
                        }
                    }
                },
            )
    finally:
        connection.close()


def test_dns_a_runner_per_asset_negative_proof_flows_through_source_ledger():
    from aegis.sources import ensure_registry

    connection, org_id, first_asset, second_asset = _fixture()
    try:
        ensure_registry(connection)
        connection.execute(
            """UPDATE source_registry SET meta_json=?
               WHERE LOWER(name)='dns'""",
            (json.dumps({
                "fixture": "example.com",
                "absence_authoritative": True,
                "absence_authoritative_datasets": ["domain_dns_A_rrset"],
                "negative_proof_classes": [
                    "nxdomain_consensus", "nodata_consensus"
                ],
            }),),
        )
        run_id = _run(connection, org_id, status="done", source="dns")
        result = jobs._record_source_evaluations(
            connection,
            run_id,
            {"dns_A_authority": [first_asset]},
            {
                "domain_dns_A_rrset": {
                    str(first_asset): {
                        "coverage_complete": True,
                        "outcome": "negative",
                        "negative_proof": "nxdomain_consensus",
                        "resolver_count": 2,
                        "cache_hit": False,
                    }
                }
            },
        )
        assert len(result["recorded"]) == 1
        assert result["recorded"][0]["dataset_key"] == "domain_dns_A_rrset"
        assert result["recorded"][0]["coverage_complete"] is True
        assert result["recorded"][0]["absence_authoritative"] is True

        allowed = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="dns",
            dataset_key="domain_dns_A_rrset",
        )
        assert allowed["authorized"] is True
        assert allowed["negative_proof"] == "nxdomain_consensus"

        wrong_asset = evaluate_absence_authority(
            connection,
            asset_id=second_asset,
            source="dns",
            dataset_key="domain_dns_A_rrset",
        )
        wrong_dataset = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="dns",
            dataset_key="domain_dns_AAAA_rrset",
        )
        assert wrong_asset["authorized"] is False
        assert wrong_dataset["authorized"] is False
    finally:
        connection.close()


def test_dns_a_authority_requires_globally_done_scan_run():
    from aegis.sources import ensure_registry

    connection, org_id, first_asset, _ = _fixture()
    try:
        ensure_registry(connection)
        connection.execute(
            """UPDATE source_registry SET meta_json=?
               WHERE LOWER(name)='dns'""",
            (json.dumps({
                "fixture": "example.com",
                "absence_authoritative": True,
                "absence_authoritative_datasets": ["domain_dns_A_rrset"],
                "negative_proof_classes": [
                    "nxdomain_consensus", "nodata_consensus"
                ],
            }),),
        )
        run_id = _run(connection, org_id, status="partial", source="dns")
        result = jobs._record_source_evaluations(
            connection,
            run_id,
            {"dns_A_authority": [first_asset]},
            {"domain_dns_A_rrset": {
                str(first_asset): {
                    "coverage_complete": True,
                    "outcome": "negative",
                    "negative_proof": "nxdomain_consensus",
                    "cache_hit": False,
                }
            }},
        )
        assert len(result["recorded"]) == 1
        assert result["recorded"][0]["coverage_complete"] is False
        assert result["recorded"][0]["absence_authoritative"] is False
        authority = evaluate_absence_authority(
            connection, asset_id=first_asset, source="dns",
            dataset_key="domain_dns_A_rrset",
        )
        assert authority["authorized"] is False
        assert authority["scan_status"] == "partial"
    finally:
        connection.close()


def test_dns_a_authority_rejects_unexpected_asset_results_outside_exact_scope():
    from aegis.sources import ensure_registry

    connection, org_id, first_asset, second_asset = _fixture()
    try:
        ensure_registry(connection)
        connection.execute(
            """UPDATE source_registry SET meta_json=?
               WHERE LOWER(name)='dns'""",
            (json.dumps({
                "fixture": "example.com",
                "absence_authoritative": True,
                "absence_authoritative_datasets": ["domain_dns_A_rrset"],
                "negative_proof_classes": [
                    "nxdomain_consensus", "nodata_consensus"
                ],
            }),),
        )
        run_id = _run(connection, org_id, source="dns")
        result = jobs._record_source_evaluations(
            connection,
            run_id,
            {"dns_A_authority": [first_asset]},
            {"domain_dns_A_rrset": {
                str(first_asset): {
                    "coverage_complete": True,
                    "outcome": "negative",
                    "negative_proof": "nxdomain_consensus",
                },
                str(second_asset): {
                    "coverage_complete": True,
                    "outcome": "negative",
                    "negative_proof": "nxdomain_consensus",
                },
            }},
        )
        assert result["recorded"][0]["coverage_complete"] is False
        assert result["recorded"][0]["absence_authoritative"] is False
        decision = evaluate_absence_authority(
            connection, asset_id=first_asset, source="dns",
            dataset_key="domain_dns_A_rrset",
        )
        assert decision["authorized"] is False
    finally:
        connection.close()


def test_dns_a_jobs_ledger_rejects_positive_cached_and_incomplete_results():
    from aegis.sources import ensure_registry

    connection, org_id, first_asset, second_asset = _fixture()
    try:
        ensure_registry(connection)
        connection.execute(
            """UPDATE source_registry SET meta_json=?
               WHERE LOWER(name)='dns'""",
            (json.dumps({
                "fixture": "example.com",
                "absence_authoritative": True,
                "absence_authoritative_datasets": ["domain_dns_A_rrset"],
                "negative_proof_classes": [
                    "nxdomain_consensus", "nodata_consensus"
                ],
            }),),
        )
        positive_run = _run(connection, org_id, source="dns")
        positive = jobs._record_source_evaluations(
            connection, positive_run,
            {"dns_A_authority": [first_asset]},
            {"domain_dns_A_rrset": {
                str(first_asset): {
                    "coverage_complete": True, "outcome": "positive",
                    "positive_proof": "resolver_consensus", "cache_hit": False,
                }
            }},
        )
        assert positive["recorded"][0]["absence_authoritative"] is True
        positive_check = evaluate_absence_authority(
            connection, asset_id=first_asset, source="dns",
            dataset_key="domain_dns_A_rrset",
        )
        assert positive_check["authorized"] is False

        incomplete_run = _run(connection, org_id, source="dns")
        incomplete = jobs._record_source_evaluations(
            connection, incomplete_run,
            {"dns_A_authority": [second_asset]},
            {"domain_dns_A_rrset": {
                str(second_asset): {
                    "coverage_complete": False, "outcome": "unknown",
                    "reason": "resolver timeout", "cache_hit": False,
                }
            }},
        )
        assert incomplete["recorded"][0]["coverage_complete"] is False
        assert incomplete["recorded"][0]["absence_authoritative"] is False
        incomplete_check = evaluate_absence_authority(
            connection, asset_id=second_asset, source="dns",
            dataset_key="domain_dns_A_rrset",
        )
        assert incomplete_check["authorized"] is False

        cached_run = _run(connection, org_id, source="dns")
        cached = jobs._record_source_evaluations(
            connection, cached_run,
            {"dns_A_authority": [second_asset]},
            {"domain_dns_A_rrset": {
                str(second_asset): {
                    "coverage_complete": False, "outcome": "unknown",
                    "reason": "cached negative DNS data is not a fresh absence proof",
                    "cache_hit": True,
                }
            }},
        )
        assert cached["recorded"][0]["absence_authoritative"] is False
        cached_check = evaluate_absence_authority(
            connection, asset_id=second_asset, source="dns",
            dataset_key="domain_dns_A_rrset",
        )
        assert cached_check["authorized"] is False
    finally:
        connection.close()


def test_authority_requires_explicit_source_registry_opt_in():
    connection, org_id, first_asset, _ = _fixture()
    try:
        run_id = _run(
            connection, org_id, status="done", source="ordinary_feed"
        )
        with pytest.raises(ValueError, match="was not selected"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
            )
        with pytest.raises(ValueError, match="does not declare authoritative absence"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="ordinary_feed",
                dataset_key="feed-vulnerability",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
                absence_authoritative=True,
            )
        evaluation_id = record_source_evaluation(
            connection,
            run_id=run_id,
            source="ordinary_feed",
            dataset_key="feed-vulnerability",
            asset_ids=[first_asset],
            status="done",
            coverage_complete=True,
            absence_authoritative=False,
        )
        result = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="ordinary_feed",
            dataset_key="feed-vulnerability",
        )
        assert result["evaluation_id"] == evaluation_id
        assert result["authorized"] is False
        assert result["reason"] == "source result is not marked authoritative"
    finally:
        connection.close()


def test_partial_or_failed_source_and_partial_scan_never_authorize_absence():
    connection, org_id, first_asset, _ = _fixture()
    try:
        partial_run = _run(connection, org_id, status="done", source_status="partial")
        record_source_evaluation(
            connection,
            run_id=partial_run,
            source="trusted_dns",
            dataset_key="dns_A",
            asset_ids=[first_asset],
            status="partial",
            coverage_complete=False,
            absence_authoritative=False,
            details={"errors": ["resolver timeout"]},
        )
        partial_result = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_A",
        )
        assert partial_result["authorized"] is False
        assert partial_result["reason"] == "source evaluation did not finish successfully"

        failed_run = _run(connection, org_id, status="partial", source_status="done")
        with pytest.raises(ValueError, match="globally completed scan run"):
            record_source_evaluation(
                connection,
                run_id=failed_run,
                source="trusted_dns",
                dataset_key="dns_AAAA",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
                absence_authoritative=True,
            )
        record_source_evaluation(
            connection,
            run_id=failed_run,
            source="trusted_dns",
            dataset_key="dns_AAAA",
            asset_ids=[first_asset],
            status="done",
            coverage_complete=True,
            absence_authoritative=False,
        )
        global_partial = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_AAAA",
        )
        assert global_partial["authorized"] is False
        assert global_partial["reason"] == "scan run is not globally complete"
    finally:
        connection.close()


def test_newer_incomplete_result_supersedes_older_authoritative_result():
    connection, org_id, first_asset, _ = _fixture()
    try:
        successful_run = _run(connection, org_id, status="done")
        record_source_evaluation(
            connection,
            run_id=successful_run,
            source="trusted_dns",
            dataset_key="dns_MX",
            asset_ids=[first_asset],
            status="done",
            coverage_complete=True,
            absence_authoritative=True,
            details={
                "asset_results": {
                    str(first_asset): {
                        "outcome": "negative",
                        "coverage_complete": True,
                        "negative_proof": "nodata_consensus",
                    }
                }
            },
        )
        assert source_result_authorizes_absence(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_MX",
        )

        later_run = _run(connection, org_id, status="done", source_status="failed")
        record_source_evaluation(
            connection,
            run_id=later_run,
            source="trusted_dns",
            dataset_key="dns_MX",
            asset_ids=[first_asset],
            status="failed",
            coverage_complete=False,
            absence_authoritative=False,
            details={"error": "timeout"},
        )
        result = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="trusted_dns",
            dataset_key="dns_MX",
        )
        assert result["authorized"] is False
        assert result["run_id"] == later_run
        assert result["reason"] == "source evaluation did not finish successfully"
    finally:
        connection.close()



def test_evaluation_must_match_persisted_task_status_and_timestamps():
    connection, org_id, first_asset, _ = _fixture()
    try:
        run_id = _run(connection, org_id, status="done")
        with pytest.raises(ValueError, match="match the persisted scan_task status"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="partial",
                coverage_complete=False,
            )

        task = connection.execute(
            "SELECT started,finished FROM scan_task WHERE run_id=? AND source='trusted_dns'",
            (run_id,),
        ).fetchone()
        with pytest.raises(ValueError, match="start time must match"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
                started=float(task["started"]) + 10,
            )
        with pytest.raises(ValueError, match="finish time must match"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
                finished=float(task["finished"]) - 10,
            )
        connection.execute(
            "UPDATE scan_task SET finished=NULL WHERE run_id=? AND source='trusted_dns'",
            (run_id,),
        )
        with pytest.raises(ValueError, match="terminal timestamp"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="done",
                coverage_complete=True,
            )
    finally:
        connection.close()


def test_source_evaluation_scope_and_audit_are_append_only():
    connection, org_id, first_asset, second_asset = _fixture()
    try:
        run_id = _run(connection, org_id, status="done")
        with pytest.raises(ValueError, match="unique"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset, first_asset],
                status="done",
                coverage_complete=True,
            )
        with pytest.raises(ValueError, match="belong"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset, 999999],
                status="done",
                coverage_complete=True,
            )
        record_source_evaluation(
            connection,
            run_id=run_id,
            source="trusted_dns",
            dataset_key="dns_A",
            asset_ids=[first_asset, second_asset],
            status="done",
            coverage_complete=True,
        )
        row = connection.execute(
            "SELECT id FROM source_evaluation WHERE run_id=?",
            (run_id,),
        ).fetchone()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE source_evaluation SET status='failed' WHERE id=?",
                (row["id"],),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM source_evaluation WHERE id=?",
                (row["id"],),
            )
    finally:
        connection.close()



def test_scan_orchestration_records_dns_and_ct_as_execution_only():
    connection, org_id, first_asset, _ = _fixture()
    try:
        now = time.time()
        cursor = connection.execute(
            """INSERT INTO scan_run(
                   org_id,mode,status,sources_json,created,started
               ) VALUES(?,'passive','running',?,?,?)""",
            (org_id, json.dumps(["dns", "crt.sh"]), now - 20, now - 10),
        )
        run_id = int(cursor.lastrowid)
        for source in ("dns", "crt.sh"):
            connection.execute(
                """INSERT INTO scan_task(run_id,source,status,started,finished)
                   VALUES(?,?,'done',?,?)""",
                (run_id, source, now - 10, now),
            )
        connection.commit()

        result = jobs._record_source_evaluations(
            connection,
            run_id,
            {
                "dns": [first_asset],
                "crt.sh": [first_asset],
            },
        )
        assert result["errors"] == []
        assert {item["source"] for item in result["recorded"]} == {
            "dns", "crt.sh"
        }
        assert {
            item["dataset_key"] for item in result["recorded"]
        } == {"domain_dns_records", "ct_certificate_names"}

        rows = connection.execute(
            """SELECT source,dataset_key,asset_ids_json,status,
                      coverage_complete,absence_authoritative,details_json
               FROM source_evaluation WHERE run_id=? ORDER BY source""",
            (run_id,),
        ).fetchall()
        assert len(rows) == 2
        for row in rows:
            assert json.loads(row["asset_ids_json"]) == [first_asset]
            assert row["status"] == "done"
            assert row["coverage_complete"] == 0
            assert row["absence_authoritative"] == 0
            details = json.loads(row["details_json"])
            assert details["evaluation_mode"] == "execution_only"
            assert details["coverage_certified"] is False
            assert details["absence_authority"] is False
    finally:
        connection.close()


def test_source_evaluation_rejects_invalid_scope_and_nonterminal_status():
    connection, org_id, first_asset, _ = _fixture()
    try:
        run_id = _run(connection, org_id, status="done")
        with pytest.raises(ValueError, match="positive integers"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[True],
                status="done",
            )
        with pytest.raises(ValueError, match="terminal"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="running",
            )
        with pytest.raises(ValueError, match="only a done source result"):
            record_source_evaluation(
                connection,
                run_id=run_id,
                source="trusted_dns",
                dataset_key="dns_A",
                asset_ids=[first_asset],
                status="partial",
                coverage_complete=True,
            )
    finally:
        connection.close()


def test_runner_dns_execution_is_recorded_without_claiming_completeness_or_authority():
    connection, org_id, first_asset, second_asset = _fixture()
    try:
        run_id = _run(connection, org_id, status="done", source="dns")
        result = jobs._record_source_evaluations(
            connection, run_id, {"dns": [first_asset]}
        )
        assert len(result["recorded"]) == 1
        assert result["errors"] == []
        entry = result["recorded"][0]
        assert entry["source"] == "dns"
        assert entry["dataset_key"] == "domain_dns_records"
        assert entry["asset_count"] == 1

        row = connection.execute(
            """SELECT asset_ids_json,status,coverage_complete,absence_authoritative,
                      details_json
               FROM source_evaluation WHERE id=?""",
            (entry["id"],),
        ).fetchone()
        assert json.loads(row["asset_ids_json"]) == [first_asset]
        assert row["status"] == "done"
        assert row["coverage_complete"] == 0
        assert row["absence_authoritative"] == 0
        details = json.loads(row["details_json"])
        assert details["evaluation_mode"] == "execution_only"
        assert details["coverage_certified"] is False

        decision = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="dns",
            dataset_key="domain_dns_records",
        )
        assert decision["authorized"] is False
        assert decision["reason"] == "source did not certify complete coverage"
        wrong_asset = evaluate_absence_authority(
            connection,
            asset_id=second_asset,
            source="dns",
            dataset_key="domain_dns_records",
        )
        assert wrong_asset["authorized"] is False
        assert wrong_asset["evaluation_id"] is None
    finally:
        connection.close()


def test_partial_runner_source_execution_is_recorded_as_partial_and_non_authoritative():
    connection, org_id, first_asset, _ = _fixture()
    try:
        run_id = _run(
            connection, org_id, status="partial",
            source="crt.sh", source_status="partial",
        )
        result = jobs._record_source_evaluations(
            connection, run_id, {"crt.sh": [first_asset]}
        )
        assert len(result["recorded"]) == 1
        row = connection.execute(
            "SELECT status,coverage_complete,absence_authoritative "
            "FROM source_evaluation WHERE id=?",
            (result["recorded"][0]["id"],),
        ).fetchone()
        assert row["status"] == "partial"
        assert row["coverage_complete"] == 0
        assert row["absence_authoritative"] == 0
    finally:
        connection.close()


def test_runner_source_evaluation_is_not_created_without_an_exact_asset_scope():
    connection, org_id, first_asset, _ = _fixture()
    try:
        run_id = _run(connection, org_id, status="done", source="dns")
        result = jobs._record_source_evaluations(connection, run_id, {})
        assert result == {"recorded": [], "errors": []}
        assert connection.execute(
            "SELECT COUNT(*) FROM source_evaluation WHERE run_id=?",
            (run_id,),
        ).fetchone()[0] == 0
    finally:
        connection.close()


def test_local_ip_enrichment_evaluation_uses_exact_asset_scope_and_no_authority():
    connection, org_id, first_asset, second_asset = _fixture()
    try:
        run_id = _run(
            connection, org_id, status="done", source="local_ip2asn"
        )
        result = jobs._record_source_evaluations(
            connection, run_id, {"local_ip2asn": [first_asset]}
        )
        assert len(result["recorded"]) == 1
        row = connection.execute(
            """SELECT source,dataset_key,asset_ids_json,status,
                      coverage_complete,absence_authoritative
               FROM source_evaluation WHERE id=?""",
            (result["recorded"][0]["id"],),
        ).fetchone()
        assert row["source"] == "local_ip2asn"
        assert row["dataset_key"] == "ip_asn_metadata"
        assert json.loads(row["asset_ids_json"]) == [first_asset]
        assert row["status"] == "done"
        assert row["coverage_complete"] == 0
        assert row["absence_authoritative"] == 0

        decision = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="local_ip2asn",
            dataset_key="ip_asn_metadata",
        )
        assert decision["authorized"] is False
        assert decision["evaluation_id"] == result["recorded"][0]["id"]
        wrong_asset = evaluate_absence_authority(
            connection,
            asset_id=second_asset,
            source="local_ip2asn",
            dataset_key="ip_asn_metadata",
        )
        assert wrong_asset["evaluation_id"] is None
    finally:
        connection.close()


def test_dns_ptr_and_network_scan_use_distinct_exact_evaluation_datasets():
    connection, org_id, first_asset, second_asset = _fixture()
    try:
        dns_run = _run(connection, org_id, status="done", source="dns")
        dns_result = jobs._record_source_evaluations(
            connection, dns_run, {"dns_ptr": [first_asset]}
        )
        assert len(dns_result["recorded"]) == 1
        dns_entry = connection.execute(
            "SELECT source,dataset_key,asset_ids_json,coverage_complete,absence_authoritative "
            "FROM source_evaluation WHERE id=?",
            (dns_result["recorded"][0]["id"],),
        ).fetchone()
        assert dns_entry["source"] == "dns"
        assert dns_entry["dataset_key"] == "ip_reverse_dns_records"
        assert json.loads(dns_entry["asset_ids_json"]) == [first_asset]
        assert dns_entry["coverage_complete"] == 0
        assert dns_entry["absence_authoritative"] == 0

        scan_run = _run(
            connection, org_id, status="done", source="network_scan"
        )
        scan_result = jobs._record_source_evaluations(
            connection, scan_run, {"network_scan_ip": [second_asset]}
        )
        assert len(scan_result["recorded"]) == 1
        scan_entry = connection.execute(
            "SELECT source,dataset_key,asset_ids_json,coverage_complete,absence_authoritative "
            "FROM source_evaluation WHERE id=?",
            (scan_result["recorded"][0]["id"],),
        ).fetchone()
        assert scan_entry["source"] == "network_scan"
        assert scan_entry["dataset_key"] == "ip_network_scan"
        assert json.loads(scan_entry["asset_ids_json"]) == [second_asset]
        assert scan_entry["coverage_complete"] == 0
        assert scan_entry["absence_authoritative"] == 0
    finally:
        connection.close()


def test_active_domain_datasets_keep_source_task_identity_and_separate_keys():
    connection, org_id, first_asset, _ = _fixture()
    try:
        source_names = ["network_scan", "http_tls", "crawler", "dns_brute"]
        now = time.time()
        run_id = int(connection.execute(
            """INSERT INTO scan_run(
                   org_id,mode,status,sources_json,created,started,finished
               ) VALUES(?,'active','done',?,?,?,?)""",
            (org_id, json.dumps(source_names), now - 30, now - 30, now),
        ).lastrowid)
        for source_name in source_names:
            connection.execute(
                """INSERT INTO scan_task(run_id,source,status,started,finished)
                   VALUES(?,?,'done',?,?)""",
                (run_id, source_name, now - 30, now),
            )
        connection.commit()

        result = jobs._record_source_evaluations(
            connection,
            run_id,
            {
                "network_scan_domain": [first_asset],
                "http_tls": [first_asset],
                "crawler": [first_asset],
                "dns_brute": [first_asset],
            },
        )
        assert result["errors"] == []
        assert len(result["recorded"]) == 4
        rows = connection.execute(
            """SELECT source,dataset_key,asset_ids_json,status,
                      coverage_complete,absence_authoritative
               FROM source_evaluation WHERE run_id=? ORDER BY dataset_key""",
            (run_id,),
        ).fetchall()
        actual = {
            (row["source"], row["dataset_key"], tuple(json.loads(row["asset_ids_json"])))
            for row in rows
        }
        assert actual == {
            ("network_scan", "domain_network_scan", (first_asset,)),
            ("http_tls", "domain_http_tls", (first_asset,)),
            ("crawler", "domain_crawl_metadata", (first_asset,)),
            ("dns_brute", "domain_subdomain_brute", (first_asset,)),
        }
        assert all(row["status"] == "done" for row in rows)
        assert all(row["coverage_complete"] == 0 for row in rows)
        assert all(row["absence_authoritative"] == 0 for row in rows)
    finally:
        connection.close()


def test_public_feed_correlation_evaluation_is_exact_scoped_and_non_authoritative():
    connection, org_id, first_asset, second_asset = _fixture()
    try:
        run_id = _run(
            connection, org_id, status="done", source="public_feeds"
        )
        result = jobs._record_source_evaluations(
            connection, run_id, {"public_feeds": [first_asset]}
        )
        assert len(result["recorded"]) == 1
        row = connection.execute(
            """SELECT source,dataset_key,asset_ids_json,status,
                      coverage_complete,absence_authoritative
               FROM source_evaluation WHERE id=?""",
            (result["recorded"][0]["id"],),
        ).fetchone()
        assert row["source"] == "public_feeds"
        assert row["dataset_key"] == "ip_public_feed_correlation"
        assert json.loads(row["asset_ids_json"]) == [first_asset]
        assert row["status"] == "done"
        assert row["coverage_complete"] == 0
        assert row["absence_authoritative"] == 0

        decision = evaluate_absence_authority(
            connection,
            asset_id=first_asset,
            source="public_feeds",
            dataset_key="ip_public_feed_correlation",
        )
        assert decision["authorized"] is False
        assert decision["evaluation_id"] == result["recorded"][0]["id"]
        assert evaluate_absence_authority(
            connection,
            asset_id=second_asset,
            source="public_feeds",
            dataset_key="ip_public_feed_correlation",
        )["evaluation_id"] is None
    finally:
        connection.close()


def test_nvd_cve_and_osv_evaluations_have_distinct_exact_asset_datasets():
    connection, org_id, cpe_asset, cve_asset = _fixture()
    try:
        now = time.time()
        package_asset = int(connection.execute(
            "INSERT INTO asset(org_id,kind,value,scope,first_seen,last_seen) "
            "VALUES(?,'package','pkg:pypi/example@1.0.0','CANDIDATE',?,?)",
            (org_id, now, now),
        ).lastrowid)
        selected = ["nvd", "vuln_intel", "osv_packages"]
        run_id = int(connection.execute(
            """INSERT INTO scan_run(
                   org_id,mode,status,sources_json,created,started,finished
               ) VALUES(?,'passive','done',?,?,?,?)""",
            (org_id, json.dumps(selected), now - 30, now - 30, now),
        ).lastrowid)
        for source_name in selected:
            connection.execute(
                """INSERT INTO scan_task(run_id,source,status,started,finished)
                   VALUES(?,?,'done',?,?)""",
                (run_id, source_name, now - 30, now),
            )
        connection.commit()

        result = jobs._record_source_evaluations(
            connection,
            run_id,
            {
                "nvd": [cpe_asset],
                "vuln_intel": [cve_asset],
                "osv_packages": [package_asset],
            },
        )
        assert result["errors"] == []
        assert len(result["recorded"]) == 3
        rows = connection.execute(
            """SELECT source,dataset_key,asset_ids_json,status,
                      coverage_complete,absence_authoritative
               FROM source_evaluation WHERE run_id=? ORDER BY source""",
            (run_id,),
        ).fetchall()
        actual = {
            (row["source"], row["dataset_key"], tuple(json.loads(row["asset_ids_json"])))
            for row in rows
        }
        assert actual == {
            ("nvd", "cpe_nvd_vulnerability_lookup", (cpe_asset,)),
            ("vuln_intel", "cve_enrichment_lookup", (cve_asset,)),
            ("osv_packages", "package_osv_vulnerability_lookup", (package_asset,)),
        }
        assert all(row["status"] == "done" for row in rows)
        assert all(row["coverage_complete"] == 0 for row in rows)
        assert all(row["absence_authoritative"] == 0 for row in rows)
    finally:
        connection.close()


def test_email_policy_is_recorded_as_execution_only_exact_domain_dataset():
    connection, org_id, first_asset, second_asset = _fixture()
    try:
        run_id = _run(
            connection, org_id, status="done", source="email_policy"
        )
        result = jobs._record_source_evaluations(
            connection,
            run_id,
            {"email_policy": [first_asset]},
            {
                "domain_email_policy": {
                    str(first_asset): {
                        "spf": {
                            "coverage_complete": True,
                            "outcome": "negative",
                            "policy_present": True,
                            "negative_proof": "spf_policy_present_consensus",
                        },
                        "dmarc": {
                            "coverage_complete": False,
                            "outcome": "unknown",
                            "policy_present": None,
                            "negative_proof": None,
                        },
                    }
                }
            },
        )
        assert result["errors"] == []
        assert len(result["recorded"]) == 1
        recorded = result["recorded"][0]
        assert recorded["source"] == "email_policy"
        assert recorded["dataset_key"] == "domain_email_policy"
        row = connection.execute(
            """SELECT source,dataset_key,asset_ids_json,status,
                      coverage_complete,absence_authoritative,details_json
               FROM source_evaluation WHERE id=?""",
            (recorded["id"],),
        ).fetchone()
        assert row["source"] == "email_policy"
        assert row["dataset_key"] == "domain_email_policy"
        assert json.loads(row["asset_ids_json"]) == [first_asset]
        assert second_asset not in json.loads(row["asset_ids_json"])
        assert row["status"] == "done"
        assert row["coverage_complete"] == 0
        assert row["absence_authoritative"] == 0
        details = json.loads(row["details_json"])
        assert details["scope_key"] == "email_policy"
        assert details["evaluation_mode"] == "per_asset_policy_resolver_consensus"
        assert details["absence_authority"] is False
        assert details["coverage_certified"] is False
        assert details["policy_results"] == {
            str(first_asset): {
                "spf": {
                    "coverage_complete": True,
                    "outcome": "negative",
                    "policy_present": True,
                    "negative_proof": "spf_policy_present_consensus",
                },
                "dmarc": {
                    "coverage_complete": False,
                    "outcome": "unknown",
                    "policy_present": None,
                    "negative_proof": None,
                },
            }
        }
    finally:
        connection.close()



def test_every_runner_source_scope_has_a_registered_ledger_dataset():
    tree = ast.parse(inspect.getsource(runner))
    runner_scopes = set()

    def add_literal(value):
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            runner_scopes.add(value.value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "record_source_scope"
                and node.args
            ):
                add_literal(node.args[0])
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "setdefault"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "source_asset_ids"
                and node.args
            ):
                add_literal(node.args[0])
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.value, ast.Name)
                    and target.value.id == "source_asset_ids"
                ):
                    add_literal(target.slice)
        if isinstance(node, ast.AnnAssign):
            target = node.target
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Name)
                and target.value.id == "source_asset_ids"
            ):
                add_literal(target.slice)

    assert runner_scopes, "runner source-scope inventory must not be empty"
    missing = runner_scopes - set(jobs._SOURCE_EVALUATION_DATASETS)
    assert not missing, (
        "Runner emits source scopes without an exact source-evaluation dataset: "
        f"{sorted(missing)}"
    )

def test_sslbl_and_service_probe_have_separate_scoped_ledger_datasets():
    connection, org_id, domain_asset, _ = _fixture()
    try:
        service_asset, _ = store.upsert_asset(
            connection, org_id, "service", "tcp://192.0.2.10:443"
        )
        certificate_asset, _ = store.upsert_asset(
            connection, org_id, "certificate", "a" * 64
        )
        connection.commit()
        sslbl_run = _run(
            connection, org_id, status="done", source="sslbl_cert"
        )
        sslbl_result = jobs._record_source_evaluations(
            connection, sslbl_run, {"sslbl_cert": [domain_asset]}
        )
        assert len(sslbl_result["recorded"]) == 1
        sslbl_row = connection.execute(
            "SELECT source,dataset_key,asset_ids_json,coverage_complete,absence_authoritative "
            "FROM source_evaluation WHERE id=?",
            (sslbl_result["recorded"][0]["id"],),
        ).fetchone()
        assert sslbl_row["source"] == "sslbl_cert"
        assert sslbl_row["dataset_key"] == "domain_sslbl_certificate_correlation"
        assert json.loads(sslbl_row["asset_ids_json"]) == [domain_asset]
        assert sslbl_row["coverage_complete"] == 0
        assert sslbl_row["absence_authoritative"] == 0

        service_run = _run(
            connection, org_id, status="done", source="service_probe"
        )
        service_result = jobs._record_source_evaluations(
            connection,
            service_run,
            {
                "service_probe_endpoint": [service_asset],
                "service_probe_certificate": [certificate_asset],
            },
        )
        assert len(service_result["recorded"]) == 2
        service_rows = connection.execute(
            "SELECT source,dataset_key,asset_ids_json,coverage_complete,absence_authoritative "
            "FROM source_evaluation WHERE run_id=? ORDER BY dataset_key",
            (service_run,),
        ).fetchall()
        assert {
            (row["source"], row["dataset_key"], tuple(json.loads(row["asset_ids_json"])))
            for row in service_rows
        } == {
            ("service_probe", "service_endpoint_tls_probe", (service_asset,)),
            ("service_probe", "certificate_endpoint_tls_validation", (certificate_asset,)),
        }
        assert all(row["coverage_complete"] == 0 for row in service_rows)
        assert all(row["absence_authoritative"] == 0 for row in service_rows)
    finally:
        connection.close()
