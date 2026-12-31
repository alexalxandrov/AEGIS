"""Persistent SQLite storage and additive, data-preserving migrations for AEGIS."""
from __future__ import annotations

import hashlib
import math
import json
import logging
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

log = logging.getLogger("aegis.db")

from . import config
from .finding_identity import DEFAULT_RULE_VERSION, finding_identity_key
from .finding_rules import resolve_classification

SCHEMA_VERSION = 13

SCHEMA = """
CREATE TABLE IF NOT EXISTS organization (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
    created REAL NOT NULL DEFAULT (CAST(strftime('%s','now') AS REAL))
);
CREATE TABLE IF NOT EXISTS seed (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, kind TEXT NOT NULL,
    value TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, created REAL,
    UNIQUE(org_id, kind, value)
);
CREATE TABLE IF NOT EXISTS asset (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER, kind TEXT NOT NULL,
    value TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'CANDIDATE',
    existence_conf REAL NOT NULL DEFAULT 0, attribution_conf REAL NOT NULL DEFAULT 0,
    first_seen REAL, last_seen REAL, is_alive INTEGER NOT NULL DEFAULT 1,
    verified_by TEXT, verified_at REAL, verified_method TEXT,
    UNIQUE(org_id, kind, value)
);
CREATE TABLE IF NOT EXISTS observation (
    id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER NOT NULL,
    source TEXT NOT NULL, source_class TEXT, key TEXT NOT NULL, value TEXT,
    confidence REAL NOT NULL DEFAULT 0.5, evidence_ref TEXT, evidence_hash TEXT,
    first_seen REAL, last_confirmed REAL, ttl REAL
);
CREATE TABLE IF NOT EXISTS edge (
    id INTEGER PRIMARY KEY AUTOINCREMENT, src INTEGER NOT NULL, dst INTEGER NOT NULL,
    rel TEXT NOT NULL, first_seen REAL, last_seen REAL,
    confidence REAL NOT NULL DEFAULT 0.5, obs_ids TEXT, UNIQUE(src, dst, rel)
);
CREATE TABLE IF NOT EXISTS finding (
    id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER, kind TEXT, type TEXT,
    severity TEXT NOT NULL DEFAULT 'info', state TEXT NOT NULL DEFAULT 'open',
    text TEXT, description TEXT, obs_ids TEXT NOT NULL DEFAULT '[]', created REAL,
    created_at TEXT, confidence REAL, evidence TEXT, rationale TEXT, recommendation TEXT,
    note TEXT, is_hypothesis INTEGER NOT NULL DEFAULT 0, proof_class TEXT,
    identity_key TEXT, rule_version TEXT NOT NULL DEFAULT '1',
    occurrence_count INTEGER NOT NULL DEFAULT 1, first_seen REAL, last_seen REAL,
    classification TEXT NOT NULL DEFAULT 'unclassified',
    resolution_source_evaluation_id INTEGER,
    resolution_proof TEXT
);
CREATE TABLE IF NOT EXISTS remediation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    finding_id INTEGER NOT NULL,
    owner TEXT,
    proposed_action TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'planned' CHECK(status IN (
        'planned','fixed_unverified','verification_pending',
        'verified','failed','stale','cancelled'
    )),
    created REAL NOT NULL,
    updated REAL NOT NULL,
    verification_run_id INTEGER,
    verified_source_evaluation_id INTEGER,
    verification_note TEXT
);
CREATE INDEX IF NOT EXISTS ix_remediation_finding
    ON remediation(finding_id,created DESC,id DESC);
CREATE INDEX IF NOT EXISTS ix_remediation_org_status
    ON remediation(org_id,status,updated DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ux_remediation_active_finding
    ON remediation(finding_id)
    WHERE status IN ('planned','fixed_unverified','verification_pending');
CREATE TABLE IF NOT EXISTS remediation_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    remediation_id INTEGER NOT NULL,
    observed_at REAL NOT NULL,
    event_type TEXT NOT NULL,
    previous_status TEXT,
    new_status TEXT,
    actor TEXT NOT NULL DEFAULT 'operator',
    note TEXT,
    run_id INTEGER,
    source_evaluation_ids_json TEXT NOT NULL DEFAULT '[]',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS ix_remediation_event_timeline
    ON remediation_event(remediation_id,observed_at,id);

CREATE TABLE IF NOT EXISTS baseline_snapshot (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    window_days INTEGER NOT NULL CHECK(window_days BETWEEN 7 AND 14),
    status TEXT NOT NULL CHECK(status IN ('ready','insufficient_data')),
    evaluation_day INTEGER,
    sample_days_json TEXT NOT NULL DEFAULT '[]',
    series_json TEXT NOT NULL DEFAULT '{}',
    metrics_json TEXT NOT NULL DEFAULT '{}',
    created REAL NOT NULL,
    created_by TEXT NOT NULL DEFAULT 'operator'
);
CREATE INDEX IF NOT EXISTS ix_baseline_snapshot_org_created
    ON baseline_snapshot(org_id,created DESC,id DESC);

CREATE TABLE IF NOT EXISTS task (
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, payload TEXT,
    status TEXT NOT NULL DEFAULT 'queued', run_id INTEGER, run_after REAL NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3,
    lease_until REAL, heartbeat_at REAL, lease_token TEXT,
    error TEXT, created REAL, finished REAL
);
CREATE TABLE IF NOT EXISTS source_health (
    source TEXT PRIMARY KEY, ok INTEGER, checked REAL, note TEXT
);
CREATE TABLE IF NOT EXISTS source_health_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    checked REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('healthy','degraded','unavailable','unknown')),
    ok INTEGER NOT NULL CHECK(ok IN (0,1)),
    latency_ms REAL,
    check_mode TEXT NOT NULL,
    failure_class TEXT,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_source_health_event_source_checked
    ON source_health_event(source,checked DESC,id DESC);
CREATE INDEX IF NOT EXISTS ix_source_health_event_status_checked
    ON source_health_event(status,checked DESC,id DESC);
CREATE TABLE IF NOT EXISTS source_evaluation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL,
    source TEXT NOT NULL,
    dataset_key TEXT NOT NULL,
    asset_ids_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'done','partial','failed','skipped','cancelled'
    )),
    coverage_complete INTEGER NOT NULL DEFAULT 0
        CHECK(coverage_complete IN (0,1)),
    absence_authoritative INTEGER NOT NULL DEFAULT 0
        CHECK(absence_authoritative IN (0,1)),
    started REAL,
    finished REAL NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created REAL NOT NULL,
    CHECK(coverage_complete=0 OR status='done'),
    CHECK(absence_authoritative=0 OR
          (status='done' AND coverage_complete=1)),
    UNIQUE(run_id,source,dataset_key)
);
CREATE INDEX IF NOT EXISTS ix_source_evaluation_lookup
    ON source_evaluation(source,dataset_key,finished DESC,id DESC);
CREATE INDEX IF NOT EXISTS ix_source_evaluation_run
    ON source_evaluation(run_id,source,dataset_key);
CREATE TABLE IF NOT EXISTS source_registry (
    name TEXT PRIMARY KEY, category TEXT, mode TEXT, available INTEGER NOT NULL DEFAULT 0,
    version TEXT, last_ok REAL, last_error TEXT, requires_key INTEGER NOT NULL DEFAULT 0,
    license_note TEXT, capabilities TEXT, meta_json TEXT
);
CREATE TABLE IF NOT EXISTS action_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT, action TEXT,
    target TEXT, allowed INTEGER NOT NULL, reason TEXT
);
CREATE TABLE IF NOT EXISTS scan_run (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL,
    mode TEXT NOT NULL DEFAULT 'passive', status TEXT NOT NULL DEFAULT 'queued',
    stage TEXT DEFAULT 'queued', sources_json TEXT, stats_json TEXT, created REAL,
    started REAL, progress_done INTEGER NOT NULL DEFAULT 0,
    progress_total INTEGER NOT NULL DEFAULT 0, cancel_requested INTEGER NOT NULL DEFAULT 0,
    finished REAL, error TEXT, message TEXT, scan_type TEXT
);
CREATE TABLE IF NOT EXISTS scan_task (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER NOT NULL, source TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued', message TEXT, started REAL, finished REAL,
    attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3,
    run_after REAL NOT NULL DEFAULT 0, lease_until REAL, heartbeat_at REAL,
    lease_token TEXT
);
CREATE TABLE IF NOT EXISTS change_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, asset_id INTEGER,
    kind TEXT NOT NULL, severity TEXT, before_json TEXT, after_json TEXT, text TEXT,
    obs_ids TEXT NOT NULL DEFAULT '[]', run_id INTEGER, created REAL,
    event_type TEXT, message TEXT
);
CREATE TABLE IF NOT EXISTS scope_decision (
    id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER NOT NULL, old_scope TEXT,
    new_scope TEXT NOT NULL, ai_decision TEXT, method TEXT, note TEXT, created REAL
);
CREATE TABLE IF NOT EXISTS exclusion (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, pattern TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'domain', note TEXT, created REAL,
    UNIQUE(org_id, kind, pattern)
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL,
    evidence_text TEXT NOT NULL, sha256 TEXT, content_type TEXT, created REAL
);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS app_setting (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ai_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER, kind TEXT, question TEXT,
    answer TEXT, cites_json TEXT, model TEXT, created REAL
);
CREATE TABLE IF NOT EXISTS orchestrator_state (
    key TEXT PRIMARY KEY, value TEXT
);
CREATE TABLE IF NOT EXISTS orchestrator_step (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, step_index INTEGER,
    module TEXT, step_name TEXT, args TEXT, kwargs TEXT, result TEXT,
    start_ts REAL, end_ts REAL, ts REAL, status TEXT
);
CREATE TABLE IF NOT EXISTS risk_assessment (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, asset_id INTEGER,
    finding_id INTEGER, score REAL NOT NULL, level TEXT NOT NULL,
    rationale TEXT, factors_json TEXT, created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS monitoring_schedule (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    asset_id INTEGER NOT NULL UNIQUE,
    cadence_tier TEXT NOT NULL DEFAULT 'standard',
    interval_seconds INTEGER NOT NULL,
    mode TEXT NOT NULL DEFAULT 'passive',
    sources_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at REAL NOT NULL,
    last_scheduled_at REAL,
    last_run_id INTEGER,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_monitoring_schedule_due
    ON monitoring_schedule(enabled,next_run_at,id);
CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    channel TEXT NOT NULL,
    event_type TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    run_after REAL NOT NULL DEFAULT 0,
    lease_until REAL,
    created REAL NOT NULL,
    sent_at REAL,
    last_error TEXT,
    UNIQUE(channel,dedupe_key)
);
CREATE TABLE IF NOT EXISTS service_availability_sample (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    service_asset_id INTEGER NOT NULL,
    certificate_asset_id INTEGER,
    run_id INTEGER,
    sample_kind TEXT NOT NULL CHECK(sample_kind IN ('service','certificate')),
    checked REAL NOT NULL,
    reachable INTEGER NOT NULL CHECK(reachable IN (0,1)),
    probe_duration_ms REAL NOT NULL CHECK(probe_duration_ms >= 0),
    tls_state TEXT NOT NULL CHECK(tls_state IN (
        'not_checked','valid','invalid','error'
    )),
    error_class TEXT
);
CREATE INDEX IF NOT EXISTS ix_service_availability_org_checked
    ON service_availability_sample(org_id,checked DESC,id DESC);
CREATE INDEX IF NOT EXISTS ix_service_availability_asset_checked
    ON service_availability_sample(service_asset_id,checked DESC,id DESC);
CREATE INDEX IF NOT EXISTS ix_service_availability_run
    ON service_availability_sample(run_id,id);
CREATE TABLE IF NOT EXISTS asset_attribution_challenge (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    asset_id INTEGER NOT NULL,
    txt_name TEXT NOT NULL,
    token_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending','verified','expired','revoked')),
    created REAL NOT NULL,
    expires_at REAL NOT NULL,
    last_checked REAL,
    verified_at REAL,
    evidence_observation_id INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_asset_attribution_pending
    ON asset_attribution_challenge(asset_id)
    WHERE status='pending';
CREATE INDEX IF NOT EXISTS ix_asset_attribution_challenge_org
    ON asset_attribution_challenge(org_id,created DESC,id DESC);
CREATE TABLE IF NOT EXISTS asset_attribution_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL,
    asset_id INTEGER NOT NULL,
    observed_at REAL NOT NULL,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    resolver_count INTEGER NOT NULL DEFAULT 0,
    evidence_observation_id INTEGER,
    details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS ix_asset_attribution_event_challenge
    ON asset_attribution_event(challenge_id,observed_at,id);
CREATE INDEX IF NOT EXISTS ix_notification_outbox_due
    ON notification_outbox(status,run_after,lease_until,id);
"""

def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def _columns(conn: sqlite3.Connection, table: str) -> dict[str, sqlite3.Row]:
    return {row["name"]: row for row in conn.execute(f"PRAGMA table_info({table})")}


def _add_columns(conn: sqlite3.Connection, table: str, definitions: dict[str, str]) -> None:
    existing = _columns(conn, table)
    for name, definition in definitions.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def _rebuild_observation_history(conn: sqlite3.Connection) -> None:
    """Remove the old one-row-per-property constraint without losing evidence metadata."""
    if not _table_exists(conn, "observation"):
        return
    indexes = conn.execute("PRAGMA index_list(observation)").fetchall()
    legacy_unique = False
    for index in indexes:
        if not index["unique"]:
            continue
        cols = [
            row["name"]
            for row in conn.execute(f"PRAGMA index_info('{index['name']}')")
        ]
        if cols == ["asset_id", "source", "key"]:
            legacy_unique = True
            break
    if not legacy_unique:
        return

    old_cols = _columns(conn, "observation")
    conn.execute("ALTER TABLE observation RENAME TO observation_legacy_migration")
    conn.execute("""
        CREATE TABLE observation (
            id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER NOT NULL,
            source TEXT NOT NULL, source_class TEXT, key TEXT NOT NULL, value TEXT,
            confidence REAL NOT NULL DEFAULT 0.5, evidence_class TEXT,
            attribution_confidence REAL NOT NULL DEFAULT 0,
            evidence_ref TEXT, evidence_hash TEXT,
            first_seen REAL, last_confirmed REAL, ttl REAL
        )
    """)

    timestamp_expr = (
        "CAST(strftime('%s', timestamp) AS REAL)"
        if "timestamp" in old_cols else "NULL"
    )

    def expression(name: str, fallback: str = "NULL") -> str:
        return name if name in old_cols else fallback

    first_seen = (
        f"COALESCE(first_seen,{timestamp_expr},?)"
        if "first_seen" in old_cols else f"COALESCE({timestamp_expr},?)"
    )
    last_confirmed = (
        f"COALESCE(last_confirmed,{timestamp_expr},?)"
        if "last_confirmed" in old_cols else f"COALESCE({timestamp_expr},?)"
    )
    fields = [
        "id", "asset_id", "source", "source_class", "key", "value",
        "confidence", "evidence_class", "attribution_confidence",
        "evidence_ref", "evidence_hash", "first_seen", "last_confirmed", "ttl",
    ]
    values = [
        expression("id"), expression("asset_id"), expression("source"),
        expression("source_class"), expression("key"), expression("value"),
        expression("confidence", "0.5"), expression("evidence_class"),
        expression("attribution_confidence", "0"), expression("evidence_ref"),
        expression("evidence_hash"), first_seen, last_confirmed, expression("ttl"),
    ]
    conn.execute(
        f"""INSERT INTO observation({','.join(fields)})
            SELECT {','.join(values)}
            FROM observation_legacy_migration""",
        (time.time(), time.time()),
    )
    conn.execute("DROP TABLE observation_legacy_migration")


def _rebuild_legacy_findings(conn: sqlite3.Connection) -> None:
    """Normalize the earliest starter findings table while preserving its rows."""
    if not _table_exists(conn, "finding"):
        return
    cols = _columns(conn, "finding")
    if "kind" in cols and "text" in cols and (
        "type" not in cols or cols["type"]["notnull"] == 0
    ):
        return

    conn.execute("ALTER TABLE finding RENAME TO finding_legacy_migration")
    conn.execute("""
        CREATE TABLE finding (
            id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER, kind TEXT, type TEXT,
            severity TEXT NOT NULL DEFAULT 'info', state TEXT NOT NULL DEFAULT 'open',
            text TEXT, description TEXT, obs_ids TEXT NOT NULL DEFAULT '[]', created REAL,
            created_at TEXT, confidence REAL, evidence TEXT, rationale TEXT,
            recommendation TEXT, is_hypothesis INTEGER NOT NULL DEFAULT 0, proof_class TEXT
        )
    """)
    present = set(cols)

    def col(name: str, fallback: str = "NULL") -> str:
        return name if name in present else fallback

    if {"kind", "type"}.issubset(present):
        kind_expr = "COALESCE(kind,type)"
    else:
        kind_expr = col("kind", col("type", "'legacy'"))
    if {"text", "description"}.issubset(present):
        text_expr = "COALESCE(text,description)"
    else:
        text_expr = col("text", col("description", "''"))
    if {"created", "created_at"}.issubset(present):
        created_expr = "COALESCE(created,CAST(strftime('%s',created_at) AS REAL))"
    else:
        created_expr = col("created", (
            "CAST(strftime('%s',created_at) AS REAL)"
            if "created_at" in present else "NULL"
        ))
    fields = [
        "id", "asset_id", "kind", "type", "severity", "state", "text", "description",
        "obs_ids", "created", "created_at", "confidence", "evidence", "rationale",
        "recommendation", "is_hypothesis", "proof_class",
    ]
    values = [
        col("id"), col("asset_id"), kind_expr, col("type"), col("severity", "'info'"),
        col("state", "'open'"), text_expr, col("description"), col("obs_ids", "'[]'"),
        created_expr, col("created_at"), col("confidence"), col("evidence"),
        col("rationale"), col("recommendation"), col("is_hypothesis", "0"),
        col("proof_class"),
    ]
    conn.execute(
        f"INSERT INTO finding ({','.join(fields)}) SELECT {','.join(values)} FROM finding_legacy_migration"
    )
    conn.execute("DROP TABLE finding_legacy_migration")


def _ensure_organization_created_default(conn: sqlite3.Connection) -> None:
    """Rebuild only when needed so inserts may omit the created timestamp."""
    if not _table_exists(conn, "organization"):
        return
    columns = _columns(conn, "organization")
    created = columns.get("created")
    if created is not None and created["dflt_value"] is not None:
        return

    # SQLite cannot ADD COLUMN with a non-constant default expression. Rebuild
    # and copy rows instead; this also fixes nullable legacy created columns.
    id_expr = "id" if "id" in columns else "NULL"
    name_expr = "name" if "name" in columns else "''"
    if "created" in columns:
        created_expr = "COALESCE(created,CAST(strftime('%s','now') AS REAL))"
    else:
        created_expr = "CAST(strftime('%s','now') AS REAL)"
    conn.execute("ALTER TABLE organization RENAME TO organization_legacy_migration")
    conn.execute("""
        CREATE TABLE organization (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
            created REAL NOT NULL DEFAULT (CAST(strftime('%s','now') AS REAL))
        )
    """)
    conn.execute(
        "INSERT INTO organization(id,name,created) "
        f"SELECT {id_expr},{name_expr},{created_expr} FROM organization_legacy_migration"
    )
    conn.execute("DROP TABLE organization_legacy_migration")


def _ensure_finding_identity(conn: sqlite3.Connection) -> None:
    """Backfill one canonical rule identity per asset/kind without merging legacy rows."""
    _add_columns(conn, "finding", {
        "identity_key": "TEXT",
        "rule_version": "TEXT NOT NULL DEFAULT '1'",
        "occurrence_count": "INTEGER NOT NULL DEFAULT 1",
        "first_seen": "REAL",
        "last_seen": "REAL",
    })
    conn.execute(
        """UPDATE finding
           SET first_seen=COALESCE(first_seen,created),
               last_seen=COALESCE(last_seen,created),
               rule_version=COALESCE(NULLIF(rule_version,''),?)""",
        (DEFAULT_RULE_VERSION,),
    )
    groups = conn.execute(
        """SELECT asset_id,COALESCE(kind,type,'legacy') kind
           FROM finding WHERE identity_key IS NULL AND asset_id IS NOT NULL
           GROUP BY asset_id,COALESCE(kind,type,'legacy')"""
    ).fetchall()
    for group in groups:
        row = conn.execute(
            """SELECT id FROM finding
               WHERE asset_id=? AND COALESCE(kind,type,'legacy')=?
               ORDER BY CASE state
                   WHEN 'open' THEN 0
                   WHEN 'resolved' THEN 1
                   WHEN 'baseline' THEN 2
                   WHEN 'accepted' THEN 3
                   WHEN 'false_positive' THEN 4
                   ELSE 5 END,
                   COALESCE(created,0) DESC,id DESC
               LIMIT 1""",
            (group["asset_id"], group["kind"]),
        ).fetchone()
        if row is not None:
            conn.execute(
                "UPDATE finding SET identity_key=? WHERE id=? AND identity_key IS NULL",
                (finding_identity_key(group["asset_id"], group["kind"]), row["id"]),
            )
    conn.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS ux_finding_asset_identity
           ON finding(asset_id,identity_key) WHERE identity_key IS NOT NULL"""
    )


def _ensure_finding_event_table(conn: sqlite3.Connection) -> None:
    """Upgrade the append-only event table while preserving every old event."""
    existing = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='finding_event'"
    ).fetchone()
    new_schema = """CREATE TABLE finding_event (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL,
        observed_at REAL NOT NULL,
        event_type TEXT NOT NULL CHECK(event_type IN (
            'created','state_changed','reopened','evidence_updated',
            'note_updated','details_updated','rule_updated','source_resolved',
            'legacy_snapshot'
        )),
        previous_state TEXT,
        new_state TEXT,
        obs_ids TEXT NOT NULL DEFAULT '[]',
        actor TEXT,
        note TEXT,
        history_precision TEXT NOT NULL DEFAULT 'event_timestamps',
        severity TEXT,
        text TEXT,
        identity_key TEXT,
        rule_version TEXT NOT NULL DEFAULT '1',
        occurrence_count INTEGER NOT NULL DEFAULT 1,
        classification TEXT NOT NULL DEFAULT 'unclassified',
        proof_class TEXT,
        source_evaluation_id INTEGER,
        resolution_proof TEXT
    )"""
    if existing is None:
        conn.execute(new_schema)
        return

    old_sql = str(existing["sql"] or "")
    needs_rebuild = (
        "'details_updated'" not in old_sql
        or "'rule_updated'" not in old_sql
        or "severity TEXT" not in old_sql
        or "text TEXT" not in old_sql
        or "rule_version TEXT" not in old_sql
        or "classification TEXT" not in old_sql
        or "proof_class TEXT" not in old_sql
        or "'source_resolved'" not in old_sql
        or "source_evaluation_id INTEGER" not in old_sql
        or "resolution_proof TEXT" not in old_sql
    )
    if needs_rebuild:
        for trigger in (
            "trg_finding_event_insert",
            "trg_finding_event_update",
            "trg_finding_event_immutable_update",
            "trg_finding_event_immutable_delete",
        ):
            conn.execute(f"DROP TRIGGER IF EXISTS {trigger}")
        conn.execute(
            "ALTER TABLE finding_event RENAME TO finding_event_legacy_migration"
        )
        conn.execute(new_schema)
        old_columns = _columns(conn, "finding_event_legacy_migration")
        fields = [
            "id", "finding_id", "observed_at", "event_type",
            "previous_state", "new_state", "obs_ids", "actor", "note",
            "history_precision", "severity", "text", "identity_key",
            "rule_version", "occurrence_count", "classification", "proof_class",
            "source_evaluation_id", "resolution_proof",
        ]
        defaults = {
            "obs_ids": "'[]'",
            "actor": "NULL",
            "note": "NULL",
            "history_precision": "'event_timestamps'",
            "severity": "NULL",
            "text": "NULL",
            "identity_key": "NULL",
            "rule_version": "'1'",
            "occurrence_count": "1",
            "classification": "'unclassified'",
            "proof_class": "NULL",
            "source_evaluation_id": "NULL",
            "resolution_proof": "NULL",
        }
        select_exprs = [
            name if name in old_columns else defaults.get(name, "NULL")
            for name in fields
        ]
        conn.execute(
            f"""INSERT INTO finding_event({','.join(fields)})
                SELECT {','.join(select_exprs)}
                FROM finding_event_legacy_migration"""
        )
        conn.execute("DROP TABLE finding_event_legacy_migration")
        return

    _add_columns(conn, "finding_event", {
        "severity": "TEXT",
        "text": "TEXT",
        "identity_key": "TEXT",
        "rule_version": "TEXT NOT NULL DEFAULT '1'",
        "occurrence_count": "INTEGER NOT NULL DEFAULT 1",
        "classification": "TEXT NOT NULL DEFAULT 'unclassified'",
        "proof_class": "TEXT",
        "source_evaluation_id": "INTEGER",
        "resolution_proof": "TEXT",
    })


def _ensure_finding_history(conn: sqlite3.Connection) -> None:
    """Install an append-only state/evidence timeline and snapshot legacy rows."""
    _ensure_finding_event_table(conn)
    conn.execute(
        """CREATE INDEX IF NOT EXISTS ix_finding_event_timeline
           ON finding_event(finding_id,observed_at,id)"""
    )
    # Recreate triggers idempotently so upgrades keep the event contract current.
    conn.execute("DROP TRIGGER IF EXISTS trg_finding_event_insert")
    conn.execute("DROP TRIGGER IF EXISTS trg_finding_event_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_finding_event_immutable_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_finding_event_immutable_delete")
    conn.execute(
        """CREATE TRIGGER trg_finding_event_immutable_update
           BEFORE UPDATE ON finding_event
           BEGIN
               SELECT RAISE(ABORT,'finding_event is append-only');
           END"""
    )
    conn.execute(
        """CREATE TRIGGER trg_finding_event_immutable_delete
           BEFORE DELETE ON finding_event
           BEGIN
               SELECT RAISE(ABORT,'finding_event is append-only');
           END"""
    )
    conn.execute(
        """CREATE TRIGGER trg_finding_event_insert
           AFTER INSERT ON finding
           BEGIN
               INSERT INTO finding_event(
                   finding_id,observed_at,event_type,previous_state,new_state,
                   obs_ids,actor,note,history_precision,severity,text,
                   identity_key,rule_version,occurrence_count,classification,proof_class,
                   source_evaluation_id,resolution_proof
               ) VALUES(
                   NEW.id,
                   ((julianday('now') - 2440587.5) * 86400.0),
                   'created',NULL,COALESCE(NEW.state,'open'),
                   COALESCE(NEW.obs_ids,'[]'),'application',NEW.note,
                   'event_timestamps',NEW.severity,NEW.text,
                   NEW.identity_key,COALESCE(NEW.rule_version,'1'),
                   COALESCE(NEW.occurrence_count,1),
                   CASE WHEN NEW.is_hypothesis=1 THEN 'hypothesis'
                        ELSE COALESCE(NEW.classification,'unclassified') END,
                   COALESCE(NEW.proof_class,
                       CASE WHEN NEW.is_hypothesis=1 THEN 'inferred'
                            ELSE 'unclassified' END),
                   NEW.resolution_source_evaluation_id,NEW.resolution_proof
               );
           END"""
    )
    conn.execute(
        """CREATE TRIGGER trg_finding_event_update
           AFTER UPDATE OF state,obs_ids,note,severity,text,rule_version,
                           classification,proof_class,is_hypothesis,
                           resolution_source_evaluation_id,resolution_proof ON finding
           WHEN OLD.state IS NOT NEW.state
             OR OLD.obs_ids IS NOT NEW.obs_ids
             OR OLD.note IS NOT NEW.note
             OR OLD.severity IS NOT NEW.severity
             OR OLD.text IS NOT NEW.text
             OR OLD.rule_version IS NOT NEW.rule_version
             OR OLD.classification IS NOT NEW.classification
             OR OLD.proof_class IS NOT NEW.proof_class
             OR OLD.is_hypothesis IS NOT NEW.is_hypothesis
             OR OLD.resolution_source_evaluation_id IS NOT NEW.resolution_source_evaluation_id
             OR OLD.resolution_proof IS NOT NEW.resolution_proof
           BEGIN
               INSERT INTO finding_event(
                   finding_id,observed_at,event_type,previous_state,new_state,
                   obs_ids,actor,note,history_precision,severity,text,
                   identity_key,rule_version,occurrence_count,classification,proof_class,
                   source_evaluation_id,resolution_proof
               ) VALUES(
                   NEW.id,
                   ((julianday('now') - 2440587.5) * 86400.0),
                   CASE
                       WHEN OLD.state IS NOT NEW.state AND NEW.state='resolved'
                            AND NEW.resolution_source_evaluation_id IS NOT NULL
                           THEN 'source_resolved'
                       WHEN OLD.state IS NOT NEW.state AND NEW.state='open'
                            AND COALESCE(NEW.occurrence_count,1)>
                                COALESCE(OLD.occurrence_count,1)
                           THEN 'reopened'
                       WHEN OLD.state IS NOT NEW.state
                           THEN 'state_changed'
                       WHEN OLD.obs_ids IS NOT NEW.obs_ids
                           THEN 'evidence_updated'
                       WHEN OLD.rule_version IS NOT NEW.rule_version
                            OR OLD.classification IS NOT NEW.classification
                            OR OLD.proof_class IS NOT NEW.proof_class
                            OR OLD.is_hypothesis IS NOT NEW.is_hypothesis
                           THEN 'rule_updated'
                       WHEN OLD.note IS NOT NEW.note
                           THEN 'note_updated'
                       ELSE 'details_updated'
                   END,
                   OLD.state,NEW.state,COALESCE(NEW.obs_ids,'[]'),
                   'application',NEW.note,'event_timestamps',NEW.severity,NEW.text,
                   NEW.identity_key,COALESCE(NEW.rule_version,'1'),
                   COALESCE(NEW.occurrence_count,1),
                   CASE WHEN NEW.is_hypothesis=1 THEN 'hypothesis'
                        ELSE COALESCE(NEW.classification,'unclassified') END,
                   COALESCE(NEW.proof_class,
                       CASE WHEN NEW.is_hypothesis=1 THEN 'inferred'
                            ELSE 'unclassified' END),
                   COALESCE(NEW.resolution_source_evaluation_id,OLD.resolution_source_evaluation_id),
                   COALESCE(NEW.resolution_proof,OLD.resolution_proof)
               );
           END"""
    )
    marker = conn.execute(
        "SELECT 1 FROM state WHERE key='finding_history_backfill_v1'"
    ).fetchone()
    if marker:
        return
    snapshot_at = time.time()
    legacy_rows = conn.execute(
        "SELECT id,state,obs_ids,note,severity,text,identity_key,rule_version,occurrence_count,classification,proof_class FROM finding ORDER BY id"
    ).fetchall()
    for row in legacy_rows:
        existing = conn.execute(
            "SELECT 1 FROM finding_event WHERE finding_id=? LIMIT 1",
            (row["id"],),
        ).fetchone()
        if existing:
            continue
        conn.execute(
            """INSERT INTO finding_event(
                   finding_id,observed_at,event_type,previous_state,new_state,
                   obs_ids,actor,note,history_precision,severity,text,
                   identity_key,rule_version,occurrence_count,classification,proof_class
               ) VALUES(?,?,'legacy_snapshot',NULL,?,?,'migration',?,
                        'legacy_state_snapshot',?,?,?,?,?,?,?)""",
            (
                int(row["id"]), snapshot_at, row["state"],
                row["obs_ids"] or "[]", row["note"], row["severity"], row["text"],
                row["identity_key"], row["rule_version"] or DEFAULT_RULE_VERSION,
                row["occurrence_count"] or 1,
                "hypothesis" if row["classification"] == "hypothesis" else (
                    row["classification"] or "unclassified"
                ),
                row["proof_class"] or ("inferred" if row["classification"] == "hypothesis" else "unclassified"),
            ),
        )
    conn.execute(
        "INSERT OR REPLACE INTO state(key,value) VALUES('finding_history_backfill_v1',?)",
        (str(snapshot_at),),
    )


def _ensure_source_evaluation_guards(conn: sqlite3.Connection) -> None:
    """Install append-only guards outside SCHEMA for legacy split-SCHEMA callers."""
    conn.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_source_evaluation_immutable_update
           BEFORE UPDATE ON source_evaluation
           BEGIN
               SELECT RAISE(ABORT,'source_evaluation is append-only');
           END"""
    )
    conn.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_source_evaluation_immutable_delete
           BEFORE DELETE ON source_evaluation
           BEGIN
               SELECT RAISE(ABORT,'source_evaluation is append-only');
           END"""
    )


def migrate(conn: sqlite3.Connection) -> None:
    """Apply idempotent additive migrations and preserve existing observations/findings."""
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.executescript(SCHEMA)
    _ensure_organization_created_default(conn)
    _add_columns(conn, "asset", {
        "existence_conf": "REAL NOT NULL DEFAULT 0", "attribution_conf": "REAL NOT NULL DEFAULT 0",
        "first_seen": "REAL", "last_seen": "REAL", "is_alive": "INTEGER NOT NULL DEFAULT 1",
        "verified_by": "TEXT", "verified_at": "REAL", "verified_method": "TEXT",
    })
    _add_columns(conn, "observation", {
        "source_class": "TEXT", "confidence": "REAL NOT NULL DEFAULT 0.5",
        "evidence_ref": "TEXT", "evidence_hash": "TEXT", "first_seen": "REAL",
        "last_confirmed": "REAL", "ttl": "REAL",
        "evidence_class": "TEXT",
        "attribution_confidence": "REAL NOT NULL DEFAULT 0",
    })
    _add_columns(conn, "task", {
        "attempts": "INTEGER NOT NULL DEFAULT 0", "created": "REAL",
        "max_attempts": "INTEGER NOT NULL DEFAULT 3", "lease_until": "REAL",
        "heartbeat_at": "REAL", "lease_token": "TEXT",
    })
    _add_columns(conn, "scan_task", {
        "attempts": "INTEGER NOT NULL DEFAULT 0",
        "max_attempts": "INTEGER NOT NULL DEFAULT 3",
        "run_after": "REAL NOT NULL DEFAULT 0",
        "lease_until": "REAL", "heartbeat_at": "REAL", "lease_token": "TEXT",
    })
    _add_columns(conn, "scan_run", {
        "started": "REAL", "message": "TEXT", "scan_type": "TEXT"
    })
    _add_columns(conn, "seed", {"created": "REAL"})
    _add_columns(conn, "edge", {"confidence": "REAL NOT NULL DEFAULT 0.5", "obs_ids": "TEXT"})
    _add_columns(conn, "exclusion", {"created": "REAL"})
    _add_columns(conn, "evidence", {"sha256": "TEXT", "content_type": "TEXT"})
    _add_columns(conn, "ai_analysis", {
        "kind": "TEXT", "question": "TEXT", "answer": "TEXT",
        "cites_json": "TEXT", "model": "TEXT", "created": "REAL",
    })
    _add_columns(conn, "change_event", {
        "event_type": "TEXT", "message": "TEXT"
    })
    _add_columns(conn, "orchestrator_step", {
        "step_name": "TEXT", "ts": "REAL"
    })

    _rebuild_observation_history(conn)
    _rebuild_legacy_findings(conn)
    _add_columns(conn, "finding", {
        "kind": "TEXT", "type": "TEXT", "severity": "TEXT NOT NULL DEFAULT 'info'",
        "state": "TEXT NOT NULL DEFAULT 'open'", "text": "TEXT", "description": "TEXT",
        "obs_ids": "TEXT NOT NULL DEFAULT '[]'", "created": "REAL", "created_at": "TEXT",
        "confidence": "REAL", "evidence": "TEXT", "rationale": "TEXT",
        "recommendation": "TEXT", "note": "TEXT",
        "is_hypothesis": "INTEGER NOT NULL DEFAULT 0",
        "proof_class": "TEXT", "identity_key": "TEXT",
        "rule_version": "TEXT NOT NULL DEFAULT '1'",
        "occurrence_count": "INTEGER NOT NULL DEFAULT 1",
        "first_seen": "REAL", "last_seen": "REAL",
        "classification": "TEXT NOT NULL DEFAULT 'unclassified'",
        "resolution_source_evaluation_id": "INTEGER",
        "resolution_proof": "TEXT",
    })
    _ensure_finding_identity(conn)
    conn.execute(
        """UPDATE finding
           SET classification='hypothesis',
               proof_class=COALESCE(proof_class,'inferred')
           WHERE is_hypothesis=1 AND classification='unclassified'"""
    )
    conn.execute("UPDATE asset SET scope=UPPER(scope) WHERE scope IS NOT NULL")
    conn.execute("UPDATE asset SET scope='CANDIDATE' WHERE scope IS NULL OR scope=''")
    conn.execute("UPDATE finding SET kind=COALESCE(kind,type,'legacy'),type=COALESCE(type,kind,'legacy')")
    conn.execute("UPDATE finding SET text=COALESCE(text,description,''),description=COALESCE(description,text,'')")
    conn.execute("UPDATE finding SET obs_ids='[]' WHERE obs_ids IS NULL OR obs_ids=''")

    # Indexes are deliberately created after old tables have been upgraded.
    conn.execute("CREATE INDEX IF NOT EXISTS ix_asset_org_kind ON asset(org_id,kind)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_observation_asset_source_key ON observation(asset_id,source,key,id)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_finding_asset_state ON finding(asset_id,state)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_change_org_created ON change_event(org_id,created)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_task_claim ON task(status,run_after,id)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_task_lease ON task(status,lease_until,id)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_scan_task_run ON scan_task(run_id,id)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_scan_task_lease ON scan_task(status,lease_until,id)")
    
    _ensure_finding_history(conn)
    _ensure_source_evaluation_guards(conn)
    conn.execute("DROP TRIGGER IF EXISTS trg_asset_attribution_event_immutable_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_asset_attribution_event_immutable_delete")
    conn.execute(
        """CREATE TRIGGER trg_asset_attribution_event_immutable_update
           BEFORE UPDATE ON asset_attribution_event BEGIN
               SELECT RAISE(ABORT,'asset_attribution_event is append-only');
           END"""
    )
    conn.execute(
        """CREATE TRIGGER trg_asset_attribution_event_immutable_delete
           BEFORE DELETE ON asset_attribution_event BEGIN
               SELECT RAISE(ABORT,'asset_attribution_event is append-only');
           END"""
    )
    conn.execute("DROP TRIGGER IF EXISTS trg_service_availability_sample_immutable_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_service_availability_sample_immutable_delete")
    conn.execute(
        """CREATE TRIGGER trg_service_availability_sample_immutable_update
           BEFORE UPDATE ON service_availability_sample BEGIN
               SELECT RAISE(ABORT,'service_availability_sample is append-only');
           END"""
    )
    conn.execute(
        """CREATE TRIGGER trg_service_availability_sample_immutable_delete
           BEFORE DELETE ON service_availability_sample BEGIN
               SELECT RAISE(ABORT,'service_availability_sample is append-only');
           END"""
    )
    conn.execute("DROP TRIGGER IF EXISTS trg_source_health_event_immutable_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_source_health_event_immutable_delete")
    conn.execute(
        """CREATE TRIGGER trg_source_health_event_immutable_update
           BEFORE UPDATE ON source_health_event BEGIN
               SELECT RAISE(ABORT,'source_health_event is append-only');
           END"""
    )
    conn.execute(
        """CREATE TRIGGER trg_source_health_event_immutable_delete
           BEFORE DELETE ON source_health_event BEGIN
               SELECT RAISE(ABORT,'source_health_event is append-only');
           END"""
    )
    conn.execute("DROP TRIGGER IF EXISTS trg_remediation_event_immutable_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_remediation_event_immutable_delete")
    conn.execute(
        """CREATE TRIGGER trg_remediation_event_immutable_update
           BEFORE UPDATE ON remediation_event BEGIN
               SELECT RAISE(ABORT,'remediation_event is append-only');
           END"""
    )
    conn.execute(
        """CREATE TRIGGER trg_remediation_event_immutable_delete
           BEFORE DELETE ON remediation_event BEGIN
               SELECT RAISE(ABORT,'remediation_event is append-only');
           END"""
    )
    conn.execute("DROP TRIGGER IF EXISTS trg_baseline_snapshot_immutable_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_baseline_snapshot_immutable_delete")
    conn.execute(
        """CREATE TRIGGER trg_baseline_snapshot_immutable_update
           BEFORE UPDATE ON baseline_snapshot BEGIN
               SELECT RAISE(ABORT,'baseline_snapshot is append-only');
           END"""
    )
    conn.execute(
        """CREATE TRIGGER trg_baseline_snapshot_immutable_delete
           BEFORE DELETE ON baseline_snapshot BEGIN
               SELECT RAISE(ABORT,'baseline_snapshot is append-only');
           END"""
    )

    # Migrate old verified_by to NULL (neural decisions don't store operator name)
    conn.execute("UPDATE asset SET verified_by=NULL WHERE verified_by IS NOT NULL")
    
    conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    conn.commit()
    conn.execute("PRAGMA foreign_keys=ON")


def init_schema(conn: sqlite3.Connection) -> None:
    migrate(conn)


def _backup_before_migration(
    conn: sqlite3.Connection, path_text: str
) -> Path | None:
    """Create a versioned SQLite backup before changing an existing database."""
    if path_text == ":memory:":
        return None
    path = Path(path_text).expanduser()
    if not path.is_file() or path.stat().st_size == 0:
        return None
    current_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if current_version >= SCHEMA_VERSION:
        return None
    # Keep the historical pre-v1 name for databases whose user_version was
    # never set; later upgrades retain the version they are upgrading from.
    backup_version = max(1, current_version)
    backup_path = path.with_name(path.name + f".pre-v{backup_version}.bak")
    if backup_path.exists():
        return backup_path
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    backup_conn = sqlite3.connect(str(backup_path))
    try:
        conn.backup(backup_conn)
        backup_conn.commit()
    finally:
        backup_conn.close()
    return backup_path


def connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    if db_path is None:
        data_override = os.environ.get("AEGIS_DATA")
        path: Path | str = (
            Path(data_override).expanduser() / "aegis.db"
            if data_override else config.DB_PATH
        )
    else:
        path = db_path
    path_text = str(path)
    if path_text != ":memory:":
        Path(path_text).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        path_text, timeout=180.0, check_same_thread=False,
        detect_types=sqlite3.PARSE_DECLTYPES,
    )
    conn.row_factory = sqlite3.Row
    # Увеличенный busy_timeout для длительных операций (60 секунд)
    conn.execute("PRAGMA busy_timeout=60000")
    if path_text != ":memory:":
        # DELETE mode лучше работает при одновременной записи несколькими процессами
        # в отличие от WAL, который требует аккуратного управления WAL/SHM файлами
        conn.execute("PRAGMA journal_mode=DELETE")
        # synchronous=FULL обеспечивает полную целостность при отключении питания
        conn.execute("PRAGMA synchronous=FULL")  # Максимальная надёжность
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA cache_size=-64000")  # ~64MB кэш
    _backup_before_migration(conn, path_text)
    init_schema(conn)
    return conn


def set_scope(c, asset_id, state, ai_decision=None, method="manual", note=""):
    """Установить scope для актива. Используется тестами."""
    import time
    from . import exclusions
    c = c or connect()
    r = c.execute("SELECT id,value,scope,kind,org_id FROM asset WHERE id=?", (asset_id,)).fetchone()
    if not r:
        raise Exception("unknown asset")
    old = r["scope"]
    if exclusions.is_excluded(c, r["org_id"], r["kind"], r["value"]):
        raise Exception(f"{r['value']}: excluded from scope")
    c.execute("UPDATE asset SET scope=? WHERE id=?", (state, asset_id))
    if state == "VERIFIED":
        c.execute(
            "UPDATE asset SET verified_at=?, verified_method=? WHERE id=?",
            (time.time(), method, asset_id),
        )
    c.execute(
        "INSERT INTO scope_decision(asset_id,old_scope,new_scope,ai_decision,method,note,created) VALUES(?,?,?,?,?,?,?)",
        (asset_id, old, state, ai_decision, method, note, time.time()),
    )
    return True


def set_scope(c, asset_id, state, ai_decision=None, method="manual", note=""):
    """Установить scope для актива. Используется тестами."""
    if c is None:
        from aegis.db import connect
        c = connect()
    r = c.execute("SELECT id,value,scope,kind,org_id FROM asset WHERE id=?", (asset_id,)).fetchone()
    if not r:
        raise Exception("unknown asset")
    old = r["scope"]
    from . import exclusions
    if exclusions.is_excluded(c, r["org_id"], r["kind"], r["value"]):
        raise Exception(f"{r['value']}: excluded from scope")
    c.execute("UPDATE asset SET scope=? WHERE id=?", (state, asset_id))
    if state == "VERIFIED":
        c.execute(
            "UPDATE asset SET verified_at=?, verified_method=? WHERE id=?",
            (time.time(), method, asset_id),
        )
    c.execute(
        "INSERT INTO scope_decision(asset_id,old_scope,new_scope,ai_decision,method,note,created) VALUES(?,?,?,?,?,?,?)",
        (asset_id, old, state, ai_decision, method, note, time.time()),
    )
    return True


    _backup_before_migration(conn, path_text)
    init_schema(conn)
    return conn


def row_to_dict(row: sqlite3.Row | None) -> dict | None:
    return dict(row) if row is not None else None


def insert_asset(
    conn: sqlite3.Connection, org_id: int, kind: str, value: str,
    scope: str | None = None,
) -> tuple[int, bool]:
    """Discovered assets default to CANDIDATE; verification is never implicit."""
    value = (value or "").strip()
    state = (scope or "CANDIDATE").upper()
    now = time.time()
    # Install the lifecycle insert trigger before inserting the asset. Existing
    # databases are backfilled once by Graph; new rows are recorded atomically.
    from .graph import Graph
    history = Graph(conn)
    cur = conn.execute(
        """INSERT OR IGNORE INTO asset(org_id,kind,value,scope,first_seen,last_seen,is_alive)
           VALUES(?,?,?,?,?,?,1)""",
        (org_id, kind, value, state, now, now),
    )
    row = conn.execute(
        "SELECT id,is_alive FROM asset WHERE org_id IS ? AND kind=? AND value=?",
        (org_id, kind, value),
    ).fetchone()
    asset_id = int(row["id"])
    if cur.rowcount != 1:
        was_alive = bool(row["is_alive"])
        if not was_alive:
            recorded = history.record_asset_event(
                asset_id, "reappeared", observed_at=now,
                reason="Asset observed again after a recorded disappearance",
            )
            if not recorded:
                return asset_id, False
        else:
            history.record_asset_event(
                asset_id, "observed", observed_at=now,
                reason="Asset positively observed by a collector",
            )
        conn.execute(
            """UPDATE asset SET last_seen=MAX(COALESCE(last_seen,0),?),is_alive=1
               WHERE id=?""",
            (now, asset_id),
        )
    return asset_id, cur.rowcount == 1


def insert_observation(
    conn: sqlite3.Connection, asset_id: int, source: str, key: str, value: Any,
    *, source_class: str | None = None, confidence: float = 0.5,
    evidence_class: str | None = None, attribution_confidence: float = 0.0,
    evidence_ref: str | None = None, ttl: float | None = None,
) -> bool:
    """Append only changes and recompute conservative confidence indices."""
    from .confidence import (
        classify_runner_observation, normalize_evidence_class, normalize_score,
        refresh_asset_confidence,
    )

    if evidence_class is None:
        reviewed = classify_runner_observation(source, key)
        if reviewed is not None:
            evidence_class, reviewed_confidence, reviewed_attribution = reviewed
            if confidence == 0.5:
                confidence = reviewed_confidence
            if attribution_confidence == 0.0:
                attribution_confidence = reviewed_attribution
    confidence_value = normalize_score(confidence, default=0.0)
    attribution_value = normalize_score(attribution_confidence, default=0.0)
    evidence_group = normalize_evidence_class(evidence_class)
    if ttl is not None:
        if isinstance(ttl, bool):
            raise ValueError("observation TTL must be a finite non-negative number of seconds")
        try:
            ttl = float(ttl)
        except (TypeError, ValueError) as exc:
            raise ValueError("observation TTL must be a finite non-negative number of seconds") from exc
        if not math.isfinite(ttl) or ttl < 0:
            raise ValueError("observation TTL must be finite and non-negative")
    serialized = value if isinstance(value, str) else json.dumps(
        value, sort_keys=True, ensure_ascii=False, default=str
    )
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    observed_at = time.time()
    previous = conn.execute(
        """SELECT id,evidence_hash,value FROM observation
           WHERE asset_id=? AND source=? AND key=? ORDER BY id DESC LIMIT 1""",
        (asset_id, source, key),
    ).fetchone()
    if previous and (
        previous["evidence_hash"] == digest
        or (previous["evidence_hash"] is None and previous["value"] == serialized)
    ):
        conn.execute(
            """UPDATE observation
               SET last_confirmed=?,ttl=COALESCE(?,ttl),source_class=?,confidence=?,
                   evidence_class=?,attribution_confidence=?
               WHERE id=?""",
            (
                observed_at, ttl, source_class, confidence_value,
                evidence_group, attribution_value, previous["id"],
            ),
        )
        refresh_asset_confidence(conn, int(asset_id), now=observed_at)
        return False
    conn.execute(
        """INSERT INTO observation
           (asset_id,source,source_class,key,value,confidence,evidence_class,
            attribution_confidence,evidence_ref,evidence_hash,first_seen,last_confirmed,ttl)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            asset_id, source, source_class, key, serialized, confidence_value,
            evidence_group, attribution_value, evidence_ref, digest,
            observed_at, observed_at, ttl,
        ),
    )
    refresh_asset_confidence(conn, int(asset_id), now=observed_at)
    return True


def enqueue(
    conn: sqlite3.Connection, kind: str, payload: Any = None,
    run_after: float = 0, run_id: int | None = None, *,
    max_attempts: int = 3, commit: bool = True,
) -> int:
    attempts_limit = max(1, min(int(max_attempts), 10))
    cur = conn.execute(
        """INSERT INTO task(
               kind,payload,status,run_id,run_after,attempts,max_attempts,created
           ) VALUES(?,?,'queued',?,?,0,?,?)""",
        (
            kind, json.dumps(payload or {}, ensure_ascii=False, default=str),
            run_id, float(run_after), attempts_limit, time.time(),
        ),
    )
    if commit:
        conn.commit()
    return int(cur.lastrowid)


def claim(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    kind: str | None = None,
    *,
    strict_run_id: bool = False,
    lease_seconds: float = 120.0,
    now: float | None = None,
) -> dict | None:
    """Atomically claim one eligible task with a renewable, fenced lease.

    A unique token prevents a stale worker from acknowledging work after its
    lease has expired and another worker has reclaimed the task.
    """
    savepoint = "aegis_claim_task"
    conn.execute(f"SAVEPOINT {savepoint}")
    try:
        current = time.time() if now is None else float(now)
        lease_until = current + max(30.0, min(float(lease_seconds), 3600.0))
        token = uuid.uuid4().hex
        base = ["status='queued'", "run_after<=?"]
        params: list[Any] = [current]
        if kind is not None:
            base.append("kind=?")
            params.append(kind)

        if run_id is None:
            clauses = [*base, "run_id IS NULL"]
            row = conn.execute(
                f"SELECT * FROM task WHERE {' AND '.join(clauses)} ORDER BY id LIMIT 1",
                params,
            ).fetchone()
        elif strict_run_id:
            clauses = [*base, "run_id=?"]
            row = conn.execute(
                f"SELECT * FROM task WHERE {' AND '.join(clauses)} ORDER BY id LIMIT 1",
                [*params, run_id],
            ).fetchone()
        else:
            clauses = [*base, "run_id=?"]
            row = conn.execute(
                f"SELECT * FROM task WHERE {' AND '.join(clauses)} ORDER BY id LIMIT 1",
                [*params, run_id],
            ).fetchone()
            if row is None:
                clauses = [*base, "run_id IS NULL"]
                row = conn.execute(
                    f"SELECT * FROM task WHERE {' AND '.join(clauses)} ORDER BY id LIMIT 1",
                    params,
                ).fetchone()

        if row is None:
            conn.execute(f"RELEASE SAVEPOINT {savepoint}")
            return None
        changed = conn.execute(
            """UPDATE task SET status='running',attempts=attempts+1,
               lease_until=?,heartbeat_at=?,lease_token=?,error=NULL,finished=NULL
               WHERE id=? AND status='queued' AND run_after<=?""",
            (lease_until, current, token, row["id"], current),
        ).rowcount
        if not changed:
            conn.execute(f"RELEASE SAVEPOINT {savepoint}")
            return None
        claimed = dict(row)
        claimed.update({
            "attempts": int(row["attempts"] or 0) + 1,
            "lease_until": lease_until,
            "heartbeat_at": current,
            "lease_token": token,
        })
        conn.execute(f"RELEASE SAVEPOINT {savepoint}")
        return claimed
    except Exception:
        conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
        conn.execute(f"RELEASE SAVEPOINT {savepoint}")
        raise


def heartbeat_task(
    conn: sqlite3.Connection, task_id: int, lease_token: str, *,
    lease_seconds: float = 120.0, now: float | None = None,
    commit: bool = True,
) -> bool:
    """Renew a task lease only while the caller still owns an unexpired lease.

    Set commit=False when the heartbeat must be committed atomically with
    related per-source lease updates on the same connection.
    """
    current = time.time() if now is None else float(now)
    lease_until = current + max(30.0, min(float(lease_seconds), 3600.0))
    changed = conn.execute(
        """UPDATE task SET heartbeat_at=?,lease_until=?
           WHERE id=? AND status='running' AND lease_token=?
             AND lease_until>=?""",
        (current, lease_until, int(task_id), str(lease_token), current),
    ).rowcount
    if changed and commit:
        conn.commit()
    return changed == 1


def lease_is_current(
    conn: sqlite3.Connection, task_id: int, lease_token: str, *,
    now: float | None = None,
) -> bool:
    current = time.time() if now is None else float(now)
    row = conn.execute(
        """SELECT 1 FROM task WHERE id=? AND status='running'
           AND lease_token=? AND lease_until>=?""",
        (int(task_id), str(lease_token), current),
    ).fetchone()
    return row is not None


def finish(
    conn: sqlite3.Connection, task_id: int, error: str | None = None, *,
    lease_token: str | None = None,
) -> bool:
    """Finish a task; when supplied, the lease token fences stale workers."""
    sql = """UPDATE task SET status=?,error=?,finished=?,
             lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
             WHERE id=?"""
    params: list[Any] = ["failed" if error else "done", error, time.time(), int(task_id)]
    if lease_token is not None:
        sql += " AND status='running' AND lease_token=? AND lease_until>=?"
        params.extend([str(lease_token), time.time()])
    changed = conn.execute(sql, params).rowcount
    if changed:
        conn.commit()
    return changed == 1


def setting_set(conn: sqlite3.Connection, key: str, value: Any) -> None:
    serialized = json.dumps(value, ensure_ascii=False, default=str)
    conn.execute(
        "INSERT INTO state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, serialized),
    )
    conn.execute(
        "INSERT INTO app_setting(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, serialized),
    )
    conn.commit()


def setting_get(conn: sqlite3.Connection, key: str, *, default: Any = None) -> Any:
    row = conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    if row is None:
        row = conn.execute("SELECT value FROM app_setting WHERE key=?", (key,)).fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["value"])
    except (TypeError, json.JSONDecodeError):
        return row["value"]


def store_evidence(conn: sqlite3.Connection, finding_id: int, evidence_text: str) -> int:
    digest = hashlib.sha256(evidence_text.encode("utf-8")).hexdigest()
    cur = conn.execute(
        "INSERT INTO evidence(finding_id,evidence_text,sha256,created) VALUES(?,?,?,?)",
        (finding_id, evidence_text, digest, time.time()),
    )
    conn.commit()
    return int(cur.lastrowid)


def get_evidence(conn: sqlite3.Connection, finding_id: int) -> list[str]:
    rows = conn.execute(
        "SELECT evidence_text FROM evidence WHERE finding_id=? ORDER BY id", (finding_id,)
    ).fetchall()
    return [row["evidence_text"] for row in rows]


__all__ = [
    "SCHEMA", "SCHEMA_VERSION", "connect", "init_schema", "migrate", "row_to_dict",
    "insert_asset", "insert_observation", "enqueue", "claim", "finish",
    "setting_set", "setting_get", "store_evidence", "get_evidence",
]
