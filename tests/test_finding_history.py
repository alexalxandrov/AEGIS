from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from aegis import config, db, diff, store
from aegis.api.app import create_app


def _finding_connection():
    connection = db.connect(":memory:")
    connection.execute(
        "INSERT INTO organization(name,created) VALUES('Finding history',1)"
    )
    asset_id, _ = store.upsert_asset(
        connection, 1, "domain", "history.example"
    )
    observation_id = connection.execute(
        """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
           VALUES(?,'test','marker','"observed"',1,1)""",
        (asset_id,),
    ).lastrowid
    created = diff.save(connection, [{
        "asset_id": asset_id,
        "kind": "TEST_FINDING",
        "severity": "high",
        "text": "Evidence-backed test finding",
        "obs": [observation_id],
    }])
    assert len(created) == 1
    finding_id = connection.execute(
        "SELECT id FROM finding WHERE asset_id=? AND kind='TEST_FINDING'",
        (asset_id,),
    ).fetchone()["id"]
    return connection, finding_id, asset_id, observation_id


def test_finding_insert_state_reopen_evidence_and_note_changes_are_audited():
    connection, finding_id, asset_id, observation_id = _finding_connection()
    try:
        created = connection.execute(
            "SELECT * FROM finding_event WHERE finding_id=? ORDER BY id",
            (finding_id,),
        ).fetchall()
        assert [row["event_type"] for row in created] == ["created"]
        assert json.loads(created[0]["obs_ids"]) == [observation_id]
        current = connection.execute(
            "SELECT identity_key,rule_version,occurrence_count FROM finding WHERE id=?",
            (finding_id,),
        ).fetchone()
        assert current["identity_key"]
        assert current["rule_version"] == "1"
        assert current["occurrence_count"] == 1
        assert created[0]["identity_key"] == current["identity_key"]
        assert created[0]["rule_version"] == "1"
        assert created[0]["occurrence_count"] == 1
        assert created[0]["severity"] == "high"
        assert created[0]["text"] == "Evidence-backed test finding"

        connection.execute(
            "UPDATE finding SET state='accepted',note='Operator accepted' WHERE id=?",
            (finding_id,),
        )
        connection.execute(
            "UPDATE finding SET state='open',note='Condition returned' WHERE id=?",
            (finding_id,),
        )
        second_observation = connection.execute(
            """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
               VALUES(?,'test','marker','"new evidence"',2,2)""",
            (asset_id,),
        ).lastrowid
        connection.execute(
            "UPDATE finding SET obs_ids=? WHERE id=?",
            (json.dumps([observation_id, second_observation]), finding_id),
        )
        connection.execute(
            "UPDATE finding SET note='Updated operator note' WHERE id=?",
            (finding_id,),
        )
        connection.execute(
            "UPDATE finding SET severity='critical',text='Critical detail snapshot' WHERE id=?",
            (finding_id,),
        )
        connection.execute(
            "UPDATE finding SET rule_version='2' WHERE id=?",
            (finding_id,),
        )
        connection.commit()

        events = connection.execute(
            """SELECT event_type,previous_state,new_state,obs_ids,note,
                      history_precision,severity,text,rule_version
               FROM finding_event WHERE finding_id=? ORDER BY id""",
            (finding_id,),
        ).fetchall()
        assert [row["event_type"] for row in events] == [
            "created", "state_changed", "state_changed", "evidence_updated",
            "note_updated", "details_updated", "rule_updated"
        ]
        assert (events[1]["previous_state"], events[1]["new_state"]) == ("open", "accepted")
        assert (events[2]["previous_state"], events[2]["new_state"]) == ("accepted", "open")
        assert json.loads(events[3]["obs_ids"]) == [observation_id, second_observation]
        assert events[4]["note"] == "Updated operator note"
        assert (events[5]["severity"], events[5]["text"]) == (
            "critical", "Critical detail snapshot"
        )
        assert events[5]["rule_version"] == "1"
        assert events[6]["rule_version"] == "2"
        assert (events[6]["severity"], events[6]["text"]) == (
            "critical", "Critical detail snapshot"
        )
        assert all(row["history_precision"] == "event_timestamps" for row in events)
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE finding_event SET note='tampered' WHERE finding_id=?",
                (finding_id,),
            )
        with __import__("pytest").raises(__import__("sqlite3").IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM finding_event WHERE finding_id=?",
                (finding_id,),
            )
        timestamps = connection.execute(
            "SELECT observed_at FROM finding_event WHERE finding_id=? ORDER BY id",
            (finding_id,),
        ).fetchall()
        assert [row["observed_at"] for row in timestamps] == sorted(
            row["observed_at"] for row in timestamps
        )
    finally:
        connection.close()


def test_legacy_findings_receive_one_limited_precision_snapshot_on_upgrade():
    connection, finding_id, asset_id, observation_id = _finding_connection()
    try:
        connection.execute("DROP TRIGGER IF EXISTS trg_finding_event_insert")
        connection.execute("DROP TRIGGER IF EXISTS trg_finding_event_update")
        connection.execute("DROP TABLE finding_event")
        connection.execute(
            "DELETE FROM state WHERE key='finding_history_backfill_v1'"
        )
        connection.execute(
            "UPDATE finding SET state='resolved',note='legacy state' WHERE id=?",
            (finding_id,),
        )
        connection.commit()

        db.migrate(connection)
        event = connection.execute(
            "SELECT * FROM finding_event WHERE finding_id=?",
            (finding_id,),
        ).fetchone()
        assert event["event_type"] == "legacy_snapshot"
        assert event["new_state"] == "resolved"
        assert event["history_precision"] == "legacy_state_snapshot"
        assert event["note"] == "legacy state"
        assert json.loads(event["obs_ids"]) == [observation_id]
        current = connection.execute(
            "SELECT severity,text FROM finding WHERE id=?", (finding_id,)
        ).fetchone()
        assert event["severity"] == current["severity"]
        assert event["text"] == current["text"]
        assert event["identity_key"]
        assert event["rule_version"] == "1"
        assert event["occurrence_count"] == 1

        db.migrate(connection)
        assert connection.execute(
            "SELECT COUNT(*) FROM finding_event WHERE finding_id=?",
            (finding_id,),
        ).fetchone()[0] == 1
    finally:
        connection.close()



def test_schema_v5_database_is_backed_up_before_v6_migration(tmp_path):
    database_path = tmp_path / "aegis-v5.sqlite3"
    connection = db.connect(database_path)
    connection.close()

    raw = sqlite3.connect(database_path)
    raw.execute("PRAGMA user_version=5")
    raw.commit()
    raw.close()

    migrated = db.connect(database_path)
    try:
        assert migrated.execute("PRAGMA user_version").fetchone()[0] == 13
        observation_columns = {
            row["name"] for row in migrated.execute("PRAGMA table_info(observation)")
        }
        assert "evidence_class" in observation_columns
        assert "attribution_confidence" in observation_columns
    finally:
        migrated.close()

    backup_path = tmp_path / "aegis-v5.sqlite3.pre-v5.bak"
    assert backup_path.is_file()
    backup = sqlite3.connect(backup_path)
    try:
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 5
        assert backup.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding'"
        ).fetchone() is not None
    finally:
        backup.close()



def test_schema_v2_finding_event_table_is_rebuilt_without_losing_events():
    connection, finding_id, _asset_id, observation_id = _finding_connection()
    try:
        for trigger in (
            "trg_finding_event_insert",
            "trg_finding_event_update",
            "trg_finding_event_immutable_update",
            "trg_finding_event_immutable_delete",
        ):
            connection.execute(f"DROP TRIGGER IF EXISTS {trigger}")
        connection.execute("DROP TABLE finding_event")
        connection.execute(
            """CREATE TABLE finding_event (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL,
                observed_at REAL NOT NULL,
                event_type TEXT NOT NULL CHECK(event_type IN (
                    'created','state_changed','reopened','evidence_updated',
                    'note_updated','legacy_snapshot'
                )),
                previous_state TEXT,
                new_state TEXT,
                obs_ids TEXT NOT NULL DEFAULT '[]',
                actor TEXT,
                note TEXT,
                history_precision TEXT NOT NULL DEFAULT 'event_timestamps',
                identity_key TEXT,
                rule_version TEXT NOT NULL DEFAULT '1',
                occurrence_count INTEGER NOT NULL DEFAULT 1
            )"""
        )
        connection.execute(
            """INSERT INTO finding_event(
                   id,finding_id,observed_at,event_type,new_state,obs_ids,
                   actor,note,identity_key,rule_version,occurrence_count
               ) VALUES(77,?,10,'created','open',?,'legacy-test','old row',?,'1',1)""",
            (
                finding_id, json.dumps([observation_id]),
                connection.execute(
                    "SELECT identity_key FROM finding WHERE id=?", (finding_id,)
                ).fetchone()["identity_key"],
            ),
        )
        connection.execute("PRAGMA user_version=2")
        connection.commit()

        db.migrate(connection)
        legacy = connection.execute(
            "SELECT * FROM finding_event WHERE id=77"
        ).fetchone()
        assert legacy is not None
        assert legacy["event_type"] == "created"
        assert json.loads(legacy["obs_ids"]) == [observation_id]
        assert legacy["severity"] is None
        assert legacy["text"] is None

        connection.execute(
            "UPDATE finding SET severity='critical',text='post-upgrade detail' WHERE id=?",
            (finding_id,),
        )
        connection.commit()
        latest = connection.execute(
            """SELECT event_type,severity,text
               FROM finding_event WHERE finding_id=?
               ORDER BY id DESC LIMIT 1""",
            (finding_id,),
        ).fetchone()
        assert latest["event_type"] == "details_updated"
        assert latest["severity"] == "critical"
        assert latest["text"] == "post-upgrade detail"
    finally:
        connection.close()


def test_finding_history_api_returns_state_timeline():
    old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
    try:
        with tempfile.TemporaryDirectory(prefix="aegis-finding-history-api-") as tmp, patch.dict(
            os.environ, {"AEGIS_DATA": tmp}
        ):
            config.DATA_DIR = Path(tmp)
            config.DB_PATH = Path(tmp) / "aegis.db"
            with TestClient(create_app()) as client:
                organization = client.post(
                    "/api/orgs", json={"name": "Finding history API"}
                )
                assert organization.status_code == 201
                org_id = organization.json()["id"]
                seed = client.post(
                    f"/api/orgs/{org_id}/seeds",
                    json={"kind": "domain", "value": "finding-api.example"},
                )
                assert seed.status_code == 201
                asset_id = seed.json()["asset_id"]
                other_seed = client.post(
                    f"/api/orgs/{org_id}/seeds",
                    json={"kind": "domain", "value": "other-finding-api.example"},
                )
                assert other_seed.status_code == 201
                other_asset_id = other_seed.json()["asset_id"]

                connection = db.connect()
                try:
                    foreign_observation_id = connection.execute(
                        """INSERT INTO observation(
                               asset_id,source,key,value,first_seen,last_confirmed
                           ) VALUES(?,'foreign_source','foreign_key','"foreign"',1,1)""",
                        (other_asset_id,),
                    ).lastrowid
                    observation_id = connection.execute(
                        """INSERT INTO observation(
                               asset_id,source,key,value,first_seen,last_confirmed,ttl
                           ) VALUES(?,'test','marker','"api evidence"',1,1,60)""",
                        (asset_id,),
                    ).lastrowid
                    fresh_observation_id = connection.execute(
                        """INSERT INTO observation(
                               asset_id,source,key,value,first_seen,last_confirmed,ttl
                           ) VALUES(?,'test','fresh','"fresh evidence"',?,?,3600)""",
                        (asset_id, time.time(), time.time()),
                    ).lastrowid
                    finding_id = connection.execute(
                        """INSERT INTO finding(
                               asset_id,kind,severity,state,text,obs_ids,created
                           ) VALUES(?,'API_TEST','high','open','API timeline test',?,?)""",
                        (
                            asset_id,
                            json.dumps([
                                observation_id, fresh_observation_id, foreign_observation_id
                            ]),
                            time.time(),
                        ),
                    ).lastrowid
                    connection.commit()
                finally:
                    connection.close()

                detail = client.get(f"/api/findings/{finding_id}")
                assert detail.status_code == 200
                detail_item = detail.json()
                assert detail_item["evidence_obs_ids"] == [
                    observation_id, fresh_observation_id
                ]
                assert detail_item["evidence_ids_total"] == 3
                assert detail_item["evidence_count"] == 2
                assert detail_item["evidence_refs_truncated"] is False
                assert detail_item["evidence_refs_complete"] is False
                assert detail_item["evidence_ids_invalid"] == 0
                assert detail_item["revalidation_status"] == "unknown"
                assert detail_item["needs_revalidation"] is False
                assert detail_item["evidence_sources"] == ["test"]
                refs_by_id = {
                    item["id"]: item for item in detail_item["evidence_refs"]
                }
                assert refs_by_id[observation_id] == {
                    "id": observation_id,
                    "source": "test",
                    "key": "marker",
                    "first_seen": 1.0,
                    "last_confirmed": 1.0,
                    "ttl": 60.0,
                    "expires_at": 61.0,
                    "freshness": "expired",
                }
                assert refs_by_id[fresh_observation_id]["freshness"] == "fresh"
                assert refs_by_id[fresh_observation_id]["ttl"] == 3600.0
                assert refs_by_id[fresh_observation_id]["expires_at"] > time.time()
                assert detail_item["evidence_freshness"] == "unknown"
                assert detail_item["evidence_freshness_checked_at"] >= 61
                assert [
                    item["id"] for item in detail_item["observations"]
                ] == [observation_id, fresh_observation_id]
                assert detail_item["obs_ids"] == json.dumps([
                    observation_id, fresh_observation_id, foreign_observation_id
                ])

                listing = client.get(
                    f"/api/orgs/{org_id}/findings",
                    params={"state": "all"},
                )
                assert listing.status_code == 200
                listing_item = next(
                    item for item in listing.json()["items"]
                    if item["id"] == finding_id
                )
                assert listing_item["evidence_obs_ids"] == [
                    observation_id, fresh_observation_id
                ]
                assert listing_item["evidence_freshness"] == "unknown"
                assert listing_item["revalidation_status"] == "unknown"
                assert listing_item["evidence_refs"][0]["source"] == "test"

                # Once the foreign observation ID is removed, freshness becomes
                # complete: one expired plus one fresh reference requires partial
                # revalidation, while two expired references require full recheck.
                connection = db.connect()
                try:
                    connection.execute(
                        "UPDATE finding SET obs_ids=? WHERE id=?",
                        (
                            json.dumps([observation_id, fresh_observation_id]),
                            finding_id,
                        ),
                    )
                    connection.commit()
                finally:
                    connection.close()
                partial_detail = client.get(f"/api/findings/{finding_id}").json()
                assert partial_detail["evidence_refs_complete"] is True
                assert partial_detail["evidence_freshness"] == "mixed"
                assert partial_detail["revalidation_status"] == "partial"
                assert partial_detail["needs_revalidation"] is True

                connection = db.connect()
                try:
                    connection.execute(
                        "UPDATE observation SET last_confirmed=1,ttl=60 WHERE id=?",
                        (fresh_observation_id,),
                    )
                    connection.commit()
                finally:
                    connection.close()
                expired_detail = client.get(f"/api/findings/{finding_id}").json()
                assert expired_detail["evidence_freshness"] == "expired"
                assert expired_detail["revalidation_status"] == "required"
                assert expired_detail["needs_revalidation"] is True

                changed = client.post(
                    f"/api/findings/{finding_id}/state",
                    json={"state": "resolved", "note": "Verified by operator"},
                )
                assert changed.status_code == 200

                history = client.get(
                    f"/api/findings/{finding_id}/history",
                    params={"limit": 1},
                )
                assert history.status_code == 200
                first_page = history.json()
                assert first_page["finding_id"] == finding_id
                assert [item["event_type"] for item in first_page["items"]] == ["created"]
                assert first_page["has_more"] is True
                assert first_page["items"][0]["obs_ids"] == [
                    observation_id, fresh_observation_id, foreign_observation_id
                ]
                assert first_page["items"][0]["evidence_obs_ids"] == [
                    observation_id, fresh_observation_id
                ]
                assert len(first_page["items"][0]["evidence_refs"]) == 2
                assert first_page["items"][0]["evidence_refs"][0]["source"] == "test"
                assert first_page["items"][0]["severity"] == "high"
                assert first_page["items"][0]["text"] == "API timeline test"
                assert first_page["items"][0]["classification"] == "unclassified"
                assert first_page["items"][0]["proof_class"] == "unclassified"

                second_page_response = client.get(
                    f"/api/findings/{finding_id}/history",
                    params={
                        "limit": 1,
                        "after_id": first_page["next_after_id"],
                    },
                )
                assert second_page_response.status_code == 200
                second_page = second_page_response.json()
                assert [item["event_type"] for item in second_page["items"]] == [
                    "evidence_updated"
                ]
                assert second_page["has_more"] is True
                assert second_page["items"][0]["evidence_obs_ids"] == [
                    observation_id, fresh_observation_id
                ]

                third_page_response = client.get(
                    f"/api/findings/{finding_id}/history",
                    params={
                        "limit": 1,
                        "after_id": second_page["next_after_id"],
                    },
                )
                assert third_page_response.status_code == 200
                third_page = third_page_response.json()
                assert [item["event_type"] for item in third_page["items"]] == [
                    "state_changed"
                ]
                assert third_page["has_more"] is False
                assert third_page["items"][0]["previous_state"] == "open"
                assert third_page["items"][0]["new_state"] == "resolved"
                assert third_page["items"][0]["note"] == "Verified by operator"
                assert second_page["items"][0]["severity"] == "high"
                assert second_page["items"][0]["text"] == "API timeline test"

                latest_history = client.get(
                    f"/api/findings/{finding_id}/history",
                    params={"order": "desc", "limit": 1},
                )
                assert latest_history.status_code == 200
                latest_page = latest_history.json()
                assert latest_page["order"] == "desc"
                assert [item["event_type"] for item in latest_page["items"]] == [
                    "state_changed"
                ]
                assert latest_page["has_more"] is True
                prior_history = client.get(
                    f"/api/findings/{finding_id}/history",
                    params={
                        "order": "desc",
                        "limit": 1,
                        "before_id": latest_page["next_before_id"],
                    },
                )
                assert prior_history.status_code == 200
                prior_page = prior_history.json()
                assert [item["event_type"] for item in prior_page["items"]] == [
                    "evidence_updated"
                ]
                assert prior_page["has_more"] is True
                oldest_history = client.get(
                    f"/api/findings/{finding_id}/history",
                    params={
                        "order": "desc",
                        "limit": 1,
                        "before_id": prior_page["next_before_id"],
                    },
                )
                assert oldest_history.status_code == 200
                oldest_page = oldest_history.json()
                assert [item["event_type"] for item in oldest_page["items"]] == [
                    "created"
                ]
                assert oldest_page["has_more"] is False
    finally:
        config.DB_PATH = old_db_path
        config.DATA_DIR = old_data_dir
