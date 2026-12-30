"""Temporal graph storage and as-of reconstruction utilities."""
from __future__ import annotations

import base64
import json
import math
import sqlite3
import time
from typing import Any


class Graph:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self._create_tables()

    def _create_tables(self) -> None:
        # Use individual execute calls: executescript() commits an open SQLite
        # transaction before running DDL, which could split a graph write.
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS graph_edge_history (
                id INTEGER PRIMARY KEY,
                src INTEGER NOT NULL,
                dst INTEGER NOT NULL,
                rel TEXT NOT NULL,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                UNIQUE(src, dst, rel)
            )"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS graph_edge_event (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src INTEGER NOT NULL,
                dst INTEGER NOT NULL,
                rel TEXT NOT NULL,
                observed_at REAL NOT NULL,
                active INTEGER NOT NULL CHECK(active IN (0,1)),
                confidence REAL NOT NULL DEFAULT 0.5,
                obs_ids TEXT NOT NULL DEFAULT '[]'
            )"""
        )
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS ix_graph_edge_event_lookup
               ON graph_edge_event(src,dst,rel,observed_at,id)"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS graph_asset_event (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id INTEGER NOT NULL,
                observed_at REAL NOT NULL,
                event_type TEXT NOT NULL CHECK(
                    event_type IN ('created','observed','disappeared','reappeared','retired')
                ),
                active INTEGER NOT NULL CHECK(active IN (0,1)),
                reason TEXT,
                history_precision TEXT NOT NULL DEFAULT 'observed'
            )"""
        )
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS ix_graph_asset_event_lookup
               ON graph_asset_event(asset_id,observed_at,id)"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS graph_history_state (
                key TEXT PRIMARY KEY,
                completed_at REAL NOT NULL
            )"""
        )
        asset_table = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='asset'"
        ).fetchone()
        if asset_table:
            self.conn.execute(
                """CREATE TRIGGER IF NOT EXISTS trg_graph_asset_created
                   AFTER INSERT ON asset
                   BEGIN
                       INSERT INTO graph_asset_event(
                           asset_id,observed_at,event_type,active,reason,history_precision
                       ) VALUES(
                           NEW.id,
                           COALESCE(NEW.first_seen,CAST(strftime('%s','now') AS REAL)),
                           'created',1,'Asset row inserted','observed'
                       );
                   END"""
            )
        self._backfill_legacy_assets()
        self._backfill_legacy_edges()

    def _backfill_legacy_assets(self) -> None:
        """Seed a clearly marked, lower-precision lifecycle for pre-event assets."""
        exists = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='asset'"
        ).fetchone()
        if not exists:
            return
        completed = self.conn.execute(
            "SELECT 1 FROM graph_history_state WHERE key='asset_lifecycle_v1'"
        ).fetchone()
        if completed:
            return
        rows = self.conn.execute(
            """SELECT asset.id,asset.first_seen,asset.last_seen,asset.is_alive
               FROM asset
               WHERE NOT EXISTS (
                   SELECT 1 FROM graph_asset_event event
                   WHERE event.asset_id=asset.id
               )
               ORDER BY asset.id"""
        ).fetchall()
        backfill_at = time.time()
        for row in rows:
            created_at = row["first_seen"]
            if created_at is None:
                created_at = row["last_seen"]
            if created_at is None:
                created_at = backfill_at
            self.conn.execute(
                """INSERT INTO graph_asset_event(
                       asset_id,observed_at,event_type,active,reason,history_precision
                   ) VALUES(?,?,'created',1,?,'legacy_backfill')""",
                (
                    row["id"], float(created_at),
                    "Created from legacy asset.first_seen; earlier lifecycle is unavailable",
                ),
            )
            if not bool(row["is_alive"]):
                # Legacy storage has no disappearance timestamp. Record the
                # known current state now rather than inventing an old date.
                self.conn.execute(
                    """INSERT INTO graph_asset_event(
                           asset_id,observed_at,event_type,active,reason,history_precision
                       ) VALUES(?,?,'disappeared',0,?,'legacy_state_snapshot')""",
                    (
                        row["id"], backfill_at,
                        "Legacy is_alive=0; exact disappearance time is unavailable",
                    ),
                )
        self.conn.execute(
            "INSERT OR REPLACE INTO graph_history_state(key,completed_at) VALUES('asset_lifecycle_v1',?)",
            (backfill_at,),
        )

    def _backfill_legacy_edges(self) -> None:
        """Backfill current relationships recorded before temporal events existed."""
        edge_table = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='edge'"
        ).fetchone()
        if not edge_table:
            return
        completed = self.conn.execute(
            "SELECT 1 FROM graph_history_state WHERE key='edge_history_v1'"
        ).fetchone()
        if completed:
            return
        self.conn.execute(
            """INSERT INTO graph_edge_event(
                   src,dst,rel,observed_at,active,confidence,obs_ids
               )
               SELECT edge.src,edge.dst,edge.rel,
                      COALESCE(edge.last_seen,edge.first_seen,0),1,
                      COALESCE(edge.confidence,0.5),COALESCE(edge.obs_ids,'[]')
               FROM edge
               WHERE NOT EXISTS (
                   SELECT 1 FROM graph_edge_event event
                   WHERE event.src=edge.src AND event.dst=edge.dst AND event.rel=edge.rel
               )"""
        )
        self.conn.execute(
            "INSERT OR REPLACE INTO graph_history_state(key,completed_at) VALUES('edge_history_v1',?)",
            (time.time(),),
        )

    def record_asset_event(
        self,
        asset_id: int,
        event_type: str,
        *,
        observed_at: float | None = None,
        reason: str | None = None,
        history_precision: str = "observed",
        commit: bool = False,
    ) -> bool:
        """Append an asset lifecycle transition without inventing implicit absence.

        Returns False for duplicate state transitions, stale out-of-order
        events, or observations coalesced within the same one-second burst.
        By default, the caller owns the surrounding transaction.
        """
        states = {
            "created": 1, "observed": 1, "reappeared": 1,
            "disappeared": 0, "retired": 0,
        }
        if event_type not in states:
            raise ValueError(f"Unsupported asset lifecycle event: {event_type}")
        active = states[event_type]
        timestamp = time.time() if observed_at is None else float(observed_at)
        latest = self.conn.execute(
            """SELECT active,event_type,observed_at FROM graph_asset_event
               WHERE asset_id=? ORDER BY observed_at DESC,id DESC LIMIT 1""",
            (int(asset_id),),
        ).fetchone()
        if latest is not None:
            latest_at = float(latest["observed_at"])
            if timestamp < latest_at:
                # Delayed evidence must not rewrite a newer lifecycle state.
                return False
            if event_type != "observed" and int(latest["active"]) == active:
                return False
            if (
                event_type == "observed"
                and int(latest["active"]) == 1
                and timestamp - latest_at < 1.0
            ):
                # Coalesce duplicate positive sightings within the same timestamp burst.
                return False
        changed = self.conn.execute(
            """INSERT INTO graph_asset_event(
                   asset_id,observed_at,event_type,active,reason,history_precision
               ) VALUES(?,?,?,?,?,?)""",
            (
                int(asset_id), timestamp, event_type, active,
                (str(reason).strip()[:1000] if reason else None),
                str(history_precision)[:40],
            ),
        ).rowcount
        if commit and changed:
            self.conn.commit()
        return changed == 1

    def assets_at(
        self,
        timestamp: float,
        *,
        org_id: int | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Reconstruct assets known to be active at a Unix timestamp."""
        query = """SELECT asset.id,asset.org_id,asset.kind,asset.value,
                          COALESCE(
                              (SELECT decision.old_scope FROM scope_decision AS decision
                               WHERE decision.asset_id=asset.id AND decision.created>?
                               ORDER BY decision.created ASC,decision.id ASC LIMIT 1),
                              asset.scope
                          ) AS scope,
                          asset.first_seen,event.observed_at AS last_seen,
                          event.event_type AS lifecycle_event,
                          event.observed_at AS lifecycle_observed_at,
                          event.reason AS lifecycle_reason,
                          event.history_precision
                   FROM graph_asset_event AS event
                   JOIN asset ON asset.id=event.asset_id
                   WHERE event.id=(
                       SELECT latest.id FROM graph_asset_event AS latest
                       WHERE latest.asset_id=event.asset_id
                         AND latest.observed_at<=?
                       ORDER BY latest.observed_at DESC,latest.id DESC LIMIT 1
                   ) AND event.active=1"""
        params: list[Any] = [float(timestamp), float(timestamp)]
        if org_id is not None:
            query += " AND asset.org_id=?"
            params.append(int(org_id))
        query += " ORDER BY asset.id"
        if limit is not None:
            bounded_limit = max(1, min(int(limit), 10000))
            query += " LIMIT ?"
            params.append(bounded_limit)
        rows = self.conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _encode_event_cursor(observed_at: float, entity_type: str, event_id: int) -> str:
        payload = json.dumps(
            {"v": 1, "at": float(observed_at), "type": entity_type, "id": int(event_id)},
            separators=(",", ":"),
        ).encode("utf-8")
        return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")

    @staticmethod
    def _decode_event_cursor(cursor: str) -> tuple[float, str, int]:
        try:
            padded = cursor + ("=" * (-len(cursor) % 4))
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
            timestamp = float(payload["at"])
            entity_type = str(payload["type"])
            event_id = int(payload["id"])
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid temporal graph cursor") from exc
        if (
            payload.get("v") != 1
            or not math.isfinite(timestamp)
            or entity_type not in {"asset", "edge"}
            or event_id < 1
        ):
            raise ValueError("Invalid temporal graph cursor")
        return timestamp, entity_type, event_id

    def events_between(
        self,
        org_id: int,
        from_at: float,
        to_at: float,
        *,
        limit: int = 100,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """Return ordered asset/edge events in (from_at, to_at] using keyset paging."""
        start = float(from_at)
        end = float(to_at)
        if not math.isfinite(start) or not math.isfinite(end) or start >= end:
            raise ValueError("from_at must be finite and earlier than to_at")
        bounded_limit = max(1, min(int(limit), 1000))
        query = """SELECT * FROM (
            SELECT
                'asset' AS entity_type,
                event.id AS event_id,
                event.observed_at AS observed_at,
                event.event_type AS event_name,
                event.asset_id AS asset_id,
                asset.kind AS asset_kind,
                asset.value AS asset_value,
                NULL AS src,
                NULL AS dst,
                NULL AS rel,
                NULL AS confidence,
                NULL AS obs_ids,
                event.active AS active,
                event.reason AS reason,
                NULL AS src_value,
                NULL AS dst_value
            FROM graph_asset_event AS event
            JOIN asset ON asset.id=event.asset_id
            WHERE asset.org_id=? AND event.observed_at>? AND event.observed_at<=?

            UNION ALL

            SELECT
                'edge' AS entity_type,
                event.id AS event_id,
                event.observed_at AS observed_at,
                CASE WHEN event.active=1 THEN 'edge_added' ELSE 'edge_removed' END AS event_name,
                NULL AS asset_id,
                NULL AS asset_kind,
                NULL AS asset_value,
                event.src AS src,
                event.dst AS dst,
                event.rel AS rel,
                event.confidence AS confidence,
                event.obs_ids AS obs_ids,
                event.active AS active,
                NULL AS reason,
                src_asset.value AS src_value,
                dst_asset.value AS dst_value
            FROM graph_edge_event AS event
            JOIN asset AS src_asset ON src_asset.id=event.src
            JOIN asset AS dst_asset ON dst_asset.id=event.dst
            WHERE src_asset.org_id=? AND dst_asset.org_id=?
              AND event.observed_at>? AND event.observed_at<=?
        ) AS combined"""
        params: list[Any] = [int(org_id), start, end, int(org_id), int(org_id), start, end]
        if cursor:
            cursor_at, cursor_type, cursor_id = self._decode_event_cursor(cursor)
            if cursor_at < start or cursor_at > end:
                raise ValueError("Temporal graph cursor is outside the requested time range")
            query += """ WHERE (
                observed_at>? OR
                (observed_at=? AND entity_type>?) OR
                (observed_at=? AND entity_type=? AND event_id>?)
            )"""
            params.extend([
                cursor_at, cursor_at, cursor_type,
                cursor_at, cursor_type, cursor_id,
            ])
        query += " ORDER BY observed_at ASC,entity_type ASC,event_id ASC LIMIT ?"
        params.append(bounded_limit + 1)
        rows = self.conn.execute(query, params).fetchall()
        has_more = len(rows) > bounded_limit
        items = []
        for row in rows[:bounded_limit]:
            item = dict(row)
            if item.get("obs_ids") is not None:
                try:
                    item["obs_ids"] = json.loads(item["obs_ids"] or "[]")
                except (TypeError, ValueError, json.JSONDecodeError):
                    item["obs_ids"] = []
            items.append(item)
        next_cursor = None
        if has_more and items:
            last = items[-1]
            next_cursor = self._encode_event_cursor(
                last["observed_at"], last["entity_type"], last["event_id"]
            )
        return {
            "org_id": int(org_id),
            "from_at": start,
            "to_at": end,
            "items": items,
            "limit": bounded_limit,
            "has_more": has_more,
            "next_cursor": next_cursor,
        }

    def add_edge(
        self, src: int, dst: int, rel: str, *, confidence: float = 0.5,
        obs_ids: list[int] | None = None, observed_at: float | None = None,
        commit: bool = True,
    ) -> None:
        """Record an edge sighting and update its latest-known timestamp."""
        timestamp = time.time() if observed_at is None else float(observed_at)
        confidence = max(0.0, min(1.0, float(confidence)))
        evidence = json.dumps(
            sorted({int(value) for value in (obs_ids or [])}),
            separators=(",", ":"),
        )
        self.conn.execute(
            """INSERT INTO graph_edge_history(src,dst,rel,first_seen,last_seen)
               VALUES(?,?,?,?,?)
               ON CONFLICT(src,dst,rel) DO UPDATE SET
                   last_seen=MAX(last_seen,excluded.last_seen)""",
            (src, dst, rel, timestamp, timestamp),
        )
        self.conn.execute(
            """INSERT INTO graph_edge_event(
                   src,dst,rel,observed_at,active,confidence,obs_ids
               ) VALUES(?,?,?,?,1,?,?)""",
            (src, dst, rel, timestamp, confidence, evidence),
        )
        if commit:
            self.conn.commit()

    def remove_edge(
        self,
        src: int,
        dst: int,
        rel: str,
        *,
        observed_at: float | None = None,
        obs_ids: list[int] | None = None,
        commit: bool = True,
    ) -> bool:
        """Record that a previously observed relation is no longer present."""
        timestamp = time.time() if observed_at is None else float(observed_at)
        current = self.conn.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel=?",
            (src, dst, rel),
        ).fetchone()
        latest = self.conn.execute(
            """SELECT active FROM graph_edge_event
               WHERE src=? AND dst=? AND rel=?
               ORDER BY observed_at DESC,id DESC LIMIT 1""",
            (src, dst, rel),
        ).fetchone()
        if not current and (latest is None or not bool(latest["active"])):
            return False
        evidence = json.dumps(
            sorted({int(value) for value in (obs_ids or [])}),
            separators=(",", ":"),
        )
        self.conn.execute(
            """INSERT INTO graph_edge_event(
                   src,dst,rel,observed_at,active,obs_ids
               ) VALUES(?,?,?,?,0,?)""",
            (src, dst, rel, timestamp, evidence),
        )
        self.conn.execute(
            "DELETE FROM edge WHERE src=? AND dst=? AND rel=?",
            (src, dst, rel),
        )
        if commit:
            self.conn.commit()
        return True

    def edges_at(self, timestamp: float) -> list[dict[str, Any]]:
        """Reconstruct the set of active edges at a Unix timestamp."""
        rows = self.conn.execute(
            """SELECT event.src,event.dst,event.rel,event.observed_at,
                      event.confidence,event.obs_ids
               FROM graph_edge_event AS event
               WHERE event.id=(
                   SELECT latest.id FROM graph_edge_event AS latest
                   WHERE latest.src=event.src AND latest.dst=event.dst
                     AND latest.rel=event.rel AND latest.observed_at<=?
                   ORDER BY latest.observed_at DESC,latest.id DESC LIMIT 1
               ) AND event.active=1
               ORDER BY event.src,event.rel,event.dst""",
            (float(timestamp),),
        ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try:
                item["obs_ids"] = json.loads(item.get("obs_ids") or "[]")
            except (TypeError, ValueError, json.JSONDecodeError):
                item["obs_ids"] = []
            result.append(item)
        return result


__all__ = ["Graph"]
