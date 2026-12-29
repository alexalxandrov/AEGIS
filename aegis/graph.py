"""Temporal graph storage and as-of reconstruction utilities."""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any


class Graph:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self._create_tables()

    def _create_tables(self) -> None:
        # Use individual execute calls: executescript() commits an open SQLite
        # transaction before running DDL, which could split a core-edge upsert
        # from its corresponding history event.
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
        # Backfill legacy/current edges once so that the time machine can
        # reconstruct relationships recorded before event history existed.
        edge_table = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='edge'"
        ).fetchone()
        if edge_table:
            self.conn.execute(
                """INSERT INTO graph_edge_event(src,dst,rel,observed_at,active,confidence,obs_ids)
                   SELECT edge.src,edge.dst,edge.rel,
                          COALESCE(edge.last_seen,edge.first_seen,0),1,
                          COALESCE(edge.confidence,0.5),COALESCE(edge.obs_ids,'[]')
                   FROM edge
                   WHERE NOT EXISTS (
                       SELECT 1 FROM graph_edge_event event
                       WHERE event.src=edge.src AND event.dst=edge.dst AND event.rel=edge.rel
                   )"""
            )

    def add_edge(
        self, src: int, dst: int, rel: str, *, confidence: float = 0.5,
        obs_ids: list[int] | None = None, observed_at: float | None = None,
    ) -> None:
        """Record an edge sighting and update its latest-known timestamp."""
        timestamp = time.time() if observed_at is None else float(observed_at)
        confidence = max(0.0, min(1.0, float(confidence)))
        evidence = json.dumps(sorted({int(value) for value in (obs_ids or [])}), separators=(",", ":"))
        self.conn.execute(
            """INSERT INTO graph_edge_history(src,dst,rel,first_seen,last_seen)
               VALUES(?,?,?,?,?)
               ON CONFLICT(src,dst,rel) DO UPDATE SET last_seen=MAX(last_seen,excluded.last_seen)""",
            (src, dst, rel, timestamp, timestamp),
        )
        self.conn.execute(
            """INSERT INTO graph_edge_event(src,dst,rel,observed_at,active,confidence,obs_ids)
               VALUES(?,?,?,?,1,?,?)""",
            (src, dst, rel, timestamp, confidence, evidence),
        )
        self.conn.commit()

    def remove_edge(self, src: int, dst: int, rel: str, *, observed_at: float | None = None) -> None:
        """Record that a previously observed relation is no longer present."""
        timestamp = time.time() if observed_at is None else float(observed_at)
        current = self.conn.execute(
            "SELECT 1 FROM edge WHERE src=? AND dst=? AND rel=?", (src, dst, rel)
        ).fetchone()
        latest = self.conn.execute(
            """SELECT active FROM graph_edge_event
               WHERE src=? AND dst=? AND rel=?
               ORDER BY observed_at DESC,id DESC LIMIT 1""",
            (src, dst, rel),
        ).fetchone()
        # Only an edge whose latest temporal state is active can be removed.
        # Looking for any historical active row would append another tombstone
        # on every repeated remove call.
        if not current and (latest is None or not bool(latest["active"])):
            return
        self.conn.execute(
            """INSERT INTO graph_edge_event(src,dst,rel,observed_at,active)
               VALUES(?,?,?,?,0)""",
            (src, dst, rel, timestamp),
        )
        self.conn.execute("DELETE FROM edge WHERE src=? AND dst=? AND rel=?", (src, dst, rel))
        self.conn.commit()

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
            except (TypeError, ValueError):
                item["obs_ids"] = []
            result.append(item)
        return result


__all__ = ["Graph"]