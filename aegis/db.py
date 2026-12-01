# aegis/db.py
"""SQLite helper functions for the AEGIS framework.

The database contains four tables used by the core engine:

* ``asset`` – unique assets (domain, IP, subdomain, etc.)
* ``observation`` – raw observations made by tentacles
* ``finding`` – structured findings produced by the AI analyst
* ``state`` – key/value store for arbitrary engine state (e.g. current plan index)

All functions are intentionally lightweight – the engine owns a single
connection and keeps it open for the duration of a run.
"""

import sqlite3
import json

from pathlib import Path
from .config import DB_PATH, DATA_DIR
from typing import Iterable, Tuple, Any

# ---------------------------------------------------------------------------
# Connection helpers
# ---------------------------------------------------------------------------

def connect(db_path: Path | None = None) -> sqlite3.Connection:
    """Return a sqlite3 connection to *db_path*.

    If *db_path* is ``None`` the default path from :mod:`aegis.config`
    is used.  The database schema is automatically initialised the first
    time a connection is created.
    """
    db_path = db_path or DB_PATH
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    # Ensure tables exist on first connection
    init_schema(conn)
    return conn

# ---------------------------------------------------------------------------
# Schema creation
# ---------------------------------------------------------------------------

def init_schema(conn: sqlite3.Connection) -> None:
    """Create all tables if they do not already exist.

    The schema is intentionally minimal; it can be expanded later if the
    project grows.
    """
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS asset (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            scope TEXT,
            UNIQUE(org_id, kind, value)
        );

        CREATE TABLE IF NOT EXISTS observation (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id INTEGER NOT NULL,
            source TEXT NOT NULL,
            key TEXT NOT NULL,
            value TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(asset_id, source, key)
        );

        CREATE TABLE IF NOT EXISTS finding (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id INTEGER NOT NULL,
            type TEXT NOT NULL,
            description TEXT,
            confidence REAL,
            evidence TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS state (
            key TEXT PRIMARY KEY,
            value TEXT
        );

        CREATE TABLE IF NOT EXISTS task (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            payload TEXT,
            status TEXT NOT NULL,
            run_id INTEGER,
            run_after INTEGER,
            error TEXT,
            finished REAL
        );

        -- Tables used by the job scheduler.
        CREATE TABLE IF NOT EXISTS scan_run (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER,
            mode TEXT,
            status TEXT,
            stage TEXT,
            sources_json TEXT,
            stats_json TEXT,
            created REAL,
            progress_done INTEGER,
            progress_total INTEGER,
            cancel_requested INTEGER DEFAULT 0,
            finished REAL,
            error TEXT
        );

        CREATE TABLE IF NOT EXISTS scan_task (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER,
            source TEXT,
            status TEXT,
            message TEXT,
            started REAL,
            finished REAL
        );
        """
    )
    conn.commit()


# ---------------------------------------------------------------------------
# Simple helpers for asset/observation CRUD
# ---------------------------------------------------------------------------

def insert_asset(conn: sqlite3.Connection, org_id: int, kind: str, value: str, scope: str | None = None) -> Tuple[int, bool]:
    """Insert an asset and return ``(id, is_new)``."""
    cur = conn.cursor()
    cur.execute(
        "INSERT OR IGNORE INTO asset (org_id, kind, value, scope) VALUES (?, ?, ?, ?)",
        (org_id, kind, value, scope),
    )
    conn.commit()
    cur.execute("SELECT id FROM asset WHERE org_id=? AND kind=? AND value=?", (org_id, kind, value))
    row = cur.fetchone()
    return row["id"], cur.rowcount == 1


def insert_observation(conn: sqlite3.Connection, asset_id: int, source: str, key: str, value: str) -> None:
    """Persist a single observation."""
    conn.execute(
        "INSERT OR REPLACE INTO observation (asset_id, source, key, value) VALUES (?, ?, ?, ?)",
        (asset_id, source, key, value),
    )
    conn.commit()



# ---------------------------------------------------------------------------
# Task queue helpers
# ---------------------------------------------------------------------------

def enqueue(conn: sqlite3.Connection, kind: str, payload: dict, run_after: int = 0, run_id: int | None = None) -> int:
    """Insert a new task and return its ID.

    *kind* – name of the task (e.g. ``"scan"``).
    *payload* – JSON‑serialisable dictionary with task data.
    *run_after* – epoch timestamp when the task may start.  Defaults to 0
    (immediate).
    *run_id* – optional job run identifier.
    """
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO task (kind, payload, status, run_id, run_after)
           VALUES (?, ?, 'queued', ?, ?)""",
        (kind, json.dumps(payload), run_id, run_after),
    )
    conn.commit()
    return cur.lastrowid


def claim(conn: sqlite3.Connection) -> dict | None:
    """Atomically claim the oldest queued task.

    Returns a plain dict with the task data or ``None`` if no task
    is queued.
    """
    cur = conn.cursor()
    cur.execute("SELECT * FROM task WHERE status='queued' ORDER BY id LIMIT 1")
    row = cur.fetchone()
    if not row:
        return None
    cur.execute("UPDATE task SET status='running' WHERE id=?", (row["id"],))
    conn.commit()
    return dict(row)


def finish(conn: sqlite3.Connection, task_id: int, *, error: str | None = None) -> None:
    """Mark a task as finished.

    If *error* is provided the task is marked ``failed`` and the error
    string is stored; otherwise it is marked ``done``.
    """
    status = "failed" if error else "done"
    cur = conn.cursor()
    cur.execute(
        """UPDATE task SET status=?, error=?, finished=CURRENT_TIMESTAMP
           WHERE id=?""",
        (status, error, task_id),
    )
    conn.commit()


def setting_set(conn: sqlite3.Connection, key: str, value: dict) -> None:
    """Persist a JSON value in the key/value store."""
    cur = conn.cursor()
    cur.execute(
        """INSERT OR REPLACE INTO state (key, value) VALUES (?, ?)""",
        (key, json.dumps(value)),
    )
    conn.commit()


def setting_get(conn: sqlite3.Connection, key: str, *, default: Any | None = None) -> Any | None:
    cur = conn.cursor()
    cur.execute("SELECT value FROM state WHERE key=?", (key,))
    row = cur.fetchone()
    if not row:
        return default
    return json.loads(row["value"])


def row_to_dict(row: sqlite3.Row) -> dict:
    """Convert a ``sqlite3.Row`` to a plain ``dict``.

    ``row_factory`` already returns a mapping; this helper just casts to
    ``dict`` for type safety.
    """
    return dict(row)

