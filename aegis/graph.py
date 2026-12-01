"""Graph storage and history utilities.

The module defines a small helper class that manages an SQLite connection and
creates a table for storing edge history.  It is intentionally lightweight –
the project can grow the graph logic later without refactoring this file.
"""

import sqlite3
import time
from typing import Tuple


class Graph:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self._create_tables()

    def _create_tables(self) -> None:
        """Create the graph edge history table if it does not exist."""
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS graph_edge_history (
                id INTEGER PRIMARY KEY,
                src INTEGER NOT NULL,
                dst INTEGER NOT NULL,
                rel TEXT NOT NULL,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                UNIQUE(src, dst, rel)
            );
            """
        )

    def add_edge(self, src: int, dst: int, rel: str) -> None:
        """Insert or update an edge in the history table.

        Parameters
        ----------
        src : int
            Source asset ID.
        dst : int
            Destination asset ID.
        rel : str
            Relationship type.
        """
        t = time.time()
        self.conn.execute(
            """
            INSERT OR IGNORE INTO graph_edge_history (src, dst, rel, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            (src, dst, rel, t, t),
        )
        self.conn.execute(
            """
            UPDATE graph_edge_history SET last_seen = ?
            WHERE src = ? AND dst = ? AND rel = ?
            """,
            (t, src, dst, rel),
        )
        self.conn.commit()
