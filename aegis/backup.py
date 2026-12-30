"""Safe SQLite backup/restore helpers using the SQLite online backup API.

Both operations write to a new destination via a temporary sibling file, verify
integrity and foreign keys, and atomically publish only a verified database.
"""
from __future__ import annotations

import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any


def _validate_database(path: Path) -> dict[str, Any]:
    connection = sqlite3.connect(path)
    try:
        integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
        foreign_key_violations = connection.execute("PRAGMA foreign_key_check").fetchall()
        schema_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if integrity.lower() != "ok":
            raise sqlite3.DatabaseError(f"integrity_check failed: {integrity}")
        if foreign_key_violations:
            raise sqlite3.DatabaseError(
                f"foreign_key_check returned {len(foreign_key_violations)} violation(s)"
            )
        return {
            "integrity": integrity,
            "foreign_key_violations": len(foreign_key_violations),
            "schema_version": schema_version,
        }
    finally:
        connection.close()


def _prepare_paths(source: str | Path, destination: str | Path) -> tuple[Path, Path]:
    src = Path(source).expanduser().resolve()
    dst = Path(destination).expanduser().resolve()
    if src == dst:
        raise ValueError("source and destination must be different files")
    if not src.is_file():
        raise FileNotFoundError(f"SQLite source does not exist: {src}")
    if dst.exists():
        raise FileExistsError(f"destination already exists: {dst}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    return src, dst


def _publish_verified_copy(source: Path, destination: Path) -> dict[str, Any]:
    temporary = destination.with_name(
        f".{destination.name}.tmp-{uuid.uuid4().hex}"
    )
    try:
        source_connection = sqlite3.connect(source)
        destination_connection = sqlite3.connect(temporary)
        try:
            source_connection.backup(destination_connection, pages=256, sleep=0.05)
            destination_connection.commit()
        finally:
            destination_connection.close()
            source_connection.close()

        verification = _validate_database(temporary)
        # A hard-link publish is atomic and fails rather than overwriting a file
        # created concurrently after the initial existence check.
        os.link(temporary, destination)
        temporary.unlink()
        try:
            directory_fd = os.open(destination.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # Directory fsync is not supported on every platform/filesystem.
            pass
        return {
            "destination": str(destination),
            "size_bytes": destination.stat().st_size,
            "created": time.time(),
            **verification,
        }
    except Exception:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def backup_database(
    source: str | Path, destination: str | Path
) -> dict[str, Any]:
    """Create a consistent SQLite backup without touching the live source."""
    src, dst = _prepare_paths(source, destination)
    source_check = _validate_database(src)
    result = _publish_verified_copy(src, dst)
    return {
        "operation": "backup",
        "source": str(src),
        **result,
        "source_schema_version": source_check["schema_version"],
    }


def restore_database(
    backup: str | Path, destination: str | Path
) -> dict[str, Any]:
    """Restore a backup to a new path; existing files are never overwritten."""
    src, dst = _prepare_paths(backup, destination)
    backup_check = _validate_database(src)
    result = _publish_verified_copy(src, dst)
    return {
        "operation": "restore",
        "backup": str(src),
        **result,
        "backup_schema_version": backup_check["schema_version"],
    }
