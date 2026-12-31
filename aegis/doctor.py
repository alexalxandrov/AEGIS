"""Read-only diagnostics for a local AEGIS installation.

Network and Ollama probes are opt-in. Database inspection uses a read-only
SQLite connection and does not run migrations or modify user data.
"""
from __future__ import annotations

import importlib.util
import json
import ipaddress
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.request import urlopen

from . import config
from .db import SCHEMA_VERSION

REQUIRED_TABLES = {
    "organization", "asset", "observation", "finding", "task",
    "scan_run", "scan_task", "source_health",
}


def _is_loopback_bind_host(host: str) -> bool:
    value = str(host or "").strip().casefold()
    if value == "localhost":
        return True
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _check(name: str, status: str, detail: str, *, critical: bool = False) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "detail": str(detail)[:500],
        "critical": bool(critical),
    }


def run_doctor(
    *,
    database_path: str | Path | None = None,
    data_dir: str | Path | None = None,
    check_network: bool = False,
    check_ollama: bool = False,
) -> dict[str, Any]:
    db_path = Path(database_path or config.DB_PATH).expanduser().resolve()
    directory = Path(data_dir or config.DATA_DIR).expanduser().resolve()
    checks: list[dict[str, Any]] = []

    checks.append(_check(
        "python",
        "ok" if sys.version_info >= (3, 11) else "warning",
        f"Python {sys.version.split()[0]} (CI-supported baseline: 3.11+)",
    ))
    bind_host = str(config.BIND_HOST)
    bind_is_loopback = _is_loopback_bind_host(bind_host)
    checks.append(_check(
        "api_bind",
        "ok" if bind_is_loopback else "warning",
        (
            f"API bind {bind_host!r} is loopback-only."
            if bind_is_loopback else
            f"API bind {bind_host!r} is non-loopback and AEGIS has no built-in authentication. "
            "Use only behind a trusted private network/tunnel, firewall and external auth boundary."
        ),
    ))
    missing = [
        package for package in ("fastapi", "pydantic", "uvicorn")
        if importlib.util.find_spec(package) is None
    ]
    checks.append(_check(
        "runtime_dependencies",
        "ok" if not missing else "fail",
        "All core runtime packages are importable."
        if not missing else "Missing: " + ", ".join(missing),
        critical=bool(missing),
    ))

    if not directory.is_dir():
        checks.append(_check(
            "data_directory", "fail", f"Directory does not exist: {directory}",
            critical=True,
        ))
    else:
        try:
            with tempfile.NamedTemporaryFile(
                prefix=".aegis-doctor-", dir=directory, delete=True
            ) as probe:
                probe.write(b"AEGIS doctor write test")
                probe.flush()
            checks.append(_check(
                "data_directory", "ok", f"Directory exists and is writable: {directory}"
            ))
        except OSError as exc:
            checks.append(_check(
                "data_directory", "fail",
                f"Directory is not writable: {type(exc).__name__}: {exc}",
                critical=True,
            ))

    if not db_path.is_file():
        checks.append(_check(
            "sqlite_file", "fail", f"Database file does not exist: {db_path}",
            critical=True,
        ))
    else:
        try:
            uri = db_path.as_uri() + "?mode=ro"
            connection = sqlite3.connect(uri, uri=True, timeout=5)
            connection.row_factory = sqlite3.Row
            try:
                integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
                checks.append(_check(
                    "sqlite_integrity",
                    "ok" if integrity.lower() == "ok" else "fail",
                    integrity,
                    critical=integrity.lower() != "ok",
                ))
                fk_violations = connection.execute("PRAGMA foreign_key_check").fetchall()
                checks.append(_check(
                    "sqlite_foreign_keys",
                    "ok" if not fk_violations else "fail",
                    f"{len(fk_violations)} foreign-key violation(s)",
                    critical=bool(fk_violations),
                ))
                version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                checks.append(_check(
                    "sqlite_schema",
                    "ok" if version == SCHEMA_VERSION else "warning",
                    f"Database schema v{version}; application schema v{SCHEMA_VERSION}. "
                    + ("Up to date." if version == SCHEMA_VERSION else "A normal application startup may need to apply migrations."),
                ))
                tables = {
                    str(row[0]) for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                missing_tables = sorted(REQUIRED_TABLES - tables)
                checks.append(_check(
                    "core_tables",
                    "ok" if not missing_tables else "fail",
                    "Core tables present." if not missing_tables else "Missing: " + ", ".join(missing_tables),
                    critical=bool(missing_tables),
                ))

                try:
                    task_rows = connection.execute(
                        "SELECT status,COUNT(*) AS n FROM task GROUP BY status"
                    ).fetchall()
                    task_counts = {str(row["status"]): int(row["n"]) for row in task_rows}
                    oldest = connection.execute(
                        "SELECT MIN(created) FROM task WHERE status='queued'"
                    ).fetchone()[0]
                    now = time.time()
                    queued_age = max(0.0, now - float(oldest)) if oldest is not None else 0.0
                    checks.append(_check(
                        "task_queue",
                        "warning" if queued_age > 3600 else "ok",
                        f"Tasks: {task_counts}; oldest queued age: {queued_age:.0f}s",
                    ))
                    if "lease_until" in {
                        str(row[1]) for row in connection.execute("PRAGMA table_info(task)")
                    }:
                        expired = int(connection.execute(
                            """SELECT COUNT(*) FROM task
                               WHERE status='running' AND lease_until IS NOT NULL
                                 AND lease_until<?""", (now,)
                        ).fetchone()[0])
                        checks.append(_check(
                            "task_leases",
                            "warning" if expired else "ok",
                            f"{expired} running task lease(s) expired.",
                        ))
                except sqlite3.DatabaseError as exc:
                    checks.append(_check(
                        "task_queue", "warning",
                        f"Queue diagnostics unavailable: {type(exc).__name__}",
                    ))
            finally:
                connection.close()
            checks.append(_check(
                "sqlite_file", "ok",
                f"{db_path.stat().st_size} bytes; read-only inspection completed.",
            ))
        except sqlite3.DatabaseError as exc:
            checks.append(_check(
                "sqlite_open", "fail",
                f"{type(exc).__name__}: {str(exc)[:300]}",
                critical=True,
            ))

    backup_files = sorted(
        list(directory.glob("*.pre-v*.bak")) + list(directory.glob("*.backup.sqlite3")),
        key=lambda path: path.stat().st_mtime if path.exists() else 0,
        reverse=True,
    ) if directory.is_dir() else []
    checks.append(_check(
        "backup_inventory",
        "ok" if backup_files else "warning",
        f"{len(backup_files)} versioned/prepared backup file(s) found."
        + (f" Latest: {backup_files[0].name}" if backup_files else " No backup file found in the data directory."),
    ))

    if check_ollama:
        try:
            response = urlopen(config.OLLAMA_URL.rstrip("/") + "/api/tags", timeout=3)
            names = [item.get("name", "") for item in json.load(response).get("models", [])]
            checks.append(_check(
                "ollama",
                "ok" if names else "warning",
                "Available models: " + (", ".join(names) if names else "none installed"),
            ))
        except Exception as exc:
            checks.append(_check(
                "ollama", "warning",
                f"Not available: {type(exc).__name__}: {str(exc)[:160]}",
            ))
    else:
        checks.append(_check("ollama", "skipped", "Use --ollama to probe the configured local Ollama endpoint."))

    if check_network:
        try:
            from . import sources
            results = []
            for source in sources.REGISTRY:
                name = str(source.get("name") or "unknown")
                try:
                    ok, note = sources.check_source(source, timeout=config.HTTP_TIMEOUT)
                except Exception as exc:
                    ok, note = False, f"{type(exc).__name__}: {str(exc)[:120]}"
                results.append((name, bool(ok), str(note)[:160]))
            failed = [name for name, ok, _note in results if not ok]
            checks.append(_check(
                "external_sources",
                "ok" if not failed else "warning",
                f"{len(results)-len(failed)}/{len(results)} sources reachable."
                + (" Failed: " + ", ".join(failed[:12]) if failed else ""),
            ))
        except Exception as exc:
            checks.append(_check(
                "external_sources", "warning",
                f"Source checks unavailable: {type(exc).__name__}",
            ))
    else:
        checks.append(_check("external_sources", "skipped", "Use --network to probe public source endpoints."))

    critical_failures = [item for item in checks if item["critical"] and item["status"] == "fail"]
    return {
        "ok": not critical_failures,
        "checks": checks,
        "summary": {
            "passed": sum(item["status"] == "ok" for item in checks),
            "warnings": sum(item["status"] == "warning" for item in checks),
            "failed": sum(item["status"] == "fail" for item in checks),
            "skipped": sum(item["status"] == "skipped" for item in checks),
        },
    }
