from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from aegis import backup, db, doctor


def _database(path: Path):
    connection = db.connect(path)
    connection.execute(
        "INSERT INTO organization(name,created) VALUES('backup-test',1.0)"
    )
    connection.commit()
    return connection


def test_backup_and_restore_preserve_committed_rows_and_schema(tmp_path):
    source = tmp_path / "live.sqlite3"
    backup_path = tmp_path / "backup.sqlite3"
    restored = tmp_path / "restored.sqlite3"
    connection = _database(source)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('wal-row',2.0)"
        )
        connection.commit()
        result = backup.backup_database(source, backup_path)
        assert result["integrity"] == "ok"
        assert result["foreign_key_violations"] == 0
        assert result["schema_version"] == db.SCHEMA_VERSION
    finally:
        connection.close()

    restored_result = backup.restore_database(backup_path, restored)
    assert restored_result["integrity"] == "ok"
    check = sqlite3.connect(restored)
    try:
        names = {
            row[0] for row in check.execute("SELECT name FROM organization")
        }
        assert names == {"backup-test", "wal-row"}
        assert check.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        check.close()


def test_backup_and_restore_refuse_to_overwrite_existing_files(tmp_path):
    source = tmp_path / "live.sqlite3"
    destination = tmp_path / "existing.sqlite3"
    connection = _database(source)
    connection.close()
    destination.write_bytes(b"do not overwrite")
    with pytest.raises(FileExistsError):
        backup.backup_database(source, destination)
    with pytest.raises(FileExistsError):
        backup.restore_database(source, destination)
    assert destination.read_bytes() == b"do not overwrite"


def test_backup_refuses_source_equal_to_destination(tmp_path):
    source = tmp_path / "same.sqlite3"
    connection = _database(source)
    connection.close()
    with pytest.raises(ValueError):
        backup.backup_database(source, source)


def test_backup_rejects_invalid_sqlite_source(tmp_path):
    invalid = tmp_path / "not-a-database.sqlite3"
    invalid.write_text("not sqlite")
    with pytest.raises(sqlite3.DatabaseError):
        backup.backup_database(invalid, tmp_path / "backup.sqlite3")


def test_doctor_is_offline_by_default_and_reports_local_database_health(tmp_path, monkeypatch):
    database = tmp_path / "aegis.db"
    connection = _database(database)
    connection.close()

    def unexpected_network(*_args, **_kwargs):
        raise AssertionError("network call must be opt-in")

    monkeypatch.setattr("urllib.request.urlopen", unexpected_network)
    result = doctor.run_doctor(database_path=database, data_dir=tmp_path)
    assert result["ok"] is True
    statuses = {item["name"]: item["status"] for item in result["checks"]}
    assert statuses["sqlite_integrity"] == "ok"
    assert statuses["sqlite_foreign_keys"] == "ok"
    assert statuses["sqlite_file"] == "ok"
    assert statuses["external_sources"] == "skipped"
    assert statuses["ollama"] == "skipped"
    assert not list(tmp_path.glob(".aegis-doctor-*"))


def test_doctor_does_not_create_or_migrate_missing_database(tmp_path):
    missing = tmp_path / "missing.sqlite3"
    result = doctor.run_doctor(database_path=missing, data_dir=tmp_path)
    assert result["ok"] is False
    assert not missing.exists()
    assert any(
        item["name"] == "sqlite_file" and item["status"] == "fail"
        for item in result["checks"]
    )


def test_restore_is_to_new_path_and_does_not_mutate_source_backup(tmp_path):
    source = tmp_path / "source.sqlite3"
    connection = _database(source)
    connection.close()
    backup_path = tmp_path / "backup.sqlite3"
    backup.backup_database(source, backup_path)
    before = backup_path.read_bytes()

    restored = tmp_path / "restored.sqlite3"
    backup.restore_database(backup_path, restored)
    assert backup_path.read_bytes() == before


def test_doctor_warns_for_non_loopback_unauthenticated_api_bind(tmp_path, monkeypatch):
    database = tmp_path / "aegis.db"
    connection = _database(database)
    connection.close()
    monkeypatch.setattr("aegis.doctor.config.BIND_HOST", "0.0.0.0")
    result = doctor.run_doctor(database_path=database, data_dir=tmp_path)
    check = next(item for item in result["checks"] if item["name"] == "api_bind")
    assert check["status"] == "warning"
    assert "no built-in authentication" in check["detail"]


def test_cli_requires_explicit_opt_in_for_non_loopback_bind():
    from argparse import Namespace
    from aegis.cli import _is_loopback_bind_host

    assert _is_loopback_bind_host("127.0.0.1") is True
    assert _is_loopback_bind_host("::1") is True
    assert _is_loopback_bind_host("localhost") is True
    assert _is_loopback_bind_host("0.0.0.0") is False
    assert _is_loopback_bind_host("192.0.2.10") is False
