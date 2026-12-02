import json
import zipfile

from aegis.tentacles import local_osv_db


def _archive(path):
    records = [
        {
            "id": "GHSA-1111-2222-3333",
            "modified": "2026-12-02T00:00:00Z",
            "aliases": ["CVE-2025-10001"],
            "summary": "requests library vulnerability",
            "affected": [{
                "package": {
                    "ecosystem": "PyPI",
                    "name": "requests",
                    "purl": "pkg:pypi/requests",
                },
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "2.32.0"},
                    ],
                }],
            }],
        },
        {
            "id": "PYSEC-2025-2",
            "modified": "2026-12-01T00:00:00Z",
            "aliases": [],
            "summary": "urllib3 issue",
            "affected": [{
                "package": {
                    "ecosystem": "PyPI",
                    "name": "urllib3",
                },
                "versions": ["1.0", "1.1"],
            }],
        },
    ]
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for record in records:
            archive.writestr(
                f"PyPI/{record['id']}.json",
                json.dumps(record).encode("utf-8"),
            )


def test_full_osv_archive_import_and_offline_range_matching(tmp_path):
    archive = tmp_path / "all.zip"
    database = tmp_path / "osv.sqlite3"
    _archive(archive)

    imported = local_osv_db.import_zip(
        archive, path=database, source_sha256="fixture-sha256"
    )
    assert imported["vulnerabilities"] == 2
    assert imported["package_mappings"] == 2
    assert imported["sha256"] == "fixture-sha256"

    vulnerable = local_osv_db.lookup("PyPI", "requests", "2.31.0", path=database)
    fixed = local_osv_db.lookup("PyPI", "requests", "2.32.0", path=database)
    exact = local_osv_db.lookup("PyPI", "urllib3", "1.0", path=database)
    absent = local_osv_db.lookup("PyPI", "urllib3", "2.0", path=database)

    assert [item["id"] for item in vulnerable] == ["GHSA-1111-2222-3333"]
    assert vulnerable[0]["_aegis_match"]["method"] == "ecosystem-range"
    assert fixed == []
    assert [item["id"] for item in exact] == ["PYSEC-2025-2"]
    assert absent == []

    status = local_osv_db.status(database)
    assert status["ready"] is True
    assert status["vulnerabilities"] == 2
    assert status["package_mappings"] == 2


def test_local_osv_querybatch_returns_all_matching_advisories(tmp_path):
    archive = tmp_path / "all.zip"
    database = tmp_path / "osv.sqlite3"
    _archive(archive)
    local_osv_db.import_zip(archive, path=database)

    result = local_osv_db.lookup_many(
        ["pkg:pypi/requests@2.31.0", "pkg:pypi/urllib3@1.0"],
        path=database,
    )

    assert result["source_errors"] == []
    assert len(result["items"]) == 2
    assert result["items"][0]["vulnerabilities"][0]["id"] == "GHSA-1111-2222-3333"
    assert result["items"][1]["vulnerabilities"][0]["id"] == "PYSEC-2025-2"



def test_osv_import_fails_loudly_on_oversized_advisory_record(tmp_path, monkeypatch):
    archive = tmp_path / "oversized.zip"
    database = tmp_path / "osv.sqlite3"
    record = {
        "id": "GHSA-OVERSIZED-RECORD",
        "summary": "This fixture is larger than the configured single-record safety ceiling",
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "example"},
            "versions": ["1.0"],
        }],
    }
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
        zipped.writestr("PyPI/GHSA-OVERSIZED-RECORD.json", json.dumps(record))
    monkeypatch.setattr(local_osv_db, "MAX_RECORD_BYTES", 16)
    try:
        local_osv_db.import_zip(archive, path=database)
    except ValueError as exc:
        assert "exceeds" in str(exc)
    else:
        raise AssertionError("oversized advisory must fail the import instead of being silently skipped")

    assert local_osv_db.status(database)["ready"] is False


def test_lookup_many_reuses_one_sqlite_connection(tmp_path, monkeypatch):
    archive = tmp_path / "all.zip"
    database = tmp_path / "osv.sqlite3"
    _archive(archive)
    local_osv_db.import_zip(archive, path=database)

    real_connect = local_osv_db._connect
    opened = []

    def counted_connect(path=None):
        opened.append(path)
        return real_connect(path)

    monkeypatch.setattr(local_osv_db, "_connect", counted_connect)
    result = local_osv_db.lookup_many(
        ["pkg:pypi/requests@2.31.0", "pkg:pypi/urllib3@1.0"],
        path=database,
    )

    assert len(opened) == 1
    assert len(result["items"]) == 2
