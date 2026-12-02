import json

from aegis import db, sbom


def test_parse_cyclonedx_nested_components_and_deduplicates():
    payload = {
        "bomFormat": "CycloneDX",
        "serialNumber": "urn:uuid:example",
        "components": [
            {
                "type": "library",
                "name": "requests",
                "version": "2.31.0",
                "purl": "pkg:pypi/requests@2.31.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "components": [{
                    "type": "library",
                    "name": "urllib3",
                    "version": "1.26.0",
                    "purl": "pkg:pypi/urllib3@1.26.0",
                }],
            },
            {
                "type": "library",
                "name": "requests",
                "version": "2.31.0",
                "purl": "pkg:pypi/requests@2.31.0",
            },
        ],
    }
    result = sbom.parse_sbom(payload)
    assert result["format"] == "CycloneDX"
    assert result["serial_number"] == "urn:uuid:example"
    assert result["components_seen"] == 3
    assert len(result["components"]) == 2
    requests = next(row for row in result["components"] if row["name"] == "requests")
    assert requests["licenses"] == ["Apache-2.0"]


def test_parse_spdx_package_purl():
    payload = {
        "spdxVersion": "SPDX-2.3",
        "packages": [{
            "name": "example",
            "versionInfo": "1.0",
            "SPDXID": "SPDXRef-example",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": "pkg:npm/example@1.0.0",
            }],
        }],
    }
    result = sbom.parse_sbom(payload)
    assert result["format"] == "SPDX"
    assert result["components"][0]["purl"] == "pkg:npm/example@1.0.0"


def test_parse_syft_json():
    payload = {
        "descriptor": {"name": "syft", "version": "1.0.0"},
        "artifacts": [{
            "name": "flask", "version": "3.0.0",
            "purl": "pkg:pypi/flask@3.0.0",
            "type": "python",
        }],
    }
    result = sbom.parse_sbom(payload)
    assert result["format"] == "Syft JSON"
    assert result["components"][0]["purl"] == "pkg:pypi/flask@3.0.0"


def test_sbom_import_adds_package_assets_and_idempotent_observations(tmp_path):
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{
            "type": "library",
            "name": "Library",
            "version": "1.2.3",
            "purl": "pkg:maven/Org.Example/Library@1.2.3",
        }],
    }
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('SBOM import test',1)"
        )
        connection.commit()
        first = sbom.import_file(connection, 1, path)
        second = sbom.import_file(connection, 1, path)

        assert first["assets_new"] == 1
        assert first["observations_new"] == 1
        assert second["assets_new"] == 0
        assert second["observations_new"] == 0
        row = connection.execute(
            "SELECT kind,value FROM asset WHERE org_id=1"
        ).fetchone()
        assert row["kind"] == "package"
        assert row["value"] == "pkg:maven/Org.Example/Library@1.2.3"
        observations = connection.execute(
            "SELECT COUNT(*) FROM observation WHERE source='sbom_import'"
        ).fetchone()[0]
        assert observations == 1
    finally:
        connection.close()


def test_sbom_rejects_unknown_formats_and_oversized_files(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        sbom.parse_sbom({"name": "not an SBOM"})
    path = tmp_path / "empty.json"
    path.write_text("{}", encoding="utf-8")
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('SBOM failure test',1)"
        )
        connection.commit()
        with pytest.raises(ValueError):
            sbom.import_file(connection, 1, path)
    finally:
        connection.close()



def test_syft_local_scan_imports_sbom_without_shell_or_container_runtime(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import patch

    project = tmp_path / "project"
    project.mkdir()
    payload = {
        "bomFormat": "CycloneDX",
        "components": [{
            "type": "library",
            "name": "flask",
            "version": "3.0.0",
            "purl": "pkg:pypi/flask@3.0.0",
        }],
    }

    def fake_run(command, **kwargs):
        kwargs["stdout"].write(json.dumps(payload).encode("utf-8"))
        kwargs["stderr"].write(b"syft scan complete")
        assert command[0] == "/usr/bin/syft"
        assert command[1] == f"dir:{project.resolve()}"
        assert command[2:] == ["-o", "cyclonedx-json"]
        assert kwargs["shell"] is False
        assert kwargs["stdin"] is __import__("subprocess").DEVNULL
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(sbom.shutil, "which", lambda binary: "/usr/bin/syft" if binary == "syft" else None)
    with patch.object(sbom.subprocess, "run", side_effect=fake_run) as run:
        connection = db.connect(":memory:")
        try:
            connection.execute(
                "INSERT INTO organization(name,created) VALUES('Syft local scan',1)"
            )
            connection.commit()
            result = sbom.scan_local_directory(connection, 1, project)
            assert result["scanner"] == "syft"
            assert result["packages_imported"] == 1
            assert result["path"] == str(project.resolve())
            assert run.call_count == 1
            package = connection.execute(
                "SELECT value FROM asset WHERE kind='package'"
            ).fetchone()
            assert package["value"] == "pkg:pypi/flask@3.0.0"
        finally:
            connection.close()


def test_syft_local_scan_rejects_missing_binary_and_non_directory(tmp_path, monkeypatch):
    import pytest

    monkeypatch.setattr(sbom.shutil, "which", lambda _binary: None)
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('Syft missing test',1)"
        )
        connection.commit()
        with pytest.raises(FileNotFoundError):
            sbom.scan_local_directory(connection, 1, tmp_path)
        monkeypatch.setattr(sbom.shutil, "which", lambda _binary: "/usr/bin/syft")
        file_path = tmp_path / "file.txt"
        file_path.write_text("not a directory", encoding="utf-8")
        with pytest.raises(ValueError):
            sbom.scan_local_directory(connection, 1, file_path)
    finally:
        connection.close()
