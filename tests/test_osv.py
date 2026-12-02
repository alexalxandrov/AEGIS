import json
from unittest.mock import Mock, patch

import pytest

from aegis.tentacles import osv
from aegis import db, runner, collectors


def _response(payload):
    response = Mock()
    response.raise_for_status.return_value = None
    response.content = json.dumps(payload).encode("utf-8")
    response.close.return_value = None
    return response


def test_parse_purl_supports_common_ecosystems_and_scoped_names():
    assert osv.parse_purl("pkg:pypi/requests@2.32.0") == {
        "ecosystem": "PyPI", "name": "requests", "version": "2.32.0",
        "purl": "pkg:pypi/requests@2.32.0",
    }
    scoped = osv.parse_purl("pkg:npm/%40scope%2Fpackage@1.2.3")
    assert scoped["ecosystem"] == "npm"
    assert scoped["name"] == "@scope/package"
    assert scoped["version"] == "1.2.3"


def test_osv_compatibility_query_delegates_to_local_snapshot(tmp_path):
    packages = ["pkg:pypi/requests@2.31.0"]
    expected = {
        "items": [{"asset_value": packages[0], "vulnerabilities": []}],
        "source_errors": [],
        "sources": ["Local OSV full database snapshot"],
    }
    with patch(
        "aegis.tentacles.local_osv_db.lookup_many", return_value=expected
    ) as lookup:
        result = osv.query_many(packages, path=tmp_path / "osv.sqlite3")

    lookup.assert_called_once_with(packages, path=tmp_path / "osv.sqlite3")
    assert result == expected


def test_osv_invalid_package_identifiers_are_reported_by_local_compatibility_api():
    result = osv.query_many([
        "https://example.com",
        "pkg:unknown/foo@1.0",
        "pkg:pypi/requests",
    ])
    assert result["items"] == []
    assert len(result["source_errors"]) == 3
    assert result["sources"] == ["Local OSV full database snapshot"]


def test_runner_matches_package_seed_and_caches_osv_evidence():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('OSV package test',1)"
        )
        purl = "pkg:maven/Org.Example/Library@1.2.3"
        connection.execute(
            "INSERT INTO seed(org_id,kind,value,verified,created) VALUES(1,'package',?,0,1)",
            (purl,),
        )
        connection.commit()
        result = collectors.CollectorItems([{
            "key": "package_vulnerabilities",
            "asset_value": purl,
            "value": {
                "package": {
                    "ecosystem": "Maven", "name": "Org.Example/Library",
                    "version": "1.2.3", "purl": purl,
                },
                "vulnerability_ids": [{"id": "GHSA-abcd-1234-efgh"}],
                "vulnerabilities": [
                    {
                        "id": f"OSV-DEMO-{index:03d}",
                        "aliases": [f"CVE-2024-{10000 + index}"],
                        "summary": "Example package vulnerability",
                    }
                    for index in range(60)
                ],
            },
        }])
        with patch("aegis.collectors.osv_package_vulnerabilities", return_value=result) as collect:
            first = runner.run_org(
                connection, "OSV package test", real_sources=True,
                enabled_sources={"osv_packages"},
            )
            second = runner.run_org(
                connection, "OSV package test", real_sources=True,
                enabled_sources={"osv_packages"},
            )

        package = connection.execute(
            "SELECT id,value FROM asset WHERE kind='package'"
        ).fetchone()
        cves = connection.execute(
            "SELECT id,value FROM asset WHERE kind='cve_hint' ORDER BY value"
        ).fetchall()
        assert package["value"] == purl
        assert len(cves) == 60
        assert cves[0]["value"] == "CVE-2024-10000"
        assert cves[-1]["value"] == "CVE-2024-10059"
        assert collect.call_count == 1
        assert first["osv_checked"] == 1
        assert second["osv_cached"] == 1
        edges = connection.execute(
            "SELECT COUNT(*) FROM edge WHERE src=? AND rel='osv_package_vulnerability'",
            (package["id"],),
        ).fetchone()[0]
        assert edges == 60
    finally:
        connection.close()
