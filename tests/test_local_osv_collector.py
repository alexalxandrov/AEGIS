from unittest.mock import patch

from aegis import collectors
from aegis.tentacles import local_osv_db


def test_osv_package_collector_uses_local_snapshot_and_preserves_purls():
    packages = [
        "pkg:pypi/requests@2.31.0",
        "pkg:pypi/urllib3@1.0",
    ]
    local_result = {
        "items": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"},
                "vulnerabilities": [{"id": "GHSA-1111-2222-3333"}],
            },
            {
                "package": {"ecosystem": "PyPI", "name": "urllib3", "version": "1.0"},
                "vulnerabilities": [{"id": "PYSEC-2025-2"}],
            },
        ],
        "source_errors": [],
    }
    with patch.object(local_osv_db, "lookup_many", return_value=local_result) as lookup:
        result = collectors.osv_package_vulnerabilities(packages)

    lookup.assert_called_once_with(packages)
    assert [item["asset_value"] for item in result] == packages
    assert result[0]["value"]["vulnerabilities"][0]["id"] == "GHSA-1111-2222-3333"
    assert result.source_errors == []
