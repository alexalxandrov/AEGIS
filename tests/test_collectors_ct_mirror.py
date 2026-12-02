from unittest.mock import patch

from aegis import collectors


def test_complete_local_ct_mirror_replaces_crtsh_lookup():
    local = {
        "complete": True,
        "selected_logs": 2,
        "count": 2,
        "names": {
            "www.example.com": {
                "certs": [{
                    "id": "log-a:leaf-1",
                    "entry_sha256": "a" * 64,
                    "name_value": "www.example.com",
                }],
            },
            "api.example.com": {
                "certs": [{
                    "id": "log-b:leaf-2",
                    "entry_sha256": "b" * 64,
                    "name_value": "api.example.com",
                }],
            },
        },
    }
    with patch(
        "aegis.collectors.ct_mirror.names_for_domain", return_value=local
    ) as local_lookup, patch(
        "aegis.collectors.ct.cached_rows",
        side_effect=AssertionError("complete local mirror must not call crt.sh"),
    ):
        result = collectors.certificate_names("example.com")

    local_lookup.assert_called_once_with("example.com")
    assert {item["asset_value"] for item in result} == {
        "www.example.com", "api.example.com",
    }
    assert result.source_errors == []
