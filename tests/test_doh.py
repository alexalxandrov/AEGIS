from unittest.mock import Mock, patch

import pytest

from aegis.tentacles import doh


def _response(payload):
    result = Mock()
    result.raise_for_status.return_value = None
    result.json.return_value = payload
    result.close.return_value = None
    return result



def _quad9_wire_response(rtype, address, dnssec=True):
    import ipaddress

    question = doh._encode_dns_question("example.com", rtype)[12:]
    raw_address = ipaddress.ip_address(address).packed
    qtype = doh.RECORD_TYPES[rtype]
    flags = 0x8180 | (0x0020 if dnssec else 0)
    header = (
        (0xA361).to_bytes(2, "big")
        + flags.to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + b"\\x00\\x00\\x00\\x00"
    )
    answer = (
        b"\\xc0\\x0c"
        + qtype.to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + (600).to_bytes(4, "big")
        + len(raw_address).to_bytes(2, "big")
        + raw_address
    )
    return header + question + answer


def test_dual_provider_doh_normalizes_dnssec_and_compares_answers():
    def fake_get(url, params, **kwargs):
        rtype = params["type"]
        if rtype == "A":
            return _response({
                "Status": 0, "AD": True,
                "Answer": [{"type": 1, "data": "1.1.1.1", "TTL": "300"}],
            })
        if url == doh.PROVIDERS["cloudflare"]["url"]:
            return _response({
                "Status": 0, "AD": True,
                "Answer": [{"type": 28, "data": "2606:4700:4700::1111", "TTL": 120}],
            })
        return _response({
            "Status": 0, "AD": False,
            "Answer": [{"type": 28, "data": "2606:4700:4700::1001", "TTL": 90}],
        })

    with patch.object(doh.requests, "get", side_effect=fake_get) as get, patch.object(\n        doh.requests, "post", side_effect=[\n            _response(_quad9_wire_response("A", "1.1.1.1", dnssec=True)),\n            _response(_quad9_wire_response("AAAA", "2606:4700:4700::1001", dnssec=True)),\n        ],\n    ) as post:\n        result = doh.lookup("Example.com")

    assert result["domain"] == "example.com"
    assert result["consensus"]["A"]["matched"] is True
    assert result["consensus"]["A"]["dnssec_both"] is True
    assert result["consensus"]["AAAA"]["matched"] is False
    assert result["consensus"]["AAAA"]["cloudflare_only"] == ["2606:4700:4700::1111"]
    assert result["consensus"]["AAAA"]["google_only"] == ["2606:4700:4700::1001"]
    assert get.call_count == 4\n    assert post.call_count == 2\n    assert result["consensus"]["A"]["providers_compared"] == ["cloudflare", "google", "quad9"]\n    assert result["consensus"]["A"]["dnssec_all"] is True\n    assert result["providers"]["A"]["quad9"]["records"][0]["address"] == "1.1.1.1"\n    assert result["providers"]["A"]["quad9"]["records"][0]["ttl"] == 600\n    assert result["consensus"]["AAAA"]["only_by_provider"]["quad9"] == []\n    assert result["providers"]["A"]["quad9"]["dnssec_ad"] is True\n    assert result["providers"]["A"]["cloudflare"]["records"][0]["ttl"] == 300


def test_doh_rejects_ip_and_url_inputs_without_network():
    with patch.object(doh.requests, "get") as get:
        with pytest.raises(ValueError):
            doh.lookup("1.1.1.1")
        with pytest.raises(ValueError):
            doh.lookup("https://example.com")
    get.assert_not_called()


def test_doh_providers_need_no_credentials():
    assert doh.PROVIDERS["cloudflare"]["url"] == "https://cloudflare-dns.com/dns-query"
    assert doh.PROVIDERS["google"]["url"] == "https://dns.google/resolve"
    assert doh.PROVIDERS["quad9"]["url"] == "https://dns.quad9.net/dns-query"\n    assert all("key" not in str(value).lower() for value in doh.PROVIDERS.values())
