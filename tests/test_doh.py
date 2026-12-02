from unittest.mock import Mock, patch

import pytest

from aegis.tentacles import doh


def _json_response(payload):
    result = Mock()
    result.raise_for_status.return_value = None
    result.json.return_value = payload
    result.close.return_value = None
    return result


def _wire_response(rtype, address, dnssec=True):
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
        + b"\x00\x00\x00\x00"
    )
    answer = (
        b"\xc0\x0c"
        + qtype.to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + (600).to_bytes(4, "big")
        + len(raw_address).to_bytes(2, "big")
        + raw_address
    )
    response = Mock()
    response.raise_for_status.return_value = None
    response.content = header + question + answer
    response.close.return_value = None
    return response


def test_three_provider_doh_normalizes_dnssec_and_compares_answers():
    def fake_get(url, params, **kwargs):
        rtype = params["type"]
        if rtype == "A":
            return _json_response({
                "Status": 0, "AD": True,
                "Answer": [{"type": 1, "data": "1.1.1.1", "TTL": "300"}],
            })
        if url == doh.PROVIDERS["cloudflare"]["url"]:
            return _json_response({
                "Status": 0, "AD": True,
                "Answer": [{"type": 28, "data": "2606:4700:4700::1111", "TTL": 120}],
            })
        return _json_response({
            "Status": 0, "AD": False,
            "Answer": [{"type": 28, "data": "2606:4700:4700::1001", "TTL": 90}],
        })

    with patch.object(doh.requests, "get", side_effect=fake_get) as get, patch.object(
        doh.requests,
        "post",
        side_effect=[
            _wire_response("A", "1.1.1.1", dnssec=True),
            _wire_response("AAAA", "2606:4700:4700::1001", dnssec=True),
        ],
    ) as post:
        result = doh.lookup("Example.com")

    assert result["domain"] == "example.com"
    assert result["consensus"]["A"]["matched"] is True
    assert result["consensus"]["A"]["dnssec_all"] is True
    assert result["consensus"]["A"]["providers_compared"] == ["cloudflare", "google", "quad9"]
    assert result["consensus"]["AAAA"]["matched"] is False
    assert result["consensus"]["AAAA"]["cloudflare_only"] == ["2606:4700:4700::1111"]
    assert result["consensus"]["AAAA"]["google_only"] == []
    assert result["consensus"]["AAAA"]["only_by_provider"]["quad9"] == []
    assert result["providers"]["A"]["quad9"]["records"][0]["address"] == "1.1.1.1"
    assert result["providers"]["A"]["quad9"]["records"][0]["ttl"] == 600
    assert result["providers"]["A"]["quad9"]["dnssec_ad"] is True
    assert result["providers"]["A"]["cloudflare"]["records"][0]["ttl"] == 300
    assert get.call_count == 4
    assert post.call_count == 2
    assert post.call_args_list[0].kwargs["headers"]["Content-Type"] == "application/dns-message"


def test_dns_wire_name_decoder_handles_compression_and_rejects_loops():
    packet = b"\x03www\x07example\x03com\x00"
    name, end = doh._decode_dns_name(packet, 0)
    assert name == "www.example.com"
    assert end == len(packet)
    compressed = packet + b"\xc0\x00"
    name, end = doh._decode_dns_name(compressed, len(packet))
    assert name == "www.example.com"
    assert end == len(compressed)
    with pytest.raises(ValueError):
        doh._decode_dns_name(b"\xc0\x00", 0)


def test_doh_rejects_ip_and_url_inputs_without_network():
    with patch.object(doh.requests, "get") as get, patch.object(doh.requests, "post") as post:
        with pytest.raises(ValueError):
            doh.lookup("1.1.1.1")
        with pytest.raises(ValueError):
            doh.lookup("https://example.com")
    get.assert_not_called()
    post.assert_not_called()


def test_doh_providers_need_no_credentials():
    assert doh.PROVIDERS["cloudflare"]["url"] == "https://cloudflare-dns.com/dns-query"
    assert doh.PROVIDERS["google"]["url"] == "https://dns.google/resolve"
    assert doh.PROVIDERS["quad9"]["url"] == "https://dns.quad9.net/dns-query"
    assert all("key" not in str(value).lower() for value in doh.PROVIDERS.values())
