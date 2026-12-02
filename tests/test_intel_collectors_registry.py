from aegis import sources


def test_dns_history_and_ripe_ris_are_registered_without_api_keys():
    entries = {item["name"]: item for item in sources.REGISTRY}
    dns = entries["DNS change history"]
    bgp = entries["RIPE RIS MRT archive"]
    assert dns["requires_key"] == 0
    assert dns["meta"]["api_key_required"] is False
    assert dns["meta"]["append_only_history"] is True
    assert bgp["requires_key"] == 0
    assert bgp["meta"]["api_key_required"] is False
    assert bgp["meta"]["parser"] == "pybgpkit-parser"
