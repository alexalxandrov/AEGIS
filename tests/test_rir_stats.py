import ipaddress

from aegis.tentacles import rir_stats


def _delegated_file(path):
    lines = ["2|ripencc|20261202|1002|20261202|+0000"]
    base = int(ipaddress.IPv4Address("8.8.0.1"))
    for index in range(1000):
        ip = str(ipaddress.IPv4Address(base + index))
        lines.append(f"ripencc|US|ipv4|{ip}|1|20200101|allocated|fixture-{index}")
    lines.extend([
        "apnic|US|ipv6|2001:4860::|32|20100101|allocated|v6-fixture",
        "arin|US|asn|15169|1|20000101|allocated|AS-GOOGLE",
    ])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_rir_delegated_import_and_ipv4_ipv6_asn_lookup(tmp_path):
    source = tmp_path / "delegated.txt"
    database = tmp_path / "rir.sqlite3"
    _delegated_file(source)

    result = rir_stats.import_file(source, path=database, sha256="fixture")
    assert result["records"] == 1002
    assert result["by_type"] == {"ipv4": 1000, "ipv6": 1, "asn": 1}

    v4 = rir_stats.lookup_ip("8.8.0.150", path=database)
    v6 = rir_stats.lookup_ip("2001:4860:4860::8888", path=database)
    asn = rir_stats.lookup_asn("AS15169", path=database)

    assert v4["registry"] == "ripencc"
    assert v4["country"] == "US"
    assert v4["extensions"] == "fixture-149"
    assert v6["prefix"] == 32
    assert asn["extensions"] == "AS-GOOGLE"
    assert rir_stats.status(database)["ready"] is True


def test_rir_lookup_excludes_non_global_addresses(tmp_path):
    source = tmp_path / "delegated.txt"
    database = tmp_path / "rir.sqlite3"
    _delegated_file(source)
    rir_stats.import_file(source, path=database)
    assert rir_stats.lookup_ip("127.0.0.1", path=database) is None
