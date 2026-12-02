from aegis.tentacles import bgp_ris


def test_archive_schedule_aligns_to_ripe_intervals():
    updates = bgp_ris.archive_urls(
        "2026-12-01T00:01:00Z", "2026-12-01T00:11:00Z",
        collectors=["rrc00"], kinds=["updates"],
    )
    assert [item["url"].rsplit("/", 1)[-1] for item in updates] == [
        "update.20261201.0000.gz",
        "update.20261201.0005.gz",
        "update.20261201.0010.gz",
    ]

    ribs = bgp_ris.archive_urls(
        "2026-12-01T01:00:00Z", "2026-12-01T16:01:00Z",
        collectors=["rrc00"], kinds=["ribs"],
    )
    assert [item["url"].rsplit("/", 1)[-1] for item in ribs] == [
        "bview.20261201.0000.gz",
        "bview.20261201.0800.gz",
        "bview.20261201.1600.gz",
    ]


def test_bgp_archive_import_is_prefix_filtered_and_idempotent(tmp_path):
    path = tmp_path / "bgp.sqlite3"
    stamp = 1796083200.0
    meta = {
        "url": "https://data.ris.ripe.net/rrc00/2026.12/update.20261201.0000.gz",
        "collector": "rrc00",
        "kind": "updates",
        "timestamp": stamp,
    }

    class FakeParser:
        def iter_tuple_batches(self, fields, batch_size):
            yield [
                (stamp, "A", "192.0.2.1", 64500, "203.0.113.0/24", "64500 64496"),
                (stamp + 5, "W", "192.0.2.1", 64500, "203.0.113.0/24", ""),
                (stamp + 10, "A", "192.0.2.1", 64500, "198.51.100.0/24", "64500 64497"),
            ]

    result = bgp_ris.sync_archive(
        meta, ["203.0.113.0/24"], path=path,
        cache_dir=tmp_path / "cache", parser_factory=lambda **kwargs: FakeParser(),
        batch_size=2,
    )
    assert result["records_seen"] == 3
    assert result["records_matched"] == 2
    state = bgp_ris.status(path)
    assert state["events"] == 2
    assert state["routes_current"] == 0

    cached = bgp_ris.sync_archive(
        meta, ["203.0.113.0/24"], path=path,
        cache_dir=tmp_path / "cache", parser_factory=lambda **kwargs: FakeParser(),
    )
    assert cached["status"] == "cached"
    assert bgp_ris.status(path)["events"] == 2


def test_origin_asn_parser_does_not_guess_from_as_set():
    assert bgp_ris._origin_asn("64500 64496") == 64496
    assert bgp_ris._origin_asn("64500 {64496,64497}") is None
