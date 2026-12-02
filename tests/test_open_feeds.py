import json

from aegis.tentacles import open_feeds


def test_public_feeds_match_exact_ips_and_cidrs(tmp_path, monkeypatch):
    bodies = {
        "ipsum": "# IPsum Threat Intelligence Feed\n1.1.1.1\t4\n9.9.9.9\t2\n",
        "cins_army": "4.4.4.4\n",
        "feodo": json.dumps([{"ip_address": "1.2.3.4", "port": 443, "malware": "ExampleBot"}]),
        "spamhaus_drop": "8.8.8.0/24 ; example range\n# comment\n",
        "threathive": "# generated feed\n8.8.8.8\nnot-an-ip\n",
        "firehol_level1": "# generated feed\n9.9.9.0/24\n",
        "blocklist_de": "4.2.2.2\n",
        "blocklist_de_ssh": "4.2.2.3\n",
        "blocklist_de_apache": "8.8.8.9\n",
        "blocklist_de_mail": "9.9.9.2\n",
        "dshield_topips": "1.0.0.1\thost.example.net.\n",
        "dshield_topnets": "198.235.24.0\t198.235.24.255\t24\t350\tEXAMPLE-AS\tUS\tnoc@example.net\n",
        "tor_exit": "ExitNode AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nPublished 2026-12-02 10:00:00\nLastStatus 2026-12-02 14:00:00\nExitAddress 171.25.193.25 2026-12-02 14:15:49\n",
        "emerging_threats": "# header\n185.220.101.0/24\n",
    }

    def fake_get_feed(spec, cache_dir, timeout):
        body = bodies[spec["slug"]]
        return body, {
            "source": spec["slug"], "name": spec["name"], "status": "fresh",
            "entries": None, "cache_age_seconds": 0,
            "attribution": spec["attribution"],
        }, None

    monkeypatch.setattr(open_feeds, "_get_feed", fake_get_feed)
    result = open_feeds.collect_matches(
        [
            "1.1.1.1", "9.9.9.9", "4.4.4.4", "1.2.3.4",
            "8.8.8.7", "8.8.8.8", "8.8.8.9", "9.9.9.2",
            "4.2.2.2", "4.2.2.3", "1.0.0.1", "198.235.24.9",
            "171.25.193.25", "185.220.101.10",
        ],
        cache_dir=tmp_path,
    )

    pairs = {(item["ip"], item["source"]) for item in result["matches"]}
    assert pairs == {
        ("1.1.1.1", "ipsum"),
        ("9.9.9.9", "ipsum"),
        ("4.4.4.4", "cins_army"),
        ("1.2.3.4", "feodo"),
        ("8.8.8.7", "spamhaus_drop"),
        ("8.8.8.8", "spamhaus_drop"),
        ("8.8.8.8", "threathive"),
        ("8.8.8.9", "spamhaus_drop"),
        ("9.9.9.9", "firehol_level1"),
        ("9.9.9.2", "firehol_level1"),
        ("4.2.2.2", "blocklist_de"),
        ("4.2.2.3", "blocklist_de_ssh"),
        ("8.8.8.9", "blocklist_de_apache"),
        ("9.9.9.2", "blocklist_de_mail"),
        ("1.0.0.1", "dshield_topips"),
        ("198.235.24.9", "dshield_topnets"),
        ("171.25.193.25", "tor_exit"),
        ("185.220.101.10", "emerging_threats"),
    }
    assert result["source_errors"] == []
    ipsum_match = next(row for row in result["matches"] if row["source"] == "ipsum" and row["ip"] == "1.1.1.1")
    assert ipsum_match["source_count"] == 4
    assert "not probability" in ipsum_match["detail"]
    assert all(feed["entries"] is not None for feed in result["feeds"])


def test_tor_exit_parser_reads_only_exitaddress_lines():
    spec = next(item for item in open_feeds.FEEDS if item["slug"] == "tor_exit")
    exact, networks = open_feeds._feed_indicators(
        spec,
        "ExitNode AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "Published 2026-12-02 10:00:00\n"
        "LastStatus 2026-12-02 14:00:00\n"
        "ExitAddress 171.25.193.25 2026-12-02 14:15:49\n"
        "ExitAddress not-an-ip 2026-12-02 14:15:49\n",
    )
    assert exact == {"171.25.193.25"}
    assert networks == []
    assert "not a malicious" in spec["description"]


def test_ipsum_parser_validates_public_ips_and_source_overlap_count():
    spec = next(item for item in open_feeds.FEEDS if item["slug"] == "ipsum")
    counts = open_feeds._feed_ip_counts(
        "# header\n1.1.1.1\t4\n9.9.9.9\t2\n10.0.0.1\t8\n203.0.113.4\t5\n8.8.8.8\t999\ninvalid\t3\n"
    )
    assert counts == {"1.1.1.1": 4, "9.9.9.9": 2}
    assert spec["ttl"] >= 24 * 60 * 60
    assert spec["attribution"].endswith("Unlicense; https://github.com/stamparm/ipsum")


def test_dshield_tab_separated_ip_feed_uses_first_column():
    spec = next(item for item in open_feeds.FEEDS if item["slug"] == "dshield_topips")
    exact, networks = open_feeds._feed_indicators(
        spec, "1.0.0.1\thost.example.net.\n8.8.8.8\tTIMEOUT\n"
    )
    assert exact == {"1.0.0.1", "8.8.8.8"}
    assert networks == []


def test_dshield_block_feed_validates_start_end_and_prefix():
    spec = next(item for item in open_feeds.FEEDS if item["slug"] == "dshield_topnets")
    exact, networks = open_feeds._feed_indicators(
        spec,
        "# header\n"
        "198.235.24.0\t198.235.24.255\t24\t350\tEXAMPLE\tUS\tNone\n"
        "198.235.25.1\t198.235.25.255\t24\t100\tBAD\tUS\tNone\n",
    )
    assert exact == set()
    assert len(networks) == 1
    assert str(networks[0][0]) == "198.235.24.0/24"


def test_private_and_documentation_targets_are_not_matched(monkeypatch, tmp_path):
    monkeypatch.setattr(open_feeds, "_get_feed", lambda spec, cache_dir, timeout: (
        "10.0.0.0/8\n203.0.113.0/24\n",
        {"source": spec["slug"], "name": spec["name"], "status": "fresh",
         "entries": None, "cache_age_seconds": 0, "attribution": spec["attribution"]},
        None,
    ))
    result = open_feeds.collect_matches(
        ["10.1.2.3", "192.168.1.5", "203.0.113.8", "8.8.8.8"],
        cache_dir=tmp_path,
    )
    assert result["matches"] == []


def test_feed_parser_ignores_comments_and_invalid_indicators():
    spec = next(item for item in open_feeds.FEEDS if item["slug"] == "threathive")
    exact, networks = open_feeds._feed_indicators(
        spec, "# heading\n203.0.113.2\ninvalid\n203.0.113.0/24\n"
    )
    assert exact == {"203.0.113.2"}
    assert len(networks) == 1
    assert str(networks[0][0]) == "203.0.113.0/24"


def test_feed_sources_are_credential_free_and_cached_per_source():
    assert all(spec["url"].startswith("https://") for spec in open_feeds.FEEDS)
    assert {spec["slug"] for spec in open_feeds.FEEDS} == {
        "ipsum", "cins_army", "feodo", "spamhaus_drop", "threathive", "firehol_level1",
        "blocklist_de", "blocklist_de_ssh", "blocklist_de_apache",
        "blocklist_de_mail", "dshield_topips", "dshield_topnets",
        "tor_exit", "emerging_threats",
    }
    ipsum = next(item for item in open_feeds.FEEDS if item["slug"] == "ipsum")
    cins = next(item for item in open_feeds.FEEDS if item["slug"] == "cins_army")
    spamhaus = next(item for item in open_feeds.FEEDS if item["slug"] == "spamhaus_drop")
    blocklist = next(item for item in open_feeds.FEEDS if item["slug"] == "blocklist_de")
    dshield = next(item for item in open_feeds.FEEDS if item["slug"] == "dshield_topips")
    assert ipsum["ttl"] >= 24 * 60 * 60
    assert cins["ttl"] >= 24 * 60 * 60
    assert spamhaus["ttl"] >= 24 * 60 * 60
    assert blocklist["ttl"] >= 30 * 60
    assert dshield["ttl"] >= 60 * 60



def test_failed_feed_download_is_persistently_backed_off(tmp_path, monkeypatch):
    spec = {
        "name": "Fixture feed",
        "slug": "fixture",
        "url": "https://example.invalid/feed.txt",
        "format": "ip",
        "ttl": 3600,
        "description": "fixture",
        "attribution": "fixture",
    }
    calls = []

    def fail_download(url, timeout=15.0):
        calls.append(url)
        raise ConnectionError("upstream unavailable")

    monkeypatch.setattr(open_feeds, "_download", fail_download)
    first_body, first_status, first_error = open_feeds._get_feed(spec, tmp_path, 5)
    second_body, second_status, second_error = open_feeds._get_feed(spec, tmp_path, 5)

    assert first_body is None
    assert first_status["status"] == "unavailable"
    assert first_error["error"] == "ConnectionError"
    assert second_body is None
    assert second_status["status"] == "backoff"
    assert second_error["error"] == "RefreshBackoff"
    assert len(calls) == 1
    assert second_status["retry_after_seconds"] > 0
