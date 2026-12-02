import json

from aegis.tentacles import open_feeds


def test_public_feeds_match_exact_ips_and_cidrs(tmp_path, monkeypatch):
    bodies = {
        "feodo": json.dumps([{
            "ip_address": "203.0.113.10",
            "port": 443,
            "malware": "ExampleBot",
        }]),
        "spamhaus_drop": "198.51.100.0/24 ; example range\n# comment\n",
        "threathive": "# generated feed\n198.51.100.11\nnot-an-ip\n",
        "firehol_level1": "# generated feed\n198.51.100.0/24\n",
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
        ["203.0.113.10", "198.51.100.7", "198.51.100.11", "192.0.2.1"],
        cache_dir=tmp_path,
    )

    pairs = {(item["ip"], item["source"]) for item in result["matches"]}
    assert pairs == {
        ("203.0.113.10", "feodo"),
        ("198.51.100.7", "spamhaus_drop"),
        ("198.51.100.11", "spamhaus_drop"),
        ("198.51.100.11", "threathive"),
        ("203.0.113.10", "firehol_level1"),
        ("198.51.100.7", "firehol_level1"),
        ("198.51.100.11", "firehol_level1"),
    }
    assert result["source_errors"] == []
    assert all(feed["entries"] is not None for feed in result["feeds"])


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
        "feodo", "spamhaus_drop", "threathive", "firehol_level1",
    }
    # Spamhaus's published download guidance is stricter than hourly polling.
    spamhaus = next(item for item in open_feeds.FEEDS if item["slug"] == "spamhaus_drop")
    assert spamhaus["ttl"] >= 24 * 60 * 60
