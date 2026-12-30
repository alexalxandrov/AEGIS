import csv
import io
from unittest.mock import patch

from aegis import db, runner
from aegis.tentacles import sslbl


def test_sslbl_csv_parser_extracts_sha1_listing_and_ignores_comments():
    first = "a" * 40
    second = "B" * 40
    body = (
        "# abuse.ch SSLBL certificate blacklist\n"
        "# date,sha1,reason\n"
        f"2026-12-01,{first},Zeus C2 certificate\n"
        f"2026-12-02,{second},Dridex C2 certificate\n"
        "2026-12-02,not-a-fingerprint,invalid\n"
        "2026-12-02,too,few\n"
    )
    rows = sslbl.parse_feed(body)
    assert set(rows) == {first, second.lower()}
    assert rows[first]["listing_date"] == "2026-12-01"
    assert rows[first]["reason"] == "Zeus C2 certificate"
    assert rows[first]["sha1_fingerprint"] == first


def test_sslbl_matches_only_exact_sha1_fingerprints(tmp_path):
    good = "a" * 40
    body = f"# header\n2026-12-01,{good},Malware C2 TLS certificate\n"
    with patch.object(
        sslbl, "_get_feed",
        return_value=(body, {
            "source": sslbl.FEED["slug"],
            "name": sslbl.FEED["name"],
            "status": "cached",
            "entries": None,
            "cache_age_seconds": 60,
            "attribution": sslbl.FEED["attribution"],
        }, None),
    ) as get_feed:
        result = sslbl.match_certificates([good.upper(), "b" * 40, "not-a-hash"], cache_dir=tmp_path)

    get_feed.assert_called_once()
    assert len(result["matches"]) == 1
    assert result["matches"][0]["sha1_fingerprint"] == good
    assert result["matches"][0]["reason"] == "Malware C2 TLS certificate"
    assert result["source_errors"] == []
    assert sslbl.FEED["ttl"] >= 5 * 60


def test_runner_correlates_previously_stored_tls_certificates_against_sslbl():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('SSLBL correlation',1)"
        )
        asset_id, _ = runner._insert_asset(
            connection, 1, "domain", "example.com"
        )
        fingerprint = "0123456789abcdef" * 2 + "01234567"
        tls_payload = {
            "valid": True,
            "sha1_fingerprint": fingerprint,
            "sha256_fingerprint": "f" * 64,
            "issuer": "Example CA",
        }
        runner._observe(
            connection, asset_id, "web", "tls", tls_payload,
            allow_empty=True,
        )
        other_id, _ = runner._insert_asset(
            connection, 1, "domain", "other.example"
        )
        runner._observe(
            connection, other_id, "web", "tls",
            {**tls_payload, "sha1_fingerprint": "a" * 40},
            allow_empty=True,
        )
        match = {
            "sha1_fingerprint": fingerprint,
            "listing_date": "2026-12-01",
            "reason": "Malware C2 TLS certificate",
            "source": sslbl.FEED["slug"],
            "feed": sslbl.FEED["name"],
            "attribution": sslbl.FEED["attribution"],
            "detail": sslbl.FEED["description"],
        }
        from aegis.collectors import CollectorItems
        with patch(
            "aegis.collectors.sslbl_tentacle.match_certificates",
            return_value={
                "matches": [match],
                "feed": {
                    "source": sslbl.FEED["slug"],
                    "name": sslbl.FEED["name"],
                    "entries": 100,
                    "attribution": sslbl.FEED["attribution"],
                },
                "source_errors": [],
            },
        ) as lookup:
            first = runner.run_org(
                connection, "SSLBL correlation",
                real_sources=True, enabled_sources={"sslbl_cert"},
                asset_ids=[asset_id],
            )
            second = runner.run_org(
                connection, "SSLBL correlation",
                real_sources=True, enabled_sources={"sslbl_cert"},
                asset_ids=[asset_id],
            )

        lookup.assert_called_once()
        assert lookup.call_args.args[0] == [fingerprint]
        assert first["source_asset_ids"]["sslbl_cert"] == [asset_id]
        assert second["source_asset_ids"]["sslbl_cert"] == [asset_id]
        cert = connection.execute(
            "SELECT id,value FROM asset WHERE kind='certificate_sha1'"
        ).fetchone()
        feed = connection.execute(
            "SELECT id FROM asset WHERE kind='intel_feed' AND value='sslbl-certificate-sha1'"
        ).fetchone()
        assert cert is not None
        assert cert["value"] == fingerprint
        assert feed is not None
        relations = {
            row["rel"] for row in connection.execute("SELECT rel FROM edge")
        }
        assert "presents_tls_certificate" in relations
        assert "listed_in_sslbl_certificate_blacklist" in relations
        assert "presents_sslbl_listed_certificate" in relations
        assert first["sslbl_cert_matches"] == 1
        assert second["sslbl_cert_matches"] == 1
        assert second["obs_new"] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM finding"
        ).fetchone()[0] == 0
    finally:
        connection.close()


def test_runner_skips_sslbl_when_no_tls_fingerprint_exists():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('SSLBL empty',1)"
        )
        runner._insert_asset(connection, 1, "domain", "example.com")
        with patch("aegis.collectors.sslbl_tentacle.match_certificates") as lookup:
            result = runner.run_org(
                connection, "SSLBL empty",
                real_sources=True, enabled_sources={"sslbl_cert"},
            )
        lookup.assert_not_called()
        assert result["sslbl_cert_skipped"] == "no stored TLS certificate fingerprints"
    finally:
        connection.close()
