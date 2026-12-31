from __future__ import annotations

import sqlite3
import unittest
from unittest.mock import patch

from aegis import db, sources


class SourceRegistryHealthTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")

    def tearDown(self):
        self.connection.close()

    def test_metadata_refresh_preserves_health_and_does_not_network(self):
        sources.ensure_registry(self.connection)
        self.connection.execute(
            "UPDATE source_registry SET available=1,last_ok=123.0,last_error=NULL WHERE name='Local NVD 2.0 snapshot'"
        )
        self.connection.commit()
        with patch("aegis.sources.check_source", side_effect=AssertionError("network check called")):
            rows = sources.refresh(self.connection, network=False)
        local_nvd = next(row for row in rows if row["name"] == "Local NVD 2.0 snapshot")
        self.assertEqual(local_nvd["available"], 1)
        self.assertEqual(local_nvd["last_ok"], 123.0)

    def test_network_refresh_checks_only_registry_sources(self):
        with patch("aegis.sources.check_source", return_value=(True, "mock ok")) as check:
            rows = sources.refresh(self.connection, network=True)
        self.assertEqual(check.call_count, len(sources.REGISTRY))
        self.assertTrue(all(row["available"] == 1 for row in rows))
        self.assertTrue(
            self.connection.execute("SELECT COUNT(*) FROM source_health").fetchone()[0]
            >= len(sources.REGISTRY)
        )

    def test_latest_failed_check_preserves_last_success_timestamp(self):
        entry = {
            "name": "Fixture local snapshot",
            "category": "local-intelligence",
            "mode": "passive",
            "requires_key": 0,
            "url": "",
            "capabilities": ["offline-lookup"],
        }
        with patch("aegis.sources.check_source", return_value=(True, "HTTP 200")), patch(
            "aegis.sources.time.time", return_value=100.0
        ):
            sources.refresh(self.connection, registry=[entry], network=True)

        with patch("aegis.sources.check_source", return_value=(False, "TimeoutError")), patch(
            "aegis.sources.time.time", return_value=200.0
        ):
            rows = sources.refresh(self.connection, registry=[entry], network=True)

        fixture = next(row for row in rows if row["name"] == "Fixture local snapshot")
        self.assertEqual(fixture["health_ok"], 0)
        self.assertEqual(fixture["last_checked"], 200.0)
        self.assertEqual(fixture["last_ok"], 100.0)
        self.assertEqual(fixture["health_note"], "TimeoutError")


    def test_quota_limited_tentacles_are_not_auto_registered(self):
        from aegis.engine import AEGISEngine

        engine = AEGISEngine(":memory:")
        try:
            self.assertTrue(
                {"bgp", "rdap", "wayback", "team_cymru", "whois", "doh", "shodan"}.isdisjoint(engine.registered.keys())
            )
        finally:
            engine.db.close()

    def test_removed_quota_bound_sources_are_absent_from_registry(self):
        names = {item["name"] for item in sources.REGISTRY}
        removed = {
            "Team Cymru IP-to-ASN mapping",
            "WHOIS",
            "IPinfo",
            "Shodan InternetDB",
            "RDAP",
            "RIPEstat",
            "Common Crawl",
            "Wayback",
            "DNS-over-HTTPS",
            "CIRCL Vulnerability-Lookup",
            "GitHub Security Advisory Database",
        }
        self.assertTrue(removed.isdisjoint(names))

    def test_ct_doctor_health_check_never_bypasses_persistent_cache(self):
        ct_source = next(item for item in sources.REGISTRY if item["name"] == "crt.sh")
        with patch(
            "aegis.tentacles.ct.cache_status",
            return_value={"status": "missing", "age_seconds": None},
        ) as cache_status, patch(
            "aegis.tentacles.ct.fetch_json",
            side_effect=AssertionError("doctor must not send a live CT probe"),
        ):
            ok, note = sources.check_source(ct_source)
        cache_status.assert_called_once_with("example.com")
        self.assertFalse(ok)
        self.assertIn("live crt.sh requests", note)

    def test_public_feed_doctor_uses_same_ttl_cache_as_scans(self):
        selected = next(
            item for item in sources.REGISTRY
            if item["name"] == "SSLBL Certificate Blacklist"
        )
        with patch(
            "aegis.tentacles.open_feeds._get_feed",
            return_value=("cached-body", {"status": "cached"}, None),
        ) as get_feed, patch(
            "aegis.sources._http_check",
            side_effect=AssertionError("doctor must not bypass the feed cache"),
        ):
            ok, note = sources.check_source(selected)
        self.assertTrue(ok)
        self.assertIn("feeds available", note)
        self.assertEqual(get_feed.call_count, 1)
        self.assertEqual(get_feed.call_args.args[0]["slug"], "sslbl_certificate_sha1")

    def test_active_source_checks_only_local_dependencies(self):
        active_rows = [row for row in sources.REGISTRY if row["mode"] == "active"]
        with patch(
            "aegis.sources._http_check",
            side_effect=AssertionError("active source attempted an HTTP health probe"),
        ), patch(
            "aegis.sources.urllib.request.urlopen",
            side_effect=AssertionError("active source attempted a target request"),
        ):
            results = [sources.check_source(row) for row in active_rows]
        self.assertEqual(len(results), len(active_rows))
        for ok, message in results:
            self.assertTrue(message)
            self.assertNotIn("target-probed", message)

    def test_health_history_is_append_only_and_preserves_each_check(self):
        entry = {
            "name": "Health history fixture",
            "category": "test",
            "mode": "passive",
            "requires_key": 0,
            "url": "",
            "license_note": "test fixture only",
            "capabilities": ["fixed-fixture"],
            "meta": {"fixture": "example.com", "retry_policy": "not_applicable"},
        }
        with patch("aegis.sources.check_source", return_value=(True, "fixture ok")), patch(
            "aegis.sources.time.time", side_effect=[100.0, 100.0]
        ):
            sources.refresh(self.connection, registry=[entry], network=True)
        with patch("aegis.sources.check_source", return_value=(False, "TimeoutError")), patch(
            "aegis.sources.time.time", return_value=200.0
        ):
            sources.refresh(self.connection, registry=[entry], network=True)

        rows = self.connection.execute(
            """SELECT status,ok,failure_class,check_mode,checked
               FROM source_health_event WHERE source=?
               ORDER BY id""",
            (entry["name"],),
        ).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["status"], "healthy")
        self.assertEqual(rows[1]["status"], "unavailable")
        self.assertEqual(rows[1]["failure_class"], "timeout")
        self.assertEqual(rows[0]["check_mode"], "fixed_fixture_or_public_metadata")
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "UPDATE source_health_event SET note='rewritten' WHERE source=?",
                (entry["name"],),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "DELETE FROM source_health_event WHERE source=?",
                (entry["name"],),
            )

    def test_unexpected_adapter_exception_does_not_stop_later_source_checks(self):
        registry = [
            {
                "name": "Broken adapter", "category": "test", "mode": "passive",
                "license_note": "test", "capabilities": ["fixture"],
                "meta": {"fixture": "example.com"},
            },
            {
                "name": "Healthy adapter", "category": "test", "mode": "passive",
                "license_note": "test", "capabilities": ["fixture"],
                "meta": {"fixture": "example.com"},
            },
        ]
        with patch(
            "aegis.sources.check_source",
            side_effect=[RuntimeError("adapter exploded"), (True, "healthy")],
        ):
            rows = sources.refresh(self.connection, registry=registry, network=True)
        by_name = {item["name"]: item for item in rows}
        self.assertEqual(by_name["Broken adapter"]["health_event"]["status"], "unavailable")
        self.assertEqual(by_name["Healthy adapter"]["health_event"]["status"], "healthy")
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM source_health_event"
            ).fetchone()[0],
            2,
        )

    def test_contract_audit_reports_missing_source_policy_instead_of_inventing_it(self):
        entry = {
            "name": "Incomplete fixture",
            "category": "test",
            "mode": "passive",
            "license_note": "Terms not reviewed by this test fixture.",
            "capabilities": ["fixture"],
            "meta": {"fixture": "example.com"},
        }
        report = sources.source_contract(entry)
        self.assertEqual(report["status"], "partial")
        self.assertIn("rate_limit_or_publisher_interval", report["missing"])
        self.assertIn("retry_policy", report["missing"])
        self.assertIn("terms_review_date", report["missing"])
        self.assertEqual(report["timeout_seconds"], sources.config.HTTP_TIMEOUT)


if __name__ == "__main__":
    unittest.main()



def test_sslbl_certificate_blacklist_is_registered_without_credentials():
    from aegis.sources import REGISTRY

    source = next(item for item in REGISTRY if item["name"] == "SSLBL Certificate Blacklist")
    assert source["mode"] == "passive"
    assert source["requires_key"] == 0
    assert source["meta"]["api_key_required"] is False
    assert source["url"] == "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"
    assert source["meta"]["cache_ttl_seconds"] >= 5 * 60



def test_certificate_intelligence_source_is_registered_without_credentials():
    from aegis.sources import REGISTRY

    source = next(
        item for item in REGISTRY
        if item["name"] == "Certificate inventory and TLS verification"
    )
    assert source["mode"] == "active"
    assert source["requires_key"] == 0
    assert source["meta"]["api_key_required"] is False
    assert source["meta"]["root_scope_required"] is True
    assert source["meta"]["external_san_probing"] is False



def test_certificate_intelligence_is_registered_without_api_credentials():
    entry = next(
        item for item in sources.REGISTRY
        if item["name"] == "Certificate inventory and TLS verification"
    )
    assert entry["requires_key"] == 0
    assert entry["meta"]["api_key_required"] is False
    assert entry["meta"]["root_scope_required"] is True
    assert entry["meta"]["external_san_probing"] is False
    assert "hostname-verification" in entry["capabilities"]


def test_dns_and_email_registry_declare_bounded_transient_retry_policy():
    for source_name in ("DNS", "DNS change history", "Email policy"):
        source = next(item for item in sources.REGISTRY if item["name"] == source_name)
        policy = source["meta"]["retry_policy"]
        assert policy["max_attempts"] == 2
        assert policy["max_delay_seconds"] == 0.5
        assert "timeout" in policy["retryable"]
        assert "nxdomain" in policy["non_retryable"]
        report = sources.source_contract(source)
        assert "retry_policy" not in report["missing"]
