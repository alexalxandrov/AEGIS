from __future__ import annotations

import unittest
from unittest.mock import patch

from aegis import db, sources


class SourceRegistryHealthTests(unittest.TestCase):
    def setUp(self):
        self.connection = db.connect(":memory:")

    def tearDown(self):
        self.connection.close()



    def test_cli_check_updates_registry_and_health_atomically(self):
        import sqlite3
        from pathlib import Path
        from types import SimpleNamespace
        from aegis.cli import cmd_check

        path = Path("/tmp") / f"aegis-cli-check-{id(self)}.sqlite3"
        original_connect = db.connect

        def check(source, timeout, conn=None):
            if source["name"] == "DNS":
                return False, "controlled DNS failure"
            if source["name"] == "Local NVD 2.0 snapshot":
                raise RuntimeError("controlled source adapter failure")
            return True, "mock healthy"

        try:
            with patch(
                "aegis.cli.db.connect",
                side_effect=lambda *args, **kwargs: original_connect(path),
            ), patch(
                "aegis.cli.urllib.request.urlopen",
                side_effect=OSError("Ollama intentionally unavailable in test"),
            ), patch("aegis.sources.check_source", side_effect=check):
                cmd_check(SimpleNamespace())

            connection = original_connect(path)
            try:
                dns = connection.execute(
                    "SELECT available,last_ok,last_error FROM source_registry WHERE name='DNS'"
                ).fetchone()
                self.assertEqual(dns["available"], 0)
                self.assertIsNone(dns["last_ok"])
                self.assertEqual(dns["last_error"], "controlled DNS failure")

                nvd = connection.execute(
                    "SELECT available,last_error FROM source_registry WHERE name='Local NVD 2.0 snapshot'"
                ).fetchone()
                self.assertEqual(nvd["available"], 0)
                self.assertIn("RuntimeError", nvd["last_error"])

                healthy = connection.execute(
                    "SELECT available,last_ok,last_error FROM source_registry WHERE name='Email policy'"
                ).fetchone()
                self.assertEqual(healthy["available"], 1)
                self.assertIsNotNone(healthy["last_ok"])
                self.assertIsNone(healthy["last_error"])

                dns_health = connection.execute(
                    "SELECT ok,note FROM source_health WHERE source='DNS'"
                ).fetchone()
                self.assertEqual(dns_health["ok"], 0)
                self.assertEqual(dns_health["note"], "controlled DNS failure")
                self.assertEqual(
                    connection.execute("SELECT COUNT(*) FROM source_registry").fetchone()[0],
                    len(sources.REGISTRY),
                )
            finally:
                connection.close()
        finally:
            for suffix in ("", "-wal", "-shm"):
                try:
                    path.with_name(path.name + suffix).unlink()
                except FileNotFoundError:
                    pass




    def test_government_advisory_health_requires_fresh_complete_saved_collection(self):
        import time

        source = next(
            item for item in sources.REGISTRY
            if item["name"] == "Government advisories"
        )
        org_id = self.connection.execute(
            "INSERT INTO organization(name,created) VALUES(?,?)",
            ("Government advisory health", time.time()),
        ).lastrowid
        asset_id, _ = db.insert_asset(
            self.connection, org_id, "intel_feed", "government-advisories", "THIRD_PARTY"
        )

        ok, note = sources.check_source(source, conn=self.connection)
        self.assertFalse(ok)
        self.assertIn("no saved", note)

        healthy_payload = {
            "kev": [{"cve": "CVE-2026-12345"}],
            "advisories": [{"source": "CISA", "title": "Test advisory"}],
            "cia_documents": [],
            "source_errors": [],
        }
        db.insert_observation(
            self.connection, asset_id, "gov_advisories",
            "public_advisories", healthy_payload,
        )
        self.connection.commit()
        ok, note = sources.check_source(source, conn=self.connection)
        self.assertTrue(ok)
        self.assertIn("KEV=1", note)

        self.connection.execute(
            "UPDATE observation SET last_confirmed=? WHERE asset_id=? "
            "AND source='gov_advisories' AND key='public_advisories'",
            (time.time() - 12 * 3600 - 1, asset_id),
        )
        self.connection.commit()
        ok, note = sources.check_source(source, conn=self.connection)
        self.assertFalse(ok)
        self.assertIn("stale", note)

        degraded_payload = {
            **healthy_payload,
            "source_errors": [{"source": "CISA_ALERTS", "error": "Timeout"}],
        }
        db.insert_observation(
            self.connection, asset_id, "gov_advisories",
            "public_advisories", degraded_payload,
        )
        self.connection.commit()
        ok, note = sources.check_source(source, conn=self.connection)
        self.assertFalse(ok)
        self.assertIn("partial collection", note)
        self.assertIn("CISA_ALERTS", note)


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
