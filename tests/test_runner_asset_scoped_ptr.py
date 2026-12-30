from __future__ import annotations

import ipaddress
from unittest.mock import patch

from aegis import db, runner, scope, store


def test_asset_scoped_dns_scan_only_performs_ptr_for_linked_or_selected_ips():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'PTR scope test',1)"
        )
        domain_id, _ = db.insert_asset(
            connection, 1, "domain", "selected.example", scope.CANDIDATE
        )
        linked_ip_id, _ = db.insert_asset(
            connection, 1, "ip", "8.8.8.8", scope.THIRD_PARTY
        )
        db.insert_asset(
            connection, 1, "ip", "1.1.1.1", scope.THIRD_PARTY
        )
        store.edge(connection, domain_id, linked_ip_id, "resolves_to")
        connection.commit()

        ptr_queries = []

        def fake_dns(name, record_type, resolvers):
            if record_type == "PTR":
                ptr_queries.append(name)
            return {"values": [], "errors": {}}

        with patch("aegis.runner.cached_dns", side_effect=fake_dns):
            stats = runner.run_org(
                connection,
                "PTR scope test",
                real_sources=True,
                enabled_sources={"dns"},
                asset_ids=[domain_id],
            )

        assert ptr_queries == [ipaddress.ip_address("8.8.8.8").reverse_pointer]
        assert stats["source_asset_ids"]["dns"] == [domain_id]
        assert stats["source_asset_ids"]["dns_ptr"] == [linked_ip_id]
    finally:
        connection.close()


def test_local_ip_collectors_return_only_the_exact_selected_ip_scope():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'Local IP scope test',1)"
        )
        selected_ip_id, _ = db.insert_asset(
            connection, 1, "ip", "8.8.8.8", scope.CANDIDATE
        )
        db.insert_asset(
            connection, 1, "ip", "1.1.1.1", scope.CANDIDATE
        )
        connection.commit()

        with (
            patch("aegis.runner.collectors.local_ip_asn_mappings", return_value=[]),
            patch("aegis.runner.collectors.local_rir_stats_mappings", return_value=[]),
            patch("aegis.runner.collectors.local_geoip_mappings", return_value=[]),
        ):
            stats = runner.run_org(
                connection,
                "Local IP scope test",
                real_sources=True,
                enabled_sources={
                    "local_ip2asn", "local_rir_stats", "local_geoip"
                },
                asset_ids=[selected_ip_id],
            )

        assert stats["source_asset_ids"] == {
            "local_ip2asn": [selected_ip_id],
            "local_rir_stats": [selected_ip_id],
            "local_geoip": [selected_ip_id],
        }
    finally:
        connection.close()


def test_network_scan_ledger_scope_contains_only_ip_targets_that_pass_scope_gate():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'Network scope test',1)"
        )
        selected_ip_id, _ = db.insert_asset(
            connection, 1, "ip", "192.0.2.10", scope.VERIFIED
        )
        db.insert_asset(
            connection, 1, "ip", "192.0.2.11", scope.VERIFIED
        )
        connection.commit()

        with (
            patch("aegis.runner.scope.require_active", return_value=None),
            patch("aegis.tentacles.network_scan.run_network_scan", return_value=[]),
        ):
            stats = runner.run_org(
                connection,
                "Network scope test",
                allow_active=True,
                real_sources=True,
                enabled_sources={"network_scan"},
                asset_ids=[selected_ip_id],
            )

        assert stats["source_asset_ids"] == {
            "network_scan_ip": [selected_ip_id]
        }
    finally:
        connection.close()


def test_active_domain_source_scopes_are_recorded_only_after_scope_gate():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'Active source scope test',1)"
        )
        domain_id, _ = db.insert_asset(
            connection, 1, "domain", "active-scope.example", scope.CANDIDATE
        )
        connection.commit()

        with (
            patch("aegis.runner.scope.require_active", return_value=None),
            patch("aegis.tentacles.network_scan.run_network_scan", return_value=[]),
            patch("aegis.runner.dns.resolve", return_value={"values": []}),
            patch("aegis.runner.wordlist.WORDS", ["www"]),
        ):
            stats = runner.run_org(
                connection,
                "Active source scope test",
                web_fn=lambda _conn, _asset: {},
                crawler_fn=lambda _conn, _asset: {"crawler_pages_count": 0},
                allow_active=True,
                brute=True,
                real_sources=True,
                enabled_sources={
                    "network_scan", "http_tls", "crawler", "dns_brute"
                },
                asset_ids=[domain_id],
            )

        assert stats["source_asset_ids"] == {
            "network_scan_domain": [domain_id],
            "http_tls": [domain_id],
            "crawler": [domain_id],
            "dns_brute": [domain_id],
        }
    finally:
        connection.close()


def test_public_feed_correlation_returns_only_the_selected_ip_scope():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'Public feed scope test',1)"
        )
        selected_ip_id, _ = db.insert_asset(
            connection, 1, "ip", "8.8.8.8", scope.CANDIDATE
        )
        db.insert_asset(
            connection, 1, "ip", "1.1.1.1", scope.CANDIDATE
        )
        connection.commit()

        with patch(
            "aegis.runner.collectors.public_feed_matches", return_value=[]
        ):
            stats = runner.run_org(
                connection,
                "Public feed scope test",
                real_sources=True,
                enabled_sources={"public_feeds"},
                asset_ids=[selected_ip_id],
            )

        assert stats["source_asset_ids"]["public_feeds"] == [selected_ip_id]
    finally:
        connection.close()


def test_nvd_cve_and_osv_lookups_expose_only_assets_actually_sent_to_collectors():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'Vulnerability scope test',1)"
        )
        cpe_id, _ = db.insert_asset(
            connection, 1, "cpe_hint",
            "cpe:2.3:a:example:widget:1.2.3:*:*:*:*:*:*:*",
            scope.CANDIDATE,
        )
        cve_id, _ = db.insert_asset(
            connection, 1, "cve_hint", "CVE-2024-12345", scope.THIRD_PARTY
        )
        package_id, _ = db.insert_asset(
            connection, 1, "package", "pkg:pypi/example@1.0.0", scope.CANDIDATE
        )
        db.insert_asset(
            connection, 1, "cpe_hint",
            "cpe:2.3:a:other:widget:1.2.3:*:*:*:*:*:*:*",
            scope.CANDIDATE,
        )
        db.insert_asset(
            connection, 1, "cve_hint", "CVE-2024-54321", scope.THIRD_PARTY
        )
        db.insert_asset(
            connection, 1, "package", "pkg:pypi/other@1.0.0", scope.CANDIDATE
        )
        connection.commit()

        with (
            patch("aegis.runner.collectors.cpe_vulnerabilities", return_value=[]),
            patch("aegis.runner.collectors.vulnerability_enrichment", return_value=[]),
            patch("aegis.runner.collectors.osv_package_vulnerabilities", return_value=[]),
        ):
            stats = runner.run_org(
                connection,
                "Vulnerability scope test",
                real_sources=True,
                enabled_sources={"nvd", "vuln_intel", "osv_packages"},
                asset_ids=[cpe_id, cve_id, package_id],
            )

        assert stats["source_asset_ids"] == {
            "nvd": [cpe_id],
            "vuln_intel": [cve_id],
            "osv_packages": [package_id],
        }
    finally:
        connection.close()


def test_service_probe_ledger_scope_contains_only_verified_selected_endpoints():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'Service ledger scope',1)"
        )
        ip_id, _ = db.insert_asset(
            connection, 1, "ip", "8.8.8.8", scope.VERIFIED
        )
        service_id, _ = db.insert_asset(
            connection, 1, "service", "tcp://8.8.8.8:443", scope.VERIFIED
        )
        fingerprint = "f" * 64
        certificate_id, _ = db.insert_asset(
            connection, 1, "certificate", fingerprint, scope.CANDIDATE
        )
        other_ip_id, _ = db.insert_asset(
            connection, 1, "ip", "1.1.1.1", scope.VERIFIED
        )
        other_service_id, _ = db.insert_asset(
            connection, 1, "service", "tcp://1.1.1.1:443", scope.VERIFIED
        )
        runner.store.edge(
            connection, ip_id, service_id, "exposes_service", confidence=1.0
        )
        runner.store.edge(
            connection, service_id, certificate_id,
            "presents_tls_certificate", confidence=1.0,
        )
        runner.store.edge(
            connection, other_ip_id, other_service_id,
            "exposes_service", confidence=1.0,
        )
        connection.commit()

        with (
            patch("aegis.runner.scope.require_active", return_value=None),
            patch(
                "aegis.tentacles.tls.probe_service",
                return_value={"tls": {"sha256_fingerprint": fingerprint}},
            ) as probe,
        ):
            stats = runner._run_service_monitoring(
                connection, 1, [service_id, certificate_id]
            )

        assert probe.call_count == 2
        assert stats["source_asset_ids"] == {
            "service_probe_endpoint": [service_id],
            "service_probe_certificate": [certificate_id],
        }
        assert other_service_id not in stats["source_asset_ids"]["service_probe_endpoint"]
    finally:
        connection.close()


def test_domain_dns_a_and_aaaa_rrsets_are_evaluated_and_scoped_independently():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(id,name,created) VALUES(1,'DNS A/AAAA source scope',1)"
        )
        domain_id, _ = db.insert_asset(
            connection, 1, "domain", "dualstack.example", scope.CANDIDATE
        )
        connection.commit()

        answers = {
            "A": {
                "agree": True,
                "values": ["192.0.2.20"],
                "per_resolver": {
                    "192.0.2.53": ["192.0.2.20"],
                    "192.0.2.54": ["192.0.2.20"],
                },
                "errors": {},
            },
            "AAAA": {
                "agree": True,
                "values": ["2001:db8::20"],
                "per_resolver": {
                    "192.0.2.53": ["2001:db8::20"],
                    "192.0.2.54": ["2001:db8::20"],
                },
                "errors": {},
            },
        }

        with (
            patch(
                "aegis.runner.cached_dns",
                side_effect=lambda _name, rrtype, _resolvers: answers[rrtype],
            ) as resolver,
            patch(
                "aegis.runner._dns_cache_info",
                return_value={
                    "cache_hit": False,
                    "observed_at": 200.0,
                    "cache_age_seconds": 0.0,
                },
            ),
        ):
            stats = runner.run_org(
                connection,
                "DNS A/AAAA source scope",
                real_sources=True,
                enabled_sources={"dns"},
                asset_ids=[domain_id],
            )

        assert resolver.call_count == 2
        assert {call.args[1] for call in resolver.call_args_list} == {"A", "AAAA"}
        assert stats["source_asset_ids"]["dns_A_authority"] == [domain_id]
        assert stats["source_asset_ids"]["dns_AAAA_authority"] == [domain_id]
        assert stats["source_asset_results"]["domain_dns_A_rrset"][str(domain_id)]["outcome"] == "positive"
        assert stats["source_asset_results"]["domain_dns_AAAA_rrset"][str(domain_id)]["outcome"] == "positive"

        assets = {
            (row["kind"], row["value"])
            for row in connection.execute(
                "SELECT kind,value FROM asset WHERE org_id=1"
            )
        }
        assert ("ip", "192.0.2.20") in assets
        assert ("ip", "2001:db8::20") in assets
        observations = {
            row["source"]: row["key"]
            for row in connection.execute(
                """SELECT source,key FROM observation
                   WHERE asset_id=? AND source IN ('dns_A','dns_AAAA')""",
                (domain_id,),
            )
        }
        assert observations == {
            "dns_A": "192.0.2.20",
            "dns_AAAA": "2001:db8::20",
        }
    finally:
        connection.close()
