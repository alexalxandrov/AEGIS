from __future__ import annotations

from unittest.mock import patch

from aegis import db, runner, scope
from aegis.tentacles import certificate_intel, dns_history


def _inventory(path=":memory:"):
    conn = db.connect(path)
    conn.execute(
        "INSERT INTO organization(name,created) VALUES('Out of scope tests',1)"
    )
    org_id = conn.execute(
        "SELECT id FROM organization WHERE name='Out of scope tests'"
    ).fetchone()["id"]
    conn.commit()
    return conn, int(org_id)


def test_runner_skips_out_of_scope_domain_before_any_passive_collector():
    conn, org_id = _inventory()
    try:
        asset_id, _ = db.insert_asset(
            conn, org_id, "domain", "blocked.example", scope=scope.OUT_OF_SCOPE
        )
        conn.commit()
        calls = []

        def ct(_conn, asset):
            calls.append(("ct", asset["value"]))
            return []

        def dns(_conn, asset):
            calls.append(("dns", asset["value"]))
            return []

        def email(value):
            calls.append(("email", value))
            return {}

        with patch("aegis.runner.cached_dns", side_effect=AssertionError("DNS query forbidden")), patch(
            "aegis.runner.passive_dns.lookup",
            side_effect=AssertionError("passive DNS lookup forbidden"),
        ), patch(
            "aegis.runner.ti.query_domain",
            side_effect=AssertionError("threat-intel lookup forbidden"),
        ):
            result = runner.run_org(
                conn,
                "Out of scope tests",
                ct_fn=ct,
                dns_fn=dns,
                email_fn=email,
                real_sources=True,
                enabled_sources={
                    "crt.sh", "dns", "email_policy", "passive_dns", "threat_intel"
                },
            )

        assert calls == []
        assert result["obs_new"] == 0
        assert result["out_of_scope_skipped"] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM observation WHERE asset_id=?", (asset_id,)
        ).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM edge").fetchone()[0] == 0
    finally:
        conn.close()


def test_candidate_and_third_party_domains_remain_passively_enrichable():
    conn, org_id = _inventory()
    try:
        db.insert_asset(
            conn, org_id, "domain", "candidate.example", scope=scope.CANDIDATE
        )
        db.insert_asset(
            conn, org_id, "domain", "third-party.example", scope=scope.THIRD_PARTY
        )
        calls = []

        def ct(_conn, asset):
            calls.append(asset["value"])
            return [{"key": "ct_names", "value": ["snapshot"]}]

        result = runner.run_org(
            conn,
            "Out of scope tests",
            ct_fn=ct,
            real_sources=False,
            enabled_sources={"crt.sh"},
        )

        assert set(calls) == {"candidate.example", "third-party.example"}
        assert result["out_of_scope_skipped"] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM observation WHERE source='ct'"
        ).fetchone()[0] == 2
    finally:
        conn.close()


def test_bgp_correlation_skips_out_of_scope_ip_and_asn_assets(tmp_path):
    import ipaddress

    from aegis.tentacles import bgp_ris

    main_path = tmp_path / "bgp-main.sqlite3"
    bgp_path = tmp_path / "bgp-cache.sqlite3"
    conn, org_id = _inventory(main_path)
    try:
        allowed_id, _ = db.insert_asset(
            conn, org_id, "ip", "8.8.8.8", scope=scope.THIRD_PARTY
        )
        blocked_id, _ = db.insert_asset(
            conn, org_id, "ip", "1.1.1.1", scope=scope.OUT_OF_SCOPE
        )
        blocked_asn_id, _ = db.insert_asset(
            conn, org_id, "asn", "AS13335", scope=scope.OUT_OF_SCOPE
        )
        conn.commit()
    finally:
        conn.close()

    cache = bgp_ris._connect(bgp_path)
    try:
        for prefix, asn in (("8.8.8.0/24", 15169), ("1.1.1.0/24", 13335)):
            network = ipaddress.ip_network(prefix)
            cache.execute(
                """INSERT INTO bgp_ris_route(
                       collector,peer_ip,prefix,family,prefix_len,start_int,end_int,
                       origin_asn,as_path,event_time,archive_url
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "rrc00", "192.0.2.1", prefix, network.version,
                    network.prefixlen,
                    str(int(network.network_address)).zfill(39),
                    str(int(network.broadcast_address)).zfill(39),
                    asn, str(asn), 1.0, "https://example.test/archive",
                ),
            )
        cache.commit()
    finally:
        cache.close()

    result = bgp_ris.correlate_assets(
        org_name="Out of scope tests",
        main_db_path=main_path,
        path=bgp_path,
    )
    conn = db.connect(main_path)
    try:
        assert result["ip_assets_checked"] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM observation WHERE asset_id=? AND source='bgp_ris'",
            (allowed_id,),
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM observation WHERE asset_id=? AND source='bgp_ris'",
            (blocked_id,),
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM edge WHERE src=? AND dst=?",
            (blocked_id, blocked_asn_id),
        ).fetchone()[0] == 0
    finally:
        conn.close()


def test_sslbl_skips_out_of_scope_certificate_fingerprint(tmp_path):
    path = tmp_path / "sslbl-out-of-scope.sqlite3"
    conn, org_id = _inventory(path)
    try:
        certificate_id = "sha256:" + "a" * 64
        fingerprint = "b" * 40
        db.insert_asset(
            conn, org_id, "certificate", certificate_id, scope=scope.CANDIDATE
        )
        db.insert_asset(
            conn, org_id, "certificate_sha1", fingerprint, scope=scope.OUT_OF_SCOPE
        )
        conn.commit()
    finally:
        conn.close()

    conn = certificate_intel._connect(path)
    try:
        conn.execute(
            """INSERT INTO certificate_ct_inventory(
                   org_id,certificate_id,fingerprint_sha1,entry_sha256,entry_type,
                   log_name,log_operator,leaf_index,names_json,first_seen,last_seen,evidence_ref
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                org_id, certificate_id, fingerprint, "entry-hash", 0,
                "test-log", "test-operator", 1, "{}", 1.0, 1.0, "ct://test/1",
            ),
        )
        conn.commit()
        with patch(
            "aegis.tentacles.sslbl.match_certificates",
            side_effect=AssertionError("excluded fingerprint must not be queried"),
        ) as match:
            result = certificate_intel._match_sslbl(conn, org_id)
        match.assert_not_called()
        assert result["matches"] == []
    finally:
        conn.close()


def test_runner_filters_out_of_scope_ips_from_local_intelligence_feeds_and_ptr():
    conn, org_id = _inventory()
    try:
        allowed_id, _ = db.insert_asset(
            conn, org_id, "ip", "8.8.8.8", scope=scope.THIRD_PARTY
        )
        blocked_id, _ = db.insert_asset(
            conn, org_id, "ip", "1.1.1.1", scope=scope.OUT_OF_SCOPE
        )
        conn.commit()
        seen = {"asn": [], "rir": [], "geo": [], "feeds": [], "ptr": []}

        def capture(name):
            def run(values, **kwargs):
                seen[name].append(list(values))
                return []
            return run

        def cached_dns(qname, rrtype, resolvers):
            if rrtype == "PTR":
                seen["ptr"].append(qname)
            return {"values": [], "errors": {}}

        with patch(
            "aegis.runner.collectors.local_ip_asn_mappings",
            side_effect=capture("asn"),
        ), patch(
            "aegis.runner.collectors.local_rir_stats_mappings",
            side_effect=capture("rir"),
        ), patch(
            "aegis.runner.collectors.local_geoip_mappings",
            side_effect=capture("geo"),
        ), patch(
            "aegis.runner.collectors.public_feed_matches",
            side_effect=capture("feeds"),
        ), patch("aegis.runner.cached_dns", side_effect=cached_dns):
            result = runner.run_org(
                conn,
                "Out of scope tests",
                real_sources=True,
                enabled_sources={
                    "local_ip2asn", "local_rir_stats", "local_geoip",
                    "public_feeds", "dns",
                },
            )

        for key in ("asn", "rir", "geo", "feeds"):
            assert seen[key] == [["8.8.8.8"]]
        assert seen["ptr"] == ["8.8.8.8.in-addr.arpa"]
        assert result["out_of_scope_skipped"] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM observation WHERE asset_id=?", (blocked_id,)
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM observation WHERE asset_id=?", (allowed_id,)
        ).fetchone()[0] == 0
    finally:
        conn.close()


def test_runner_skips_out_of_scope_cpe_cve_and_package_enrichment():
    conn, org_id = _inventory()
    try:
        cpe_id, _ = db.insert_asset(
            conn, org_id, "cpe_hint", "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
            scope=scope.OUT_OF_SCOPE,
        )
        cve_id, _ = db.insert_asset(
            conn, org_id, "cve_hint", "CVE-2025-12345", scope=scope.OUT_OF_SCOPE
        )
        package_id, _ = db.insert_asset(
            conn, org_id, "package", "pkg:pypi/example@1.0.0",
            scope=scope.OUT_OF_SCOPE,
        )
        conn.commit()
        with patch(
            "aegis.runner.collectors.cpe_vulnerabilities",
            side_effect=AssertionError("NVD must skip OUT_OF_SCOPE CPE"),
        ), patch(
            "aegis.runner.collectors.vulnerability_enrichment",
            side_effect=AssertionError("EPSS/KEV must skip OUT_OF_SCOPE CVE"),
        ), patch(
            "aegis.runner.collectors.osv_package_vulnerabilities",
            side_effect=AssertionError("OSV must skip OUT_OF_SCOPE package"),
        ):
            result = runner.run_org(
                conn,
                "Out of scope tests",
                real_sources=True,
                enabled_sources={"nvd", "vuln_intel", "osv_packages"},
            )

        assert result["source_errors"] == []
        assert result["out_of_scope_skipped"] == 3
        for asset_id in (cpe_id, cve_id, package_id):
            assert conn.execute(
                "SELECT COUNT(*) FROM observation WHERE asset_id=?", (asset_id,)
            ).fetchone()[0] == 0
    finally:
        conn.close()


def test_dns_history_skips_out_of_scope_root_and_inventory_names(tmp_path):
    path = tmp_path / "dns-history.sqlite3"
    conn, org_id = _inventory(path)
    try:
        db.insert_asset(
            conn, org_id, "domain", "blocked.example", scope=scope.OUT_OF_SCOPE
        )
        db.insert_asset(
            conn, org_id, "domain", "example.com", scope=scope.CANDIDATE
        )
        db.insert_asset(
            conn, org_id, "domain", "private.example.com", scope=scope.OUT_OF_SCOPE
        )
        db.insert_asset(
            conn, org_id, "domain", "api.example.com", scope=scope.CANDIDATE
        )
        conn.commit()
    finally:
        conn.close()

    blocked_calls = []
    skipped = dns_history.collect(
        ["blocked.example"],
        org_name="Out of scope tests",
        path=path,
        include_ct=False,
        include_inventory=True,
        delay_seconds=0,
        query_fn=lambda name, rrtype, resolvers, timeout: (
            blocked_calls.append((name, rrtype)) or ("success", [], 60)
        ),
    )
    assert skipped["status"] == "skipped"
    assert skipped["skipped_out_of_scope_roots"] == ["blocked.example"]
    assert blocked_calls == []

    calls = []
    result = dns_history.collect(
        ["example.com"],
        org_name="Out of scope tests",
        path=path,
        include_ct=False,
        include_inventory=True,
        record_types=("A",),
        delay_seconds=0,
        query_fn=lambda name, rrtype, resolvers, timeout: (
            calls.append((name, rrtype)) or ("success", [], 60)
        ),
    )
    assert "private.example.com" not in {name for name, _ in calls}
    assert ("api.example.com", "A") in calls
    assert ("example.com", "A") in calls
    assert result["skipped_out_of_scope_names"] == 0


def test_cli_dns_blocks_target_marked_out_of_scope_before_resolver_call(tmp_path, capsys):
    from types import SimpleNamespace

    path = tmp_path / "cli-dns.sqlite3"
    conn, org_id = _inventory(path)
    try:
        db.insert_asset(
            conn, org_id, "domain", "blocked.example", scope=scope.OUT_OF_SCOPE
        )
        db.insert_asset(
            conn, org_id, "domain", "allowed.example", scope=scope.CANDIDATE
        )
        conn.commit()
    finally:
        conn.close()

    original_connect = db.connect
    with patch("aegis.cli.db.connect", side_effect=lambda *args, **kwargs: original_connect(path)), patch(
        "aegis.tentacles.dns.resolve",
        side_effect=AssertionError("OUT_OF_SCOPE must block direct CLI DNS"),
    ) as resolver:
        from aegis.cli import cmd_dns
        cmd_dns(SimpleNamespace(name="blocked.example"))

    resolver.assert_not_called()
    assert "DNS lookup blocked" in capsys.readouterr().out


def test_cli_dns_keeps_explicit_diagnostic_for_non_excluded_targets(tmp_path):
    from types import SimpleNamespace

    path = tmp_path / "cli-dns-allowed.sqlite3"
    conn, org_id = _inventory(path)
    try:
        db.insert_asset(
            conn, org_id, "domain", "allowed.example", scope=scope.CANDIDATE
        )
        conn.commit()
    finally:
        conn.close()

    original_connect = db.connect
    with patch("aegis.cli.db.connect", side_effect=lambda *args, **kwargs: original_connect(path)), patch(
        "aegis.tentacles.dns.resolve",
        return_value={
            "values": ["192.0.2.1"],
            "agree": True,
            "per_resolver": {},
        },
    ) as resolver:
        from aegis.cli import cmd_dns
        cmd_dns(SimpleNamespace(name="allowed.example"))

    assert resolver.call_count == 4


def test_certificate_intelligence_skips_out_of_scope_root_without_dns_or_ct(tmp_path):
    path = tmp_path / "certificate-intel.sqlite3"
    conn, org_id = _inventory(path)
    try:
        db.insert_asset(
            conn, org_id, "domain", "blocked.example", scope=scope.OUT_OF_SCOPE
        )
        conn.commit()
    finally:
        conn.close()

    def forbidden(*args, **kwargs):
        raise AssertionError("OUT_OF_SCOPE root must not reach DNS/TLS/CT collectors")

    with patch(
        "aegis.tentacles.certificate_intel.resolve_addresses", side_effect=forbidden
    ), patch(
        "aegis.tentacles.certificate_intel.probe_tls_endpoint", side_effect=forbidden
    ), patch(
        "aegis.tentacles.certificate_intel.ct_mirror.certificates_for_domain",
        side_effect=forbidden,
    ):
        result = certificate_intel.collect(
            ["blocked.example"],
            org_name="Out of scope tests",
            path=path,
            include_ct=True,
            check_tls=True,
            check_ptr=True,
        )

    assert result["status"] == "skipped"
    assert result["roots"] == []
    assert result["skipped_out_of_scope_roots"] == ["blocked.example"]
    assert result["domains_in_scope"] == 0


def test_certificate_intelligence_inventory_omits_out_of_scope_subdomains(tmp_path):
    path = tmp_path / "certificate-inventory.sqlite3"
    conn, org_id = _inventory(path)
    try:
        db.insert_asset(
            conn, org_id, "domain", "example.com", scope=scope.CANDIDATE
        )
        db.insert_asset(
            conn, org_id, "domain", "api.example.com", scope=scope.CANDIDATE
        )
        db.insert_asset(
            conn, org_id, "domain", "private.example.com", scope=scope.OUT_OF_SCOPE
        )
        conn.commit()
    finally:
        conn.close()

    resolver_calls = []

    def resolver(domain, *, timeout=5.0):
        resolver_calls.append(domain)
        return {"addresses": [], "errors": []}

    result = certificate_intel.collect(
        ["example.com"],
        org_name="Out of scope tests",
        path=path,
        include_ct=False,
        check_tls=True,
        check_ptr=False,
        resolver_fn=resolver,
        probe_fn=lambda *args: (_ for _ in ()).throw(
            AssertionError("candidate domains must not run active TLS probes")
        ),
        delay_seconds=0,
    )

    assert set(resolver_calls) == {"example.com", "api.example.com"}
    assert "private.example.com" not in resolver_calls
    assert result["domains_in_scope"] == 2


def test_certificate_graph_does_not_link_to_out_of_scope_san_assets(tmp_path):
    path = tmp_path / "certificate-graph.sqlite3"
    conn, org_id = _inventory(path)
    try:
        excluded_id, _ = db.insert_asset(
            conn, org_id, "domain", "private.example.com", scope=scope.OUT_OF_SCOPE
        )
        conn.commit()
        cert_id = certificate_intel._record_certificate_graph(
            conn,
            org_id,
            "sha256:" + "a" * 64,
            {"san_domains": ["private.example.com"], "san_ips": []},
            source="ct_mirror",
            evidence_ref="ct://test/1",
        )
        conn.commit()
        assert conn.execute(
            "SELECT COUNT(*) FROM edge WHERE src=? AND dst=?",
            (cert_id, excluded_id),
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT scope FROM asset WHERE id=?", (excluded_id,)
        ).fetchone()["scope"] == scope.OUT_OF_SCOPE
    finally:
        conn.close()
