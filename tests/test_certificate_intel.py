from __future__ import annotations

import base64
import json
import sqlite3
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtendedKeyUsageOID,
    NameOID,
)

from aegis import db
from aegis.tentacles import certificate_intel, ct_mirror


def _make_certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "www.example.com"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Research"),
    ])
    issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "AEGIS Test Issuer"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example PKI"),
    ])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(123456789)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=12))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("example.com"),
                x509.DNSName("www.example.com"),
                x509.DNSName("outside.test"),
                x509.IPAddress(__import__("ipaddress").ip_address("1.1.1.1")),
            ]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityInformationAccess([
                x509.AccessDescription(
                    AuthorityInformationAccessOID.OCSP,
                    x509.UniformResourceIdentifier("http://ocsp.example.test/"),
                ),
                x509.AccessDescription(
                    AuthorityInformationAccessOID.CA_ISSUERS,
                    x509.UniformResourceIdentifier("http://ca.example.test/issuer.der"),
                ),
            ]),
            critical=False,
        )
        .add_extension(
            x509.CRLDistributionPoints([
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier("http://crl.example.test/root.crl")],
                    relative_name=None,
                    reasons=None,
                    crl_issuer=None,
                )
            ]),
            critical=False,
        )
    )
    return builder.sign(private_key=key, algorithm=hashes.SHA256())


def _ct_leaf(cert_der: bytes) -> str:
    timestamp = int(datetime.now(timezone.utc).timestamp() * 1000)
    leaf = (
        b"\x00\x00"
        + timestamp.to_bytes(8, "big")
        + b"\x00\x00"
        + len(cert_der).to_bytes(3, "big")
        + cert_der
        + b"\x00\x00"
    )
    return base64.b64encode(leaf).decode("ascii")


def test_ct_parser_extracts_full_x509_metadata_from_real_der():
    cert = _make_certificate()
    parsed = ct_mirror.parse_leaf_input(_ct_leaf(cert.public_bytes(Encoding.DER)))
    assert parsed is not None
    assert parsed["fingerprint_sha256"] == cert.fingerprint(hashes.SHA256()).hex()
    assert parsed["serial_number"] == "123456789"
    assert "AEGIS Test Issuer" in parsed["issuer_dn"]
    assert parsed["public_key_algorithm"] == "RSAPublicKey"
    assert parsed["public_key_size"] == 2048
    assert parsed["san_domains"] == [
        "example.com", "outside.test", "www.example.com"
    ]
    assert parsed["san_ips"] == ["1.1.1.1"]
    assert parsed["ocsp_urls"] == ["http://ocsp.example.test/"]
    assert parsed["ca_issuer_urls"] == ["http://ca.example.test/issuer.der"]
    assert parsed["crl_urls"] == ["http://crl.example.test/root.crl"]


def test_certificate_intel_checks_only_in_scope_domains_and_builds_graph(tmp_path):
    path = tmp_path / "aegis.sqlite3"
    cert = _make_certificate()
    der = cert.public_bytes(Encoding.DER)
    metadata = certificate_intel.certificate_metadata(der)

    connection = db.connect(path)
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('Certificate Test',1)"
        )
        org_id = connection.execute(
            "SELECT id FROM organization WHERE name='Certificate Test'"
        ).fetchone()["id"]
        # Active TLS probing requires explicit operator verification for
        # each in-scope hostname and each destination IP.
        db.insert_asset(connection, org_id, "domain", "example.com", scope="VERIFIED")
        db.insert_asset(connection, org_id, "domain", "www.example.com", scope="VERIFIED")
        db.insert_asset(connection, org_id, "domain", "outside.test", scope="CANDIDATE")
        db.insert_asset(connection, org_id, "ip", "93.184.216.34", scope="VERIFIED")
        db.insert_asset(connection, org_id, "ip", "93.184.216.35", scope="VERIFIED")
        connection.commit()
    finally:
        connection.close()

    resolver_calls = []
    probe_calls = []

    def fake_resolver(domain, *, timeout=5.0):
        resolver_calls.append(domain)
        address = "93.184.216.34" if domain == "example.com" else "93.184.216.35"
        return {"addresses": [address], "errors": [], "resolver": "test"}

    def fake_probe(ip, domain, port, timeout):
        probe_calls.append((ip, domain, port))
        return {
            **metadata,
            "verified": True,
            "verify_error": None,
            "status": "valid",
            "domain": domain,
            "endpoint_ip": ip,
            "port": port,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_128_GCM_SHA256",
            "checked_at": 1000.0,
        }

    result = certificate_intel.collect(
        ["example.com"],
        org_name="Certificate Test",
        path=path,
        include_ct=False,
        delay_seconds=0,
        resolver_fn=fake_resolver,
        probe_fn=fake_probe,
        check_ptr=False,
        check_sslbl=False,
    )

    assert result["domains_in_scope"] == 2
    assert result["tls_endpoints_checked"] == 2
    assert result["tls_valid"] == 2
    assert set(resolver_calls) == {"example.com", "www.example.com"}
    assert {call[1] for call in probe_calls} == {"example.com", "www.example.com"}
    assert all(call[2] == 443 for call in probe_calls)

    connection = db.connect(path)
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM certificate_current WHERE org_id=?",
            (org_id,),
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM certificate_event WHERE org_id=?",
            (org_id,),
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM edge WHERE rel='presents_certificate'"
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM edge WHERE rel='certificate_san_domain'"
        ).fetchone()[0] >= 3
        assert connection.execute(
            "SELECT COUNT(*) FROM edge WHERE rel='certificate_san_ip'"
        ).fetchone()[0] == 1
        external = connection.execute(
            "SELECT id FROM asset WHERE org_id=? AND kind='domain' AND value='outside.test'",
            (org_id,),
        ).fetchone()
        assert external is not None
        assert connection.execute(
            "SELECT COUNT(*) FROM certificate_current WHERE domain='outside.test'"
        ).fetchone()[0] == 0
    finally:
        connection.close()


def test_certificate_ct_inventory_keeps_precise_root_boundary(tmp_path):
    main_db = tmp_path / "main.sqlite3"
    ct_db = tmp_path / "ct.sqlite3"
    ct = ct_mirror._connect(ct_db)
    try:
        ct.execute(
            """INSERT INTO ct_log_state(
                   log_id,name,operator,description,url,state,tree_size,next_index,selected
               ) VALUES('log-id','Example Log','Example Operator','fixture',
                        'https://ct.example.test/','usable',1,1,1)"""
        )
        ct.execute(
            """INSERT INTO ct_certificate(
                   log_id,leaf_index,timestamp_ms,entry_type,entry_sha256,subject_cn,
                   fingerprint_sha256,subject_dn,issuer_dn,serial_number,not_before,
                   not_after,signature_algorithm,public_key_algorithm,public_key_size
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                "log-id", 0, 1000, 0, "entry-hash", "www.example.com",
                "a" * 64, "CN=www.example.com", "CN=Issuer", "123",
                "2026-01-01T00:00:00+00:00", "2027-01-01T00:00:00+00:00",
                "sha256WithRSAEncryption", "RSAPublicKey", 2048,
            ),
        )
        for index, (name, kind) in enumerate([
            ("example.com", "domain"),
            ("www.example.com", "domain"),
            ("outside.test", "domain"),
            ("1.1.1.1", "ip"),
        ]):
            ct.execute(
                """INSERT INTO ct_name(
                       log_id,leaf_index,name,name_kind,timestamp_ms,entry_sha256
                   ) VALUES(?,?,?,?,?,?)""",
                ("log-id", 0, name, kind, 1000, "entry-hash"),
            )
        ct.commit()
    finally:
        ct.close()

    snapshot = ct_mirror.certificates_for_domain("example.com", path=ct_db)
    assert snapshot["count"] == 1
    assert set(name["name"] for name in snapshot["certificates"][0]["names"]) == {
        "example.com", "www.example.com", "outside.test", "1.1.1.1"
    }

    result = certificate_intel.collect(
        ["example.com"],
        org_name="CT Inventory Test",
        path=main_db,
        ct_path=ct_db,
        check_tls=False,
        check_sslbl=False,
        check_ptr=False,
    )
    assert result["ct_certificates_ingested"] == 1
    assert result["ct_inventory_records"] == 1
    assert result["related_domains"] == 3
    assert result["tls_endpoints_checked"] == 0

    conn = db.connect(main_db)
    try:
        assert conn.execute(
            "SELECT COUNT(*) FROM edge WHERE rel='ct_certificate_observed'"
        ).fetchone()[0] >= 1
        assert conn.execute(
            "SELECT COUNT(*) FROM edge WHERE rel='certificate_san_ip'"
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM certificate_current"
        ).fetchone()[0] == 0
    finally:
        conn.close()



def test_sslbl_certificate_match_is_saved_as_evidence_not_verdict(tmp_path, monkeypatch):
    path = tmp_path / "aegis.sqlite3"
    conn = certificate_intel._connect(path)
    try:
        org_id = certificate_intel._org_id(conn, "SSLBL Test")
        sha256 = "b" * 64
        sha1 = "a" * 40
        certificate_id = "sha256:" + sha256
        cert_id = certificate_intel._asset(conn, org_id, "certificate", certificate_id)
        conn.execute(
            """INSERT INTO certificate_ct_inventory(
                   org_id,certificate_id,fingerprint_sha256,fingerprint_sha1,
                   entry_sha256,entry_type,subject_dn,issuer_dn,serial_number,
                   not_before,not_after,log_name,log_operator,leaf_index,
                   names_json,first_seen,last_seen,evidence_ref
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                org_id, certificate_id, sha256, sha1, "entry", 0,
                "CN=example.com", "CN=issuer", "42", "2026-01-01T00:00:00+00:00",
                "2027-01-01T00:00:00+00:00", "fixture-log", "fixture-operator",
                10, "{}", 1.0, 1.0, "ct://fixture/10",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    def fake_match(fingerprints):
        assert set(fingerprints) == {sha1}
        return {
            "matches": [{
                "sha1_fingerprint": sha1,
                "listing_date": "2026-12-02",
                "reason": "fixture classification",
                "source": "sslbl_certificate_sha1",
                "feed": "abuse.ch SSLBL",
            }],
            "feed": {"status": "cached", "entries": 1},
            "source_errors": [],
        }

    monkeypatch.setattr(
        "aegis.tentacles.sslbl.match_certificates", fake_match
    )
    conn = certificate_intel._connect(path)
    try:
        result = certificate_intel._match_sslbl(conn, org_id)
        assert len(result["matches"]) == 1
        observation = conn.execute(
            """SELECT value,evidence_ref FROM observation
               WHERE asset_id=? AND source='sslbl'
                 AND key='certificate_blacklist_match'""",
            (cert_id,),
        ).fetchone()
        assert observation is not None
        assert "not proof" in observation["value"]
    finally:
        conn.close()



def test_tls_quality_findings_are_deduplicated_and_carry_evidence(tmp_path):
    path = tmp_path / "aegis.sqlite3"
    conn = db.connect(path)
    try:
        conn.execute(
            "INSERT INTO organization(name,created) VALUES('TLS Findings Test',1)"
        )
        org_id = conn.execute(
            "SELECT id FROM organization WHERE name='TLS Findings Test'"
        ).fetchone()["id"]
        cert_asset_id, _ = db.insert_asset(
            conn, org_id, "certificate", "sha256:" + "f" * 64
        )
        domain_asset_id, _ = db.insert_asset(
            conn, org_id, "domain", "www.example.com"
        )
        details = {
            "domain": "www.example.com",
            "endpoint_ip": "93.184.216.34",
            "port": 443,
            "verified": False,
            "verify_error": "certificate has expired",
            "days_remaining": -2,
            "days_until_valid": -1000,
            "not_before": "2020-01-01T00:00:00+00:00",
            "not_after": "2020-01-02T00:00:00+00:00",
            "fingerprint_sha256": "f" * 64,
            "fingerprint_sha1": "e" * 40,
            "public_key_algorithm": "RSAPublicKey",
            "public_key_size": 1024,
            "signature_algorithm": "sha1WithRSAEncryption",
            "tls_version": "TLSv1.1",
            "cipher": "DES-CBC3-SHA",
            "cipher_bits": 112,
        }
        evidence_ids = []
        first = certificate_intel._evaluate_tls_findings(
            conn, cert_asset_id, details, evidence_ids
        )
        second = certificate_intel._evaluate_tls_findings(
            conn, cert_asset_id, details, evidence_ids
        )
        assert first >= 6
        assert second == 0
        kinds = {
            row["kind"] for row in conn.execute(
                "SELECT kind FROM finding WHERE asset_id=?", (cert_asset_id,)
            )
        }
        assert {
            "tls_certificate_verification",
            "tls_certificate_expired",
            "tls_weak_public_key",
            "tls_weak_signature_algorithm",
            "tls_legacy_protocol",
            "tls_weak_cipher",
        }.issubset(kinds)
        assert conn.execute(
            "SELECT COUNT(*) FROM finding WHERE asset_id=?", (cert_asset_id,)
        ).fetchone()[0] == first
    finally:
        conn.close()

def test_tls_probe_requires_verified_ip_even_when_domain_is_verified(tmp_path):
    path = tmp_path / "verified-domain-unverified-ip.sqlite3"
    conn = db.connect(path)
    try:
        conn.execute(
            "INSERT INTO organization(name,created) VALUES('TLS IP Scope Test',1)"
        )
        org_id = conn.execute(
            "SELECT id FROM organization WHERE name='TLS IP Scope Test'"
        ).fetchone()["id"]
        db.insert_asset(conn, org_id, "domain", "ip-scope.example", scope="VERIFIED")
        conn.commit()
    finally:
        conn.close()

    calls = []

    def fake_resolver(domain, timeout=8.0):
        return {"addresses": ["1.1.1.1"], "errors": []}

    def fake_probe(ip, domain, port, timeout):
        calls.append((ip, domain, port))
        return {"verified": True, "san_domains": [], "san_ips": []}

    result = certificate_intel.collect(
        ["ip-scope.example"],
        org_name="TLS IP Scope Test",
        path=path,
        include_ct=False,
        check_tls=True,
        check_sslbl=False,
        check_ptr=False,
        resolver_fn=fake_resolver,
        probe_fn=fake_probe,
    )

    assert calls == []
    assert result["tls_endpoints_checked"] == 0
    assert result["tls_scope_denied"]
    assert any("THIRD_PARTY" in item["reason"] for item in result["tls_scope_denied"])

    conn = db.connect(path)
    try:
        assert conn.execute(
            "SELECT COUNT(*) FROM action_log WHERE action='tls_probe_ip' AND allowed=0"
        ).fetchone()[0] == 1
    finally:
        conn.close()


def test_tls_probe_requires_verified_domain_and_ip_scope(tmp_path):
    path = tmp_path / "scope-intel.sqlite3"
    conn = db.connect(path)
    try:
        conn.execute(
            "INSERT INTO organization(name,created) VALUES('TLS Scope Test',1)"
        )
        org_id = conn.execute(
            "SELECT id FROM organization WHERE name='TLS Scope Test'"
        ).fetchone()["id"]
        db.insert_asset(conn, org_id, "domain", "scope.example", scope="CANDIDATE")
        conn.commit()
    finally:
        conn.close()

    calls = []

    def fake_resolver(domain, timeout=8.0):
        return {"addresses": ["1.1.1.1"], "errors": []}

    def fake_probe(ip, domain, port, timeout):
        calls.append((ip, domain, port))
        return {"verified": True, "san_domains": [], "san_ips": []}

    result = certificate_intel.collect(
        ["scope.example"],
        org_name="TLS Scope Test",
        path=path,
        include_ct=False,
        check_tls=True,
        check_sslbl=False,
        check_ptr=False,
        resolver_fn=fake_resolver,
        probe_fn=fake_probe,
    )

    assert calls == []
    assert result["tls_endpoints_checked"] == 0
    assert result["tls_scope_denied"]
    assert result["status"] == "partial"

    conn = db.connect(path)
    try:
        audit = conn.execute(
            "SELECT action,target,allowed FROM action_log ORDER BY id"
        ).fetchall()
        assert any(row["action"] == "tls_probe_domain" and row["allowed"] == 0 for row in audit)
    finally:
        conn.close()
