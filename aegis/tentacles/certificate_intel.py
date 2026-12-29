"""Certificate Transparency ingestion, scoped TLS verification and graph correlation.

Passive CT metadata is collected for explicit root domains. TLS handshakes are
limited to public A/AAAA addresses returned for names inside those roots and to
one configured service port (443 by default). SAN names outside the root are
recorded as relationships but are never probed by this collector.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import sqlite3
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import dns.exception
import dns.resolver
import dns.reversename
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

from .. import config, db, scope, store
from . import ct_mirror, dns_history


def database_path(path=None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "aegis.db"))


def _connect(path=None) -> sqlite3.Connection:
    conn = db.connect(database_path(path))
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS certificate_current (
            org_id INTEGER NOT NULL,
            domain TEXT NOT NULL,
            endpoint_ip TEXT NOT NULL,
            port INTEGER NOT NULL,
            status TEXT NOT NULL,
            fingerprint_sha256 TEXT,
            verified INTEGER NOT NULL DEFAULT 0,
            verify_error TEXT,
            details_json TEXT NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            PRIMARY KEY(org_id,domain,endpoint_ip,port)
        );
        CREATE INDEX IF NOT EXISTS ix_certificate_current_fingerprint
            ON certificate_current(org_id,fingerprint_sha256);
        CREATE INDEX IF NOT EXISTS ix_certificate_current_expiry
            ON certificate_current(org_id,status);
        CREATE TABLE IF NOT EXISTS certificate_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL,
            domain TEXT NOT NULL,
            endpoint_ip TEXT NOT NULL,
            port INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            fingerprint_sha256 TEXT,
            verified INTEGER NOT NULL DEFAULT 0,
            details_json TEXT NOT NULL,
            observed_at REAL NOT NULL,
            evidence_ref TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_certificate_event_lookup
            ON certificate_event(org_id,domain,observed_at);
        CREATE INDEX IF NOT EXISTS ix_certificate_event_fingerprint
            ON certificate_event(org_id,fingerprint_sha256);
        CREATE TABLE IF NOT EXISTS certificate_ct_inventory (
            org_id INTEGER NOT NULL,
            certificate_id TEXT NOT NULL,
            fingerprint_sha256 TEXT,
            fingerprint_sha1 TEXT,
            entry_sha256 TEXT NOT NULL,
            entry_type INTEGER NOT NULL,
            subject_dn TEXT NOT NULL DEFAULT '',
            issuer_dn TEXT NOT NULL DEFAULT '',
            serial_number TEXT,
            not_before TEXT,
            not_after TEXT,
            log_name TEXT NOT NULL,
            log_operator TEXT NOT NULL,
            leaf_index INTEGER NOT NULL,
            names_json TEXT NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            evidence_ref TEXT NOT NULL,
            PRIMARY KEY(org_id,certificate_id,log_name,leaf_index)
        );
        CREATE INDEX IF NOT EXISTS ix_certificate_ct_fingerprint
            ON certificate_ct_inventory(org_id,fingerprint_sha256);
    """)
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(certificate_ct_inventory)")}
    if "fingerprint_sha1" not in columns:
        conn.execute("ALTER TABLE certificate_ct_inventory ADD COLUMN fingerprint_sha1 TEXT")
    conn.commit()
    return conn


def _under_root(name: str, root: str) -> bool:
    value = str(name or "").strip().lower().rstrip(".")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return value == root or value.endswith("." + root)


def _normalise_san_domain(value: str) -> str | None:
    raw = str(value or "").strip().lower().rstrip(".")
    if not raw or "*" in raw:
        return None
    try:
        normal = dns_history.normalize_domain(raw)
    except ValueError:
        return None
    return normal


def certificate_metadata(cert_der: bytes) -> dict[str, Any]:
    """Parse a DER certificate into a stable JSON-safe metadata record."""
    cert = x509.load_der_x509_certificate(cert_der)
    public_key = cert.public_key()

    def utc_time(preferred: str, fallback: str) -> str | None:
        value = getattr(cert, preferred, None)
        if value is None:
            value = getattr(cert, fallback, None)
            if value is not None:
                value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat() if value else None

    signature_algorithm = None
    try:
        signature_algorithm = (
            cert.signature_algorithm_oid._name
            or cert.signature_algorithm_oid.dotted_string
        )
    except Exception:
        pass

    san_domains: set[str] = set()
    san_ips: set[str] = set()
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        for name in san.get_values_for_type(x509.DNSName):
            normalized = _normalise_san_domain(name)
            if normalized:
                san_domains.add(normalized)
        san_ips.update(
            str(value) for value in san.get_values_for_type(x509.IPAddress)
        )
    except x509.ExtensionNotFound:
        pass

    ocsp_urls: set[str] = set()
    ca_issuer_urls: set[str] = set()
    crl_urls: set[str] = set()
    try:
        aia = cert.extensions.get_extension_for_class(
            x509.AuthorityInformationAccess
        ).value
        for item in aia:
            if not isinstance(item.access_location, x509.UniformResourceIdentifier):
                continue
            if item.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp_urls.add(item.access_location.value)
            elif item.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                ca_issuer_urls.add(item.access_location.value)
    except x509.ExtensionNotFound:
        pass
    try:
        points = cert.extensions.get_extension_for_class(
            x509.CRLDistributionPoints
        ).value
        for point in points:
            for name in point.full_name or []:
                if isinstance(name, x509.UniformResourceIdentifier):
                    crl_urls.add(name.value)
    except x509.ExtensionNotFound:
        pass

    now = datetime.now(timezone.utc)
    not_after_text = utc_time("not_valid_after_utc", "not_valid_after")
    not_before_text = utc_time("not_valid_before_utc", "not_valid_before")
    not_after = datetime.fromisoformat(not_after_text) if not_after_text else None
    not_before = datetime.fromisoformat(not_before_text) if not_before_text else None
    days_remaining = (
        (not_after - now).total_seconds() / 86400 if not_after else None
    )
    days_until_valid = (
        (not_before - now).total_seconds() / 86400 if not_before else None
    )

    try:
        basic_constraints = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        is_ca = bool(basic_constraints.ca)
        path_length = basic_constraints.path_length
    except x509.ExtensionNotFound:
        is_ca, path_length = False, None

    try:
        extended_usage = cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
        extended_key_usage = [oid.dotted_string for oid in extended_usage]
    except x509.ExtensionNotFound:
        extended_key_usage = []

    return {
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "fingerprint_sha1": cert.fingerprint(hashes.SHA1()).hex(),
        "subject_dn": cert.subject.rfc4514_string(),
        "issuer_dn": cert.issuer.rfc4514_string(),
        "subject_common_names": [
            item.value for item in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ],
        "subject_organizations": [
            item.value for item in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        ],
        "serial_number": str(cert.serial_number),
        "not_before": not_before_text,
        "not_after": not_after_text,
        "days_remaining": round(days_remaining, 3) if days_remaining is not None else None,
        "days_until_valid": round(days_until_valid, 3) if days_until_valid is not None else None,
        "is_ca": is_ca,
        "path_length": path_length,
        "signature_algorithm": signature_algorithm,
        "public_key_algorithm": type(public_key).__name__,
        "public_key_size": getattr(public_key, "key_size", None),
        "san_domains": sorted(san_domains),
        "san_ips": sorted(san_ips),
        "extended_key_usage": extended_key_usage,
        "ocsp_urls": sorted(ocsp_urls),
        "ca_issuer_urls": sorted(ca_issuer_urls),
        "crl_urls": sorted(crl_urls),
    }


def _tls_handshake(
    ip: str, domain: str, port: int, timeout: float, *, verify: bool
) -> dict[str, Any]:
    context = ssl.create_default_context() if verify else ssl.SSLContext(
        ssl.PROTOCOL_TLS_CLIENT
    )
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((ip, int(port)), timeout=float(timeout))
    try:
        raw.settimeout(float(timeout))
        with context.wrap_socket(raw, server_hostname=domain) as tls:
            cert_der = tls.getpeercert(binary_form=True)
            if not cert_der:
                raise ssl.SSLError("peer did not present a certificate")
            cipher_info = tls.cipher()
            return {
                "certificate_der": cert_der,
                "peer_ip": str(tls.getpeername()[0]),
                "tls_version": tls.version(),
                "cipher": cipher_info[0] if cipher_info else None,
                "cipher_protocol": cipher_info[1] if cipher_info else None,
                "cipher_bits": cipher_info[2] if cipher_info else None,
            }
    finally:
        try:
            raw.close()
        except OSError:
            pass


def probe_tls_endpoint(
    ip: str, domain: str, port: int = 443, timeout: float = 8.0
) -> dict[str, Any]:
    """Retrieve the presented leaf cert and independently test platform trust/hostname."""
    presented = _tls_handshake(ip, domain, port, timeout, verify=False)
    verified = True
    verify_error = None
    try:
        _tls_handshake(ip, domain, port, timeout, verify=True)
    except ssl.SSLCertVerificationError as exc:
        verified = False
        verify_error = (
            f"{getattr(exc, 'verify_code', '')}: "
            f"{getattr(exc, 'verify_message', str(exc))}"
        ).strip(": ")
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        verified = False
        verify_error = f"{type(exc).__name__}: {str(exc)[:400]}"

    details = certificate_metadata(presented["certificate_der"])
    details.update({
        "domain": domain,
        "endpoint_ip": presented["peer_ip"],
        "port": int(port),
        "verified": verified,
        "verify_error": verify_error,
        "tls_version": presented["tls_version"],
        "cipher": presented["cipher"],
        "cipher_protocol": presented["cipher_protocol"],
        "cipher_bits": presented["cipher_bits"],
        "status": "valid" if verified else "verification_failed",
        "checked_at": time.time(),
    })
    return details


def resolve_addresses(
    domain: str,
    *,
    timeout: float = 5.0,
    resolvers: Iterable[str] | None = None,
) -> dict[str, Any]:
    resolver = dns.resolver.Resolver(configure=True)
    nameservers = tuple(
        str(value).strip()
        for value in (resolvers if resolvers is not None else config.DNS_RESOLVERS)
        if str(value).strip()
    )
    if nameservers:
        resolver.nameservers = list(nameservers)
    addresses: set[str] = set()
    errors = []
    for record_type in ("A", "AAAA"):
        try:
            answer = resolver.resolve(
                domain, record_type, lifetime=float(timeout),
                search=False, raise_on_no_answer=False,
            )
            if answer.rrset is None:
                continue
            for item in answer:
                try:
                    addresses.add(str(ipaddress.ip_address(item.to_text())))
                except ValueError:
                    continue
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
            errors.append(f"{record_type}: {type(exc).__name__}: {str(exc)[:180]}")
        except Exception as exc:
            errors.append(f"{record_type}: {type(exc).__name__}: {str(exc)[:180]}")
    return {
        "addresses": sorted(addresses, key=lambda value: (
            ipaddress.ip_address(value).version,
            int(ipaddress.ip_address(value)),
        )),
        "errors": errors,
        "resolver": ",".join(nameservers) if nameservers else "system",
    }


def resolve_ptr(
    ip: str,
    *,
    timeout: float = 5.0,
    resolvers: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Perform one reverse-DNS PTR lookup; returned names are graph-only."""
    address = ipaddress.ip_address(str(ip))
    resolver = dns.resolver.Resolver(configure=True)
    nameservers = tuple(
        str(value).strip()
        for value in (resolvers if resolvers is not None else config.DNS_RESOLVERS)
        if str(value).strip()
    )
    if nameservers:
        resolver.nameservers = list(nameservers)
    try:
        answer = resolver.resolve(
            dns.reversename.from_address(str(address)), "PTR",
            lifetime=float(timeout), search=False, raise_on_no_answer=False,
        )
        names = sorted({
            str(item.to_text()).strip().lower().rstrip(".")
            for item in (answer or []) if str(item.to_text()).strip()
        })
        return {"names": names, "error": None,
                "resolver": ",".join(nameservers) if nameservers else "system"}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {"names": [], "error": None,
                "resolver": ",".join(nameservers) if nameservers else "system"}
    except Exception as exc:
        return {"names": [], "error": f"{type(exc).__name__}: {str(exc)[:240]}",
                "resolver": ",".join(nameservers) if nameservers else "system"}


def _org_id(conn: sqlite3.Connection, org_name: str) -> int:
    conn.execute(
        "INSERT OR IGNORE INTO organization(name,created) VALUES(?,?)",
        (org_name, time.time()),
    )
    row = conn.execute(
        "SELECT id FROM organization WHERE name=?", (org_name,)
    ).fetchone()
    return int(row["id"])


def _existing_asset_is_out_of_scope(
    conn: sqlite3.Connection, org_id: int, kind: str, value: str
) -> bool:
    row = conn.execute(
        """SELECT 1 FROM asset
           WHERE org_id=? AND kind=? AND lower(value)=lower(?)
             AND upper(coalesce(scope,'CANDIDATE'))='OUT_OF_SCOPE' LIMIT 1""",
        (org_id, kind, str(value).strip()),
    ).fetchone()
    return row is not None


def _asset(conn, org_id: int, kind: str, value: str, scope: str = "THIRD_PARTY") -> int:
    asset_id, _ = db.insert_asset(conn, org_id, kind, value, scope=scope)
    return asset_id


def _record_certificate_graph(
    conn: sqlite3.Connection,
    org_id: int,
    certificate_id: str,
    details: dict[str, Any],
    *,
    source: str,
    evidence_ref: str,
    domain: str | None = None,
    endpoint_ip: str | None = None,
    confidence: float = 0.98,
) -> int:
    existing_certificate = conn.execute(
        """SELECT id FROM asset WHERE org_id=? AND kind='certificate'
           AND value=? AND upper(coalesce(scope,'CANDIDATE'))='OUT_OF_SCOPE' LIMIT 1""",
        (org_id, certificate_id),
    ).fetchone()
    if existing_certificate:
        return int(existing_certificate["id"])
    cert_asset_id = _asset(conn, org_id, "certificate", certificate_id)
    cert_changed = db.insert_observation(
        conn, cert_asset_id, source, "certificate_metadata",
        details, source_class="passive" if source == "ct_mirror" else "active",
        confidence=confidence, evidence_ref=evidence_ref,
    )
    cert_obs = conn.execute(
        """SELECT id FROM observation WHERE asset_id=? AND source=?
           AND key='certificate_metadata' ORDER BY id DESC LIMIT 1""",
        (cert_asset_id, source),
    ).fetchone()
    obs_ids = [int(cert_obs["id"])] if cert_obs else []

    for san_domain in details.get("san_domains") or []:
        normalized = _normalise_san_domain(san_domain)
        if not normalized or _existing_asset_is_out_of_scope(
            conn, org_id, "domain", normalized
        ):
            continue
        san_id = _asset(conn, org_id, "domain", normalized)
        store.edge(
            conn, cert_asset_id, san_id, "certificate_san_domain",
            confidence=confidence, obs_ids=obs_ids,
        )
    for organization in details.get("subject_organizations") or []:
        organization = str(organization).strip()
        if not organization or _existing_asset_is_out_of_scope(
            conn, org_id, "organization_entity", organization
        ):
            continue
        organization_id = _asset(conn, org_id, "organization_entity", organization)
        store.edge(
            conn, cert_asset_id, organization_id,
            "certificate_subject_organization",
            confidence=confidence, obs_ids=obs_ids,
        )
    issuer_dn = str(details.get("issuer_dn") or "").strip()
    if issuer_dn and not _existing_asset_is_out_of_scope(
        conn, org_id, "certificate_issuer", issuer_dn
    ):
        issuer_id = _asset(conn, org_id, "certificate_issuer", issuer_dn)
        store.edge(
            conn, cert_asset_id, issuer_id, "certificate_issued_by",
            confidence=confidence, obs_ids=obs_ids,
        )
    for san_ip in details.get("san_ips") or []:
        try:
            normalized_ip = str(ipaddress.ip_address(san_ip))
        except ValueError:
            continue
        if _existing_asset_is_out_of_scope(conn, org_id, "ip", normalized_ip):
            continue
        san_id = _asset(conn, org_id, "ip", normalized_ip)
        store.edge(
            conn, cert_asset_id, san_id, "certificate_san_ip",
            confidence=confidence, obs_ids=obs_ids,
        )

    if domain and not _existing_asset_is_out_of_scope(
        conn, org_id, "domain", domain
    ):
        domain_id = _asset(conn, org_id, "domain", domain, scope="CANDIDATE")
        store.edge(
            conn, domain_id, cert_asset_id,
            "ct_certificate_observed" if source == "ct_mirror" else "presents_certificate",
            confidence=confidence, obs_ids=obs_ids,
        )
    if endpoint_ip:
        try:
            endpoint_ip = str(ipaddress.ip_address(endpoint_ip))
            if _existing_asset_is_out_of_scope(conn, org_id, "ip", endpoint_ip):
                return cert_asset_id
            ip_id = _asset(conn, org_id, "ip", endpoint_ip)
            if domain and not _existing_asset_is_out_of_scope(conn, org_id, "domain", domain):
                domain_id = _asset(conn, org_id, "domain", domain, scope="CANDIDATE")
                store.edge(
                    conn, domain_id, ip_id, "tls_endpoint_ip",
                    confidence=confidence, obs_ids=obs_ids,
                )
            store.edge(
                conn, cert_asset_id, ip_id, "certificate_endpoint_ip",
                confidence=confidence, obs_ids=obs_ids,
            )
        except ValueError:
            pass
    return cert_asset_id


def _ingest_ct_records(
    conn: sqlite3.Connection, org_id: int, root: str, ct_path=None
) -> tuple[int, set[str], set[str], set[str]]:
    snapshot = ct_mirror.certificates_for_domain(root, path=ct_path)
    records = snapshot.get("certificates") or []
    in_scope_names: set[str] = {root}
    related_names: set[str] = set()
    related_ips: set[str] = set()
    for record in records:
        san_names = [
            item["name"] for item in (record.get("names") or [])
            if item.get("name_kind") == "domain"
        ]
        san_ips = [
            item["name"] for item in (record.get("names") or [])
            if item.get("name_kind") == "ip"
        ]
        details = {
            "source": "certificate_transparency",
            "entry_type": record.get("entry_type"),
            "entry_sha256": record.get("entry_sha256"),
            "fingerprint_sha256": record.get("fingerprint_sha256"),
            "fingerprint_sha1": record.get("fingerprint_sha1"),
            "subject_cn": record.get("subject_cn"),
            "subject_dn": record.get("subject_dn") or "",
            "issuer_dn": record.get("issuer_dn") or "",
            "serial_number": record.get("serial_number"),
            "not_before": record.get("not_before"),
            "not_after": record.get("not_after"),
            "signature_algorithm": record.get("signature_algorithm"),
            "public_key_algorithm": record.get("public_key_algorithm"),
            "public_key_size": record.get("public_key_size"),
            "san_domains": sorted(set(san_names)),
            "san_ips": sorted(set(san_ips)),
            "ocsp_urls": record.get("ocsp_urls") or [],
            "ca_issuer_urls": record.get("ca_issuer_urls") or [],
            "crl_urls": record.get("crl_urls") or [],
            "log_name": record.get("log_name"),
            "log_operator": record.get("operator"),
            "leaf_index": record.get("leaf_index"),
            "timestamp_ms": record.get("timestamp_ms"),
            "ct_mirror_complete": snapshot.get("complete", False),
        }
        fingerprint = record.get("fingerprint_sha256")
        entry_hash = str(record.get("entry_sha256") or "")
        certificate_id = (
            "sha256:" + str(fingerprint).lower()
            if fingerprint else "ct-entry:" + entry_hash
        )
        if _existing_asset_is_out_of_scope(
            conn, org_id, "certificate", certificate_id
        ):
            continue
        in_scope_names.update(
            value for value in san_names if _under_root(value, root)
        )
        related_names.update(san_names)
        related_ips.update(san_ips)
        evidence_ref = str(record.get("evidence_ref") or (
            f"ct://{record.get('log_id')}/{record.get('leaf_index')}"
        ))
        now = time.time()
        conn.execute(
            """INSERT INTO certificate_ct_inventory(
                   org_id,certificate_id,fingerprint_sha256,fingerprint_sha1,
                   entry_sha256,entry_type,subject_dn,issuer_dn,serial_number,
                   not_before,not_after,log_name,
                   log_operator,leaf_index,names_json,first_seen,last_seen,evidence_ref
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(org_id,certificate_id,log_name,leaf_index) DO UPDATE SET
                   names_json=excluded.names_json,last_seen=excluded.last_seen""",
            (
                org_id, certificate_id, fingerprint, details.get("fingerprint_sha1"),
                entry_hash, int(record.get("entry_type") or 0), details["subject_dn"],
                details["issuer_dn"], details["serial_number"],
                details["not_before"], details["not_after"],
                str(record.get("log_name") or ""), str(record.get("operator") or ""),
                int(record.get("leaf_index") or 0),
                json.dumps(details, ensure_ascii=False, sort_keys=True),
                now, now, evidence_ref,
            ),
        )
        _record_certificate_graph(
            conn, org_id, certificate_id, details,
            source="ct_mirror", evidence_ref=evidence_ref,
            confidence=0.99,
        )
        for matched in record.get("matched_names") or []:
            normalized = _normalise_san_domain(matched)
            if (
                normalized
                and _under_root(normalized, root)
                and not _existing_asset_is_out_of_scope(conn, org_id, "domain", normalized)
            ):
                host_id = _asset(conn, org_id, "domain", normalized, scope="CANDIDATE")
                cert_id = _asset(conn, org_id, "certificate", certificate_id)
                store.edge(
                    conn, host_id, cert_id, "ct_certificate_observed",
                    confidence=0.99,
                )
    return len(records), in_scope_names, related_names, related_ips


def _save_tls_result(
    conn: sqlite3.Connection,
    org_id: int,
    domain: str,
    ip: str,
    port: int,
    details: dict[str, Any],
) -> tuple[str, bool]:
    now = float(details.get("checked_at") or time.time())
    fingerprint = details.get("fingerprint_sha256")
    verified = bool(details.get("verified"))
    status = str(details.get("status") or ("valid" if verified else "verification_failed"))
    serialized = json.dumps(details, sort_keys=True, ensure_ascii=False, default=str)
    previous = conn.execute(
        """SELECT * FROM certificate_current
           WHERE org_id=? AND domain=? AND endpoint_ip=? AND port=?""",
        (org_id, domain, ip, port),
    ).fetchone()
    if previous:
        old_details = json.loads(previous["details_json"])
        old_fingerprint = previous["fingerprint_sha256"]
        if old_fingerprint != fingerprint:
            event_type = "certificate_changed"
        elif bool(previous["verified"]) != verified:
            event_type = "validation_changed"
        elif previous["status"] != status:
            event_type = "endpoint_status_changed"
        else:
            event_type = None
    else:
        event_type = "first_observed"

    first_seen = float(previous["first_seen"]) if previous else now
    conn.execute(
        """INSERT INTO certificate_current(
               org_id,domain,endpoint_ip,port,status,fingerprint_sha256,verified,
               verify_error,details_json,first_seen,last_seen
           ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(org_id,domain,endpoint_ip,port) DO UPDATE SET
               status=excluded.status,fingerprint_sha256=excluded.fingerprint_sha256,
               verified=excluded.verified,verify_error=excluded.verify_error,
               details_json=excluded.details_json,last_seen=excluded.last_seen""",
        (
            org_id, domain, ip, port, status, fingerprint, int(verified),
            details.get("verify_error"), serialized, first_seen, now,
        ),
    )
    if event_type:
        conn.execute(
            """INSERT INTO certificate_event(
                   org_id,domain,endpoint_ip,port,event_type,fingerprint_sha256,
                   verified,details_json,observed_at,evidence_ref
               ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                org_id, domain, ip, port, event_type, fingerprint,
                int(verified), serialized, now,
                f"tls://{domain}:{port}@{ip}",
            ),
        )
    return status, bool(event_type)


def _enrich_asn(conn: sqlite3.Connection, org_id: int, ip_values: Iterable[str]) -> int:
    unique_ips = sorted(set(ip_values))
    if not unique_ips:
        return 0
    try:
        from . import local_ip_asn
        result = local_ip_asn.lookup_many(unique_ips)
    except Exception:
        return 0
    mappings = result.get("items") or []
    edges = 0
    for item in mappings:
        ip_value = str(item.get("ip") or "")
        asn = item.get("asn")
        if not ip_value or not asn:
            continue
        try:
            address = ipaddress.ip_address(ip_value)
            if not address.is_global:
                continue
            asn_number = int(asn)
        except (ValueError, TypeError):
            continue
        if _existing_asset_is_out_of_scope(conn, org_id, "ip", str(address)):
            continue
        asn_value = f"AS{asn_number}"
        if _existing_asset_is_out_of_scope(conn, org_id, "asn", asn_value):
            continue
        ip_id = _asset(conn, org_id, "ip", str(address))
        asn_id = _asset(conn, org_id, "asn", asn_value)
        changed = db.insert_observation(
            conn, ip_id, "certificate_intel", "local_ip2asn",
            {
                "asn": asn_number,
                "asn_label": f"AS{asn_number}",
                "country_code": item.get("country_code"),
                "asn_name": item.get("asn_name"),
                "dataset": "Local IPtoASN snapshot",
            },
            source_class="local", confidence=0.95,
            evidence_ref="https://iptoasn.com/data/ip2asn-combined.tsv.gz",
        )
        obs = conn.execute(
            """SELECT id FROM observation WHERE asset_id=?
               AND source='certificate_intel' AND key='local_ip2asn'
               ORDER BY id DESC LIMIT 1""",
            (ip_id,),
        ).fetchone()
        store.edge(
            conn, ip_id, asn_id, "origin_asn",
            confidence=0.95, obs_ids=[int(obs["id"])] if obs else [],
        )
        edges += 1
    return edges


def _enrich_geoip(conn: sqlite3.Connection, org_id: int, ip_values: Iterable[str]) -> int:
    """Attach offline GeoIP snapshot metadata to all mapped public IP assets."""
    unique_ips = sorted(set(ip_values))
    if not unique_ips:
        return 0
    try:
        from . import local_geoip
        result = local_geoip.lookup_many(unique_ips)
    except Exception:
        return 0
    enriched = 0
    for item in result.get("items") or []:
        ip_value = str(item.get("ip") or "")
        if not ip_value:
            continue
        if _existing_asset_is_out_of_scope(conn, org_id, "ip", ip_value):
            continue
        ip_id = _asset(conn, org_id, "ip", ip_value)
        db.insert_observation(
            conn, ip_id, "certificate_intel", "local_geoip",
            item, source_class="local", confidence=0.8,
            evidence_ref=item.get("attribution_url") or "https://db-ip.com/",
        )
        country = str(item.get("country_code") or "").strip().upper()
        if country and not _existing_asset_is_out_of_scope(
            conn, org_id, "geo_country", country
        ):
            country_id = _asset(conn, org_id, "geo_country", country)
            store.edge(
                conn, ip_id, country_id, "geolocated_in_country",
                confidence=0.8,
            )
        enriched += 1
    return enriched


def _match_sslbl(conn: sqlite3.Connection, org_id: int) -> dict[str, Any]:
    """Correlate certificate SHA-1 fingerprints to cached public SSLBL listings."""
    fingerprint_to_assets: dict[str, set[int]] = {}
    for row in conn.execute(
        """SELECT certificate_id,fingerprint_sha1 FROM certificate_ct_inventory
           WHERE org_id=? AND fingerprint_sha1 IS NOT NULL""", (org_id,)
    ).fetchall():
        fingerprint = str(row["fingerprint_sha1"]).lower()
        if _existing_asset_is_out_of_scope(
            conn, org_id, "certificate", str(row["certificate_id"])
        ):
            continue
        if _existing_asset_is_out_of_scope(
            conn, org_id, "certificate_sha1", fingerprint
        ):
            continue
        asset_id = _asset(conn, org_id, "certificate", str(row["certificate_id"]))
        fingerprint_to_assets.setdefault(fingerprint, set()).add(asset_id)
    for row in conn.execute(
        "SELECT domain,endpoint_ip,details_json FROM certificate_current WHERE org_id=?", (org_id,)
    ).fetchall():
        if _existing_asset_is_out_of_scope(conn, org_id, "domain", row["domain"]):
            continue
        if _existing_asset_is_out_of_scope(conn, org_id, "ip", row["endpoint_ip"]):
            continue
        try:
            details = json.loads(row["details_json"] or "{}")
        except (TypeError, ValueError):
            continue
        fingerprint = str(details.get("fingerprint_sha1") or "").lower()
        sha256 = str(details.get("fingerprint_sha256") or "").lower()
        if fingerprint and sha256:
            if _existing_asset_is_out_of_scope(
                conn, org_id, "certificate_sha1", fingerprint
            ):
                continue
            certificate_value = "sha256:" + sha256
            if _existing_asset_is_out_of_scope(conn, org_id, "certificate", certificate_value):
                continue
            asset_id = _asset(conn, org_id, "certificate", certificate_value)
            fingerprint_to_assets.setdefault(fingerprint, set()).add(asset_id)
    if not fingerprint_to_assets:
        return {"matches": [], "feed": None, "source_errors": []}
    from . import sslbl
    result = sslbl.match_certificates(fingerprint_to_assets.keys())
    for match in result.get("matches") or []:
        fingerprint = str(match.get("sha1_fingerprint") or "").lower()
        evidence = {
            "source": "abuse.ch SSLBL",
            "classification": "certificate fingerprint listed by SSLBL",
            "interpretation": (
                "A feed match is not proof that the present endpoint is compromised. "
                "Check certificate reuse, endpoint ownership and independent evidence."
            ),
            **match,
        }
        for asset_id in fingerprint_to_assets.get(fingerprint, set()):
            db.insert_observation(
                conn, asset_id, "sslbl", "certificate_blacklist_match",
                evidence, source_class="passive", confidence=0.75,
                evidence_ref=sslbl.FEED["url"],
            )
    conn.commit()
    return result



def _add_certificate_finding(
    conn: sqlite3.Connection,
    asset_id: int,
    *,
    kind: str,
    severity: str,
    text: str,
    description: str,
    evidence: dict[str, Any],
    obs_ids: list[int],
) -> bool:
    existing = conn.execute(
        """SELECT id FROM finding
           WHERE asset_id=? AND kind=? AND text=? AND state='open' LIMIT 1""",
        (asset_id, kind, text),
    ).fetchone()
    if existing:
        return False
    conn.execute(
        """INSERT INTO finding(
               asset_id,kind,type,severity,state,text,description,obs_ids,
               created,confidence,evidence,proof_class
           ) VALUES(?,?,?,?,'open',?,?,?,?,?,?,?)""",
        (
            asset_id, kind, kind, severity, text, description,
            json.dumps(sorted(set(obs_ids))), time.time(), 0.95,
            json.dumps(evidence, ensure_ascii=False, sort_keys=True, default=str),
            "certificate-intelligence",
        ),
    )
    return True


def _evaluate_tls_findings(
    conn: sqlite3.Connection,
    asset_id: int,
    details: dict[str, Any],
    obs_ids: list[int],
) -> int:
    """Create deduplicated review findings for objective TLS certificate defects."""
    domain = str(details.get("domain") or "")
    endpoint = str(details.get("endpoint_ip") or "")
    evidence = {
        "domain": domain,
        "endpoint_ip": endpoint,
        "port": details.get("port", 443),
        "fingerprint_sha256": details.get("fingerprint_sha256"),
        "fingerprint_sha1": details.get("fingerprint_sha1"),
        "issuer_dn": details.get("issuer_dn"),
        "not_before": details.get("not_before"),
        "not_after": details.get("not_after"),
        "verify_error": details.get("verify_error"),
        "tls_version": details.get("tls_version"),
        "cipher": details.get("cipher"),
        "cipher_bits": details.get("cipher_bits"),
        "signature_algorithm": details.get("signature_algorithm"),
        "public_key_algorithm": details.get("public_key_algorithm"),
        "public_key_size": details.get("public_key_size"),
    }
    added = 0

    if not details.get("verified"):
        message = str(details.get("verify_error") or "system trust or hostname validation failed")
        added += int(_add_certificate_finding(
            conn, asset_id, kind="tls_certificate_verification",
            severity="medium",
            text=f"TLS certificate validation failed for {domain} ({endpoint})",
            description=message, evidence=evidence, obs_ids=obs_ids,
        ))

    remaining = details.get("days_remaining")
    if isinstance(remaining, (int, float)):
        if remaining < 0:
            added += int(_add_certificate_finding(
                conn, asset_id, kind="tls_certificate_expired",
                severity="high",
                text=f"TLS certificate is expired for {domain} ({endpoint})",
                description=f"Certificate notAfter is {details.get('not_after')}",
                evidence=evidence, obs_ids=obs_ids,
            ))
        elif remaining <= 30:
            added += int(_add_certificate_finding(
                conn, asset_id, kind="tls_certificate_expiring",
                severity="medium",
                text=f"TLS certificate expires within 30 days for {domain} ({endpoint})",
                description=f"Certificate expires in {remaining:.1f} days ({details.get('not_after')})",
                evidence=evidence, obs_ids=obs_ids,
            ))

    days_until_valid = details.get("days_until_valid")
    if isinstance(days_until_valid, (int, float)) and days_until_valid > 0:
        added += int(_add_certificate_finding(
            conn, asset_id, kind="tls_certificate_not_yet_valid",
            severity="medium",
            text=f"TLS certificate is not yet valid for {domain} ({endpoint})",
            description=f"Certificate notBefore is {details.get('not_before')}",
            evidence=evidence, obs_ids=obs_ids,
        ))

    algorithm = str(details.get("public_key_algorithm") or "").lower()
    key_size = details.get("public_key_size")
    if "rsa" in algorithm and isinstance(key_size, int) and key_size < 2048:
        added += int(_add_certificate_finding(
            conn, asset_id, kind="tls_weak_public_key",
            severity="high",
            text=f"TLS certificate uses an RSA key smaller than 2048 bits for {domain}",
            description=f"Observed RSA key size: {key_size} bits",
            evidence=evidence, obs_ids=obs_ids,
        ))
    signature = str(details.get("signature_algorithm") or "").casefold()
    if "sha1" in signature or "md5" in signature:
        added += int(_add_certificate_finding(
            conn, asset_id, kind="tls_weak_signature_algorithm",
            severity="medium",
            text=f"TLS certificate uses a legacy signature algorithm for {domain}",
            description=f"Observed signature algorithm: {details.get('signature_algorithm')}",
            evidence=evidence, obs_ids=obs_ids,
        ))
    tls_version = str(details.get("tls_version") or "").upper()
    if tls_version in {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"}:
        added += int(_add_certificate_finding(
            conn, asset_id, kind="tls_legacy_protocol",
            severity="high" if tls_version.startswith("SSL") else "medium",
            text=f"Endpoint {domain} negotiates legacy protocol {tls_version}",
            description=f"Observed TLS protocol version: {tls_version}",
            evidence=evidence, obs_ids=obs_ids,
        ))
    cipher_bits = details.get("cipher_bits")
    if isinstance(cipher_bits, int) and cipher_bits < 128:
        added += int(_add_certificate_finding(
            conn, asset_id, kind="tls_weak_cipher",
            severity="high",
            text=f"Endpoint {domain} negotiates a cipher below 128 bits",
            description=f"Observed cipher: {details.get('cipher')} ({cipher_bits} bits)",
            evidence=evidence, obs_ids=obs_ids,
        ))
    return added


def collect(
    roots: Iterable[str],
    *,
    org_name: str = "Local",
    path=None,
    ct_path=None,
    port: int = 443,
    timeout: float = 8.0,
    delay_seconds: float = 0.25,
    include_ct: bool = True,
    check_tls: bool = True,
    check_sslbl: bool = True,
    check_ptr: bool = True,
    resolver_fn: Callable | None = None,
    probe_fn: Callable | None = None,
) -> dict[str, Any]:
    """Build CT/SAN relationships and optionally verify TLS for in-scope public hosts."""
    requested_roots = sorted({dns_history.normalize_domain(root) for root in roots})
    if not requested_roots:
        raise ValueError("Provide at least one --cert-root or positional root domain")
    if not 1 <= int(port) <= 65535:
        raise ValueError("TLS port must be between 1 and 65535")
    if timeout <= 0 or delay_seconds < 0:
        raise ValueError("TLS timeout must be positive and delay cannot be negative")
    resolver_fn = resolver_fn or resolve_addresses
    probe_fn = probe_fn or probe_tls_endpoint

    conn = _connect(path)
    try:
        org_id = _org_id(conn, org_name)
        skipped_out_of_scope_roots = [
            root for root in requested_roots
            if _existing_asset_is_out_of_scope(conn, org_id, "domain", root)
        ]
        normalized_roots = [
            root for root in requested_roots
            if root not in set(skipped_out_of_scope_roots)
        ]
        names_by_root: dict[str, set[str]] = {root: {root} for root in normalized_roots}
        ct_count = 0
        related_domains: set[str] = set()
        related_ips: set[str] = set()
        ct_complete: dict[str, bool] = {}
        for root in normalized_roots:
            if include_ct:
                count, ct_names, related, related_ip_values = _ingest_ct_records(
                    conn, org_id, root, ct_path=ct_path
                )
                ct_count += count
                names_by_root[root].update(
                    name for name in ct_names
                    if not _existing_asset_is_out_of_scope(conn, org_id, "domain", name)
                )
                related_domains.update(
                    name for name in related
                    if not _existing_asset_is_out_of_scope(conn, org_id, "domain", name)
                )
                related_ips.update(
                    ip for ip in related_ip_values
                    if not _existing_asset_is_out_of_scope(conn, org_id, "ip", ip)
                )
                snapshot = ct_mirror.certificates_for_domain(root, path=ct_path)
                ct_complete[root] = bool(snapshot.get("complete"))
            inventory = conn.execute(
                """SELECT value FROM asset WHERE org_id=? AND kind='domain'
                   AND upper(coalesce(scope,'CANDIDATE'))<>'OUT_OF_SCOPE'
                   ORDER BY value""",
                (org_id,),
            ).fetchall()
            for row in inventory:
                candidate = str(row["value"] or "").lower().rstrip(".")
                if _under_root(candidate, root):
                    try:
                        names_by_root[root].add(dns_history.normalize_domain(candidate))
                    except ValueError:
                        pass

        domains = sorted({
            domain for domain in set().union(*names_by_root.values())
            if not _existing_asset_is_out_of_scope(conn, org_id, "domain", domain)
        })
        summary: dict[str, Any] = {
            "status": "updated",
            "organization": org_name,
            "roots": normalized_roots,
            "skipped_out_of_scope_roots": sorted(skipped_out_of_scope_roots),
            "ct_certificates_ingested": ct_count,
            "ct_complete_by_root": ct_complete,
            "domains_in_scope": len(domains),
            "tls_enabled": bool(check_tls),
            "tls_port": int(port),
            "tls_endpoints_checked": 0,
            "tls_valid": 0,
            "tls_verification_failed": 0,
            "tls_expired": 0,
            "tls_expiring_30_days": 0,
            "dns_errors": [],
            "tls_errors": [],
            "tls_scope_denied": [],
            "related_domains": len(related_domains),
            "related_ips": 0,
            "asn_edges_added": 0,
            "geoip_enriched": 0,
            "ptr_names": 0,
            "sslbl_matches": [],
            "sslbl_feed": None,
            "sslbl_errors": [],
            "findings_added": 0,
        }
        if skipped_out_of_scope_roots and not normalized_roots:
            summary["status"] = "skipped"

        endpoint_ips: set[str] = set()
        if check_tls:
            for domain in domains:
                if _existing_asset_is_out_of_scope(conn, org_id, "domain", domain):
                    continue
                try:
                    resolved = resolver_fn(domain, timeout=timeout)
                except TypeError:
                    resolved = resolver_fn(domain)
                except Exception as exc:
                    resolved = {"addresses": [], "errors": [f"{type(exc).__name__}: {str(exc)[:240]}"]}
                addresses = resolved.get("addresses") or []
                for error in resolved.get("errors") or []:
                    summary["dns_errors"].append({
                        "domain": domain, "error": str(error),
                    })
                domain_id = _asset(conn, org_id, "domain", domain, scope="CANDIDATE")
                for raw_ip in addresses:
                    try:
                        address = ipaddress.ip_address(str(raw_ip))
                    except ValueError:
                        continue
                    if not address.is_global:
                        continue
                    ip_value = str(address)
                    ip_id = _asset(conn, org_id, "ip", ip_value)
                    if _existing_asset_is_out_of_scope(conn, org_id, "ip", ip_value):
                        continue
                    endpoint_ips.add(ip_value)
                    store.edge(conn, domain_id, ip_id, "resolves_to", confidence=0.95)
                    # Both the hostname and the destination IP must be individually
                    # VERIFIED. This prevents a verified domain from implicitly
                    # authorizing probes against shared/CDN/third-party addresses.
                    try:
                        scope.require_active(
                            conn,
                            domain_id,
                            ai_decision="certificate_intel",
                            action="tls_probe_domain",
                        )
                        scope.require_active(
                            conn,
                            ip_id,
                            ai_decision="certificate_intel",
                            action="tls_probe_ip",
                        )
                    except scope.ScopeDenied as exc:
                        summary["tls_scope_denied"].append({
                            "domain": domain,
                            "endpoint_ip": ip_value,
                            "reason": str(exc)[:240],
                        })
                        continue
                    try:
                        details = probe_fn(
                            ip_value, domain, int(port), float(timeout)
                        )
                        if not isinstance(details, dict):
                            raise TypeError("TLS probe must return a metadata dictionary")
                        details = dict(details)
                        details.setdefault("domain", domain)
                        details.setdefault("endpoint_ip", ip_value)
                        details.setdefault("port", int(port))
                        details.setdefault("checked_at", time.time())
                        details.setdefault("status", "valid" if details.get("verified") else "verification_failed")
                        related_domains.update(
                            value for value in (details.get("san_domains") or [])
                            if isinstance(value, str)
                        )
                        related_ips.update(
                            value for value in (details.get("san_ips") or [])
                            if isinstance(value, str)
                        )
                        status, changed = _save_tls_result(
                            conn, org_id, domain, ip_value, int(port), details
                        )
                        fingerprint = details.get("fingerprint_sha256")
                        if fingerprint:
                            cert_id = "sha256:" + str(fingerprint).lower()
                            _record_certificate_graph(
                                conn, org_id, cert_id, details,
                                source="tls_probe",
                                evidence_ref=f"tls://{domain}:{port}@{ip_value}",
                                domain=domain, endpoint_ip=ip_value,
                            )
                        db.insert_observation(
                            conn, domain_id, "certificate_intel",
                            f"tls:{ip_value}:{port}", details,
                            source_class="active", confidence=0.99,
                            evidence_ref=f"tls://{domain}:{port}@{ip_value}",
                        )
                        domain_observation = conn.execute(
                            """SELECT id FROM observation WHERE asset_id=?
                               AND source='certificate_intel' AND key=?
                               ORDER BY id DESC LIMIT 1""",
                            (domain_id, f"tls:{ip_value}:{port}"),
                        ).fetchone()
                        cert_asset_id = None
                        certificate_observation = None
                        if fingerprint:
                            cert_asset_id = _asset(
                                conn, org_id, "certificate",
                                "sha256:" + str(fingerprint).lower(),
                            )
                            certificate_observation = conn.execute(
                                """SELECT id FROM observation WHERE asset_id=?
                                   AND source='tls_probe' AND key='certificate_metadata'
                                   ORDER BY id DESC LIMIT 1""",
                                (cert_asset_id,),
                            ).fetchone()
                        evidence_ids = [
                            int(row["id"]) for row in
                            (domain_observation, certificate_observation) if row
                        ]
                        summary["findings_added"] += _evaluate_tls_findings(
                            conn, cert_asset_id or domain_id, details, evidence_ids
                        )
                        summary["tls_endpoints_checked"] += 1
                        if details.get("verified"):
                            summary["tls_valid"] += 1
                        else:
                            summary["tls_verification_failed"] += 1
                        remaining = details.get("days_remaining")
                        if isinstance(remaining, (float, int)):
                            if remaining < 0:
                                summary["tls_expired"] += 1
                            elif remaining <= 30:
                                summary["tls_expiring_30_days"] += 1
                        if status not in {"valid", "verification_failed"}:
                            summary["tls_errors"].append({
                                "domain": domain, "ip": ip_value, "status": status,
                            })
                    except Exception as exc:
                        failure = {
                            "domain": domain,
                            "endpoint_ip": ip_value,
                            "port": int(port),
                            "status": "tls_error",
                            "error": f"{type(exc).__name__}: {str(exc)[:400]}",
                            "checked_at": time.time(),
                        }
                        _save_tls_result(
                            conn, org_id, domain, ip_value, int(port), failure
                        )
                        summary["tls_errors"].append({
                            "domain": domain, "ip": ip_value,
                            "error": failure["error"],
                        })
                    if delay_seconds:
                        time.sleep(delay_seconds)

        ptr_names: set[str] = set()
        if check_ptr:
            for ip_value in sorted(endpoint_ips):
                if _existing_asset_is_out_of_scope(conn, org_id, "ip", ip_value):
                    continue
                ptr_result = resolve_ptr(ip_value, timeout=timeout)
                if ptr_result.get("error"):
                    summary["dns_errors"].append({
                        "ip": ip_value, "record_type": "PTR",
                        "error": ptr_result["error"],
                    })
                ip_id = _asset(conn, org_id, "ip", ip_value)
                for ptr_name in ptr_result.get("names") or []:
                    if _existing_asset_is_out_of_scope(conn, org_id, "domain", ptr_name):
                        continue
                    try:
                        ptr_domain = dns_history.normalize_domain(ptr_name)
                    except ValueError:
                        continue
                    ptr_names.add(ptr_domain)
                    ptr_id = _asset(conn, org_id, "domain", ptr_domain)
                    changed = db.insert_observation(
                        conn, ip_id, "certificate_intel", "reverse_dns_ptr",
                        {"ip": ip_value, "ptr": ptr_domain,
                         "resolver": ptr_result.get("resolver")},
                        source_class="passive", confidence=0.9,
                        evidence_ref=f"dns-ptr://{ip_value}",
                    )
                    obs = conn.execute(
                        """SELECT id FROM observation WHERE asset_id=?
                           AND source='certificate_intel' AND key='reverse_dns_ptr'
                           ORDER BY id DESC LIMIT 1""",
                        (ip_id,),
                    ).fetchone()
                    store.edge(
                        conn, ip_id, ptr_id, "reverse_dns_name",
                        confidence=0.9, obs_ids=[int(obs["id"])] if obs else [],
                    )
                if delay_seconds:
                    time.sleep(delay_seconds)
        summary["ptr_names"] = len(ptr_names)
        summary["related_domains"] = len(related_domains | ptr_names)
        all_public_ips = {
            ip_value for ip_value in endpoint_ips
            if not _existing_asset_is_out_of_scope(conn, org_id, "ip", ip_value)
        }
        for raw_ip in related_ips:
            try:
                address = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            normalized_ip = str(address)
            if address.is_global and not _existing_asset_is_out_of_scope(
                conn, org_id, "ip", normalized_ip
            ):
                all_public_ips.add(normalized_ip)
        summary["related_ips"] = len(all_public_ips)
        summary["tls_related_ips"] = len(endpoint_ips)
        summary["asn_edges_added"] = _enrich_asn(conn, org_id, all_public_ips)
        summary["geoip_enriched"] = _enrich_geoip(conn, org_id, all_public_ips)
        if check_sslbl:
            sslbl_result = _match_sslbl(conn, org_id)
            summary["sslbl_matches"] = sslbl_result.get("matches") or []
            summary["sslbl_feed"] = sslbl_result.get("feed")
            summary["sslbl_errors"] = sslbl_result.get("source_errors") or []
        conn.commit()
        summary["certificate_current"] = int(conn.execute(
            "SELECT COUNT(*) FROM certificate_current WHERE org_id=?",
            (org_id,),
        ).fetchone()[0])
        summary["certificate_history_events"] = int(conn.execute(
            "SELECT COUNT(*) FROM certificate_event WHERE org_id=?",
            (org_id,),
        ).fetchone()[0])
        summary["ct_inventory_records"] = int(conn.execute(
            "SELECT COUNT(*) FROM certificate_ct_inventory WHERE org_id=?",
            (org_id,),
        ).fetchone()[0])
        if summary["dns_errors"] or summary["tls_errors"] or summary["tls_scope_denied"] or summary["sslbl_errors"]:
            summary["status"] = "partial"
        return summary
    finally:
        conn.close()


def status(*, org_name: str = "Local", path=None) -> dict[str, Any]:
    conn = _connect(path)
    try:
        org = conn.execute(
            "SELECT id FROM organization WHERE name=?", (org_name,)
        ).fetchone()
        if not org:
            return {
                "database": str(database_path(path)),
                "certificate_current": 0,
                "certificate_history_events": 0,
                "ct_inventory_records": 0,
            }
        org_id = int(org["id"])
        return {
            "database": str(database_path(path)),
            "certificate_current": int(conn.execute(
                "SELECT COUNT(*) FROM certificate_current WHERE org_id=?", (org_id,)
            ).fetchone()[0]),
            "certificate_history_events": int(conn.execute(
                "SELECT COUNT(*) FROM certificate_event WHERE org_id=?", (org_id,)
            ).fetchone()[0]),
            "ct_inventory_records": int(conn.execute(
                "SELECT COUNT(*) FROM certificate_ct_inventory WHERE org_id=?", (org_id,)
            ).fetchone()[0]),
            "invalid_current": int(conn.execute(
                "SELECT COUNT(*) FROM certificate_current WHERE org_id=? AND verified=0",
                (org_id,),
            ).fetchone()[0]),
        }
    finally:
        conn.close()


__all__ = [
    "database_path", "certificate_metadata", "probe_tls_endpoint",
    "resolve_addresses", "resolve_ptr", "collect", "status",
]
