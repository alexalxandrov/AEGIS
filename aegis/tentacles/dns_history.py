"""Append-only DNS change history for explicitly supplied domain scopes.

The collector queries existing names from the supplied root, local inventory and
selected CT mirror. It does not brute-force wordlists or expand beyond the root.
"""
from __future__ import annotations

import ipaddress
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Iterable

import dns.exception
import dns.rdatatype
import dns.resolver

from .. import config, db, store

DEFAULT_TYPES = ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "CAA", "SRV", "DS", "DNSKEY")
LINK_TYPES = {
    "A": ("ip", "resolves_to"),
    "AAAA": ("ip", "resolves_to"),
    "CNAME": ("domain", "cname_to"),
    "NS": ("domain", "nameserver"),
    "MX": ("domain", "mail_exchange"),
}


def database_path(path=None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "aegis.db"))


def _connect(path=None) -> sqlite3.Connection:
    conn = db.connect(database_path(path))
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS dns_history_current (
            org_id INTEGER NOT NULL,
            root_domain TEXT NOT NULL,
            qname TEXT NOT NULL,
            rrtype TEXT NOT NULL,
            rdata TEXT NOT NULL,
            ttl INTEGER NOT NULL,
            resolver TEXT NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            expires_at REAL,
            PRIMARY KEY(org_id,qname,rrtype,rdata,resolver)
        );
        CREATE INDEX IF NOT EXISTS ix_dns_history_current_lookup
            ON dns_history_current(org_id,root_domain,qname,rrtype);
        CREATE TABLE IF NOT EXISTS dns_history_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL,
            root_domain TEXT NOT NULL,
            qname TEXT NOT NULL,
            rrtype TEXT NOT NULL,
            rdata TEXT NOT NULL,
            ttl INTEGER NOT NULL DEFAULT 0,
            resolver TEXT NOT NULL,
            event_type TEXT NOT NULL CHECK(event_type IN ('added','removed')),
            observed_at REAL NOT NULL,
            evidence_ref TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_dns_history_event_lookup
            ON dns_history_event(org_id,qname,rrtype,observed_at);
        CREATE TABLE IF NOT EXISTS dns_history_query (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL,
            root_domain TEXT NOT NULL,
            qname TEXT NOT NULL,
            rrtype TEXT NOT NULL,
            resolver TEXT NOT NULL,
            outcome TEXT NOT NULL,
            answer_count INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            observed_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_dns_history_query_scope
            ON dns_history_query(org_id,root_domain,observed_at);
    """)
    conn.commit()
    return conn


def normalize_domain(value: str) -> str:
    raw = str(value or "").strip().rstrip(".").lower()
    if not raw or raw.startswith("*.") or "/" in raw:
        raise ValueError(f"Not a root domain: {value!r}")
    try:
        name = raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid IDNA domain: {value!r}") from exc
    if len(name) > 253 or "." not in name or any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        or not all(ch.isalnum() or ch == "-" for ch in label)
        for label in name.split(".")
    ):
        raise ValueError(f"Invalid domain name: {value!r}")
    return name


def _under_root(name: str, root: str) -> bool:
    normalized = str(name).strip().lower().rstrip(".")
    try:
        normalized = normalized.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return normalized == root or normalized.endswith("." + root)


def _names_for_roots(
    conn: sqlite3.Connection,
    org_id: int,
    roots: list[str],
    *,
    include_ct: bool,
    include_inventory: bool,
) -> dict[str, set[str]]:
    result = {root: {root, "_dmarc." + root} for root in roots}
    if include_inventory:
        inventory = conn.execute(
            "SELECT value FROM asset WHERE org_id=? AND kind='domain' ORDER BY value",
            (org_id,),
        ).fetchall()
        for row in inventory:
            name = str(row["value"] or "").lower().rstrip(".")
            for root in roots:
                if _under_root(name, root):
                    result[root].add(name)
                    break
    if include_ct:
        try:
            from . import ct_mirror
            for root in roots:
                snapshot = ct_mirror.names_for_domain(root)
                for name in (snapshot.get("names") or {}):
                    if _under_root(name, root):
                        result[root].add(str(name).lower().rstrip("."))
        except (OSError, sqlite3.Error, RuntimeError):
            # An absent/uninitialised CT mirror is not a DNS failure.
            pass
    return result


def _negative_cache_ttl(response) -> int | None:
    """Return RFC 2308 negative-cache TTL from an authority SOA, if present."""
    authority = getattr(response, "authority", None) or []
    for rrset in authority:
        try:
            if rrset.rdtype != dns.rdatatype.SOA or len(rrset) < 1:
                continue
            rr_ttl = max(0, int(rrset.ttl))
            soa_minimum = max(0, int(rrset[0].minimum))
        except (AttributeError, IndexError, TypeError, ValueError):
            continue
        return min(rr_ttl, soa_minimum)
    return None


def _query(
    qname: str,
    rrtype: str,
    *,
    resolver_ips: Iterable[str] = (),
    timeout: float = 5.0,
    query_fn: Callable | None = None,
) -> tuple[str, list[str], int | None, str | None]:
    resolver_label = ",".join(resolver_ips) if resolver_ips else "system"
    if query_fn is not None:
        try:
            result = query_fn(qname, rrtype, tuple(resolver_ips), timeout)
            if isinstance(result, dict):
                outcome = str(result.get("outcome") or "success")
                values = result.get("records") or []
                raw_ttl = result.get("ttl")
                ttl = None if raw_ttl is None else max(0, int(raw_ttl))
                if outcome == "negative" and ttl == 0:
                    ttl = None  # callback zero is the legacy "not supplied" sentinel
                error = result.get("error")
            else:
                outcome, values, raw_ttl = result[:3]
                ttl = None if raw_ttl is None else max(0, int(raw_ttl))
                if str(outcome) == "negative" and ttl == 0:
                    ttl = None
                error = result[3] if len(result) > 3 else None
            return str(outcome), sorted({str(item).strip() for item in values if str(item).strip()}), ttl, error
        except Exception as exc:
            return "error", [], 0, f"{type(exc).__name__}: {str(exc)[:300]}"

    try:
        resolver = dns.resolver.Resolver(configure=True)
        selected = list(resolver_ips)
        if selected:
            resolver.nameservers = selected
        answer = resolver.resolve(
            qname, rrtype, lifetime=float(timeout), search=False,
            raise_on_no_answer=False,
        )
        rrset = getattr(answer, "rrset", None)
        if rrset is None:
            return "negative", [], _negative_cache_ttl(getattr(answer, "response", None)), None
        values = sorted({str(item.to_text()).strip() for item in rrset})
        ttl = max(0, int(getattr(rrset, "ttl", 0) or 0))
        return "success", values, ttl, None
    except dns.resolver.NXDOMAIN as exc:
        try:
            response = exc.response()
        except Exception:
            response = None
        return "negative", [], _negative_cache_ttl(response), None
    except dns.resolver.NoAnswer as exc:
        try:
            response = exc.response
        except Exception:
            response = None
        return "negative", [], _negative_cache_ttl(response), None
    except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
        return "error", [], 0, f"{type(exc).__name__}: {str(exc)[:300]}"
    except Exception as exc:
        return "error", [], 0, f"{type(exc).__name__}: {str(exc)[:300]}"


def _linked_value(rrtype: str, rdata: str) -> str | None:
    value = str(rdata).strip().rstrip(".")
    if rrtype == "MX":
        parts = value.split()
        value = parts[-1] if parts else ""
    elif rrtype == "SRV":
        parts = value.split()
        value = parts[-1] if parts else ""
    elif rrtype == "PTR":
        value = value
    if not value:
        return None
    if rrtype in {"A", "AAAA"}:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None
    try:
        return normalize_domain(value)
    except ValueError:
        return None


def _apply_result(
    conn: sqlite3.Connection,
    *,
    org_id: int,
    root: str,
    qname: str,
    rrtype: str,
    resolver: str,
    outcome: str,
    records: list[str],
    ttl: int | None,
    error: str | None,
    observed_at: float,
) -> dict[str, int]:
    current = conn.execute(
        """SELECT rdata FROM dns_history_current
           WHERE org_id=? AND qname=? AND rrtype=? AND resolver=?""",
        (org_id, qname, rrtype, resolver),
    ).fetchall()
    old_values = {str(row["rdata"]) for row in current}
    new_values = set(records)
    # Dedicated DNS-history tables use zero as their legacy unknown-TTL
    # sentinel; the primary observation table preserves unknown as NULL.
    history_ttl = 0 if ttl is None else max(0, int(ttl))
    added = removed = 0

    conn.execute(
        """INSERT INTO dns_history_query(
               org_id,root_domain,qname,rrtype,resolver,outcome,answer_count,error,observed_at
           ) VALUES(?,?,?,?,?,?,?,?,?)""",
        (org_id, root, qname, rrtype, resolver, outcome, len(records), error, observed_at),
    )

    # A timeout or SERVFAIL is not evidence that a record disappeared.
    if outcome != "error":
        for value in sorted(old_values - new_values):
            conn.execute(
                """INSERT INTO dns_history_event(
                       org_id,root_domain,qname,rrtype,rdata,ttl,resolver,
                       event_type,observed_at,evidence_ref
                   ) VALUES(?,?,?,?,?,?,?,'removed',?,?)""",
                (org_id, root, qname, rrtype, value, 0, resolver,
                 observed_at, f"dns://{qname}/{rrtype}"),
            )
            conn.execute(
                """DELETE FROM dns_history_current
                   WHERE org_id=? AND qname=? AND rrtype=? AND rdata=? AND resolver=?""",
                (org_id, qname, rrtype, value, resolver),
            )
            mapping = LINK_TYPES.get(rrtype)
            if mapping:
                asset_kind, relationship = mapping
                target_value = _linked_value(rrtype, value)
                if target_value:
                    source_id, _ = db.insert_asset(
                        conn, org_id, "domain", qname, scope="CANDIDATE"
                    )
                    target = conn.execute(
                        "SELECT id FROM asset WHERE org_id=? AND kind=? AND value=?",
                        (org_id, asset_kind, target_value),
                    ).fetchone()
                    if target:
                        from ..graph import Graph
                        Graph(conn).remove_edge(
                            source_id, int(target["id"]), relationship,
                            observed_at=observed_at,
                        )
            removed += 1

        for value in sorted(new_values):
            existing = value in old_values
            if existing:
                conn.execute(
                    """UPDATE dns_history_current SET ttl=?,last_seen=?,expires_at=?
                       WHERE org_id=? AND qname=? AND rrtype=? AND rdata=? AND resolver=?""",
                    (history_ttl, observed_at,
                     observed_at + history_ttl if history_ttl else None,
                     org_id, qname, rrtype, value, resolver),
                )
            else:
                conn.execute(
                    """INSERT INTO dns_history_current(
                           org_id,root_domain,qname,rrtype,rdata,ttl,resolver,
                           first_seen,last_seen,expires_at
                       ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (org_id, root, qname, rrtype, value, history_ttl, resolver,
                     observed_at, observed_at,
                     observed_at + history_ttl if history_ttl else None),
                )
                conn.execute(
                    """INSERT INTO dns_history_event(
                           org_id,root_domain,qname,rrtype,rdata,ttl,resolver,
                           event_type,observed_at,evidence_ref
                       ) VALUES(?,?,?,?,?,?,?,'added',?,?)""",
                    (org_id, root, qname, rrtype, value, history_ttl, resolver,
                     observed_at, f"dns://{qname}/{rrtype}"),
                )
                added += 1

    # Keep every changed DNS answer connected to the existing temporal asset graph.
    if outcome in {"success", "negative"}:
        source_id, _ = db.insert_asset(
            conn, org_id, "domain", qname, scope="CANDIDATE"
        )
        observation_value = {
            "qname": qname, "rrtype": rrtype, "records": sorted(new_values),
            "resolver": resolver, "outcome": outcome,
        }
        changed = db.insert_observation(
            conn, source_id, "dns_history", rrtype, observation_value,
            source_class="passive", confidence=0.95,
            evidence_ref=f"dns://{qname}/{rrtype}",
            # Positive RRset TTLs and captured SOA negative-cache TTLs
            # are authoritative. Missing SOA metadata remains NULL/unknown.
            ttl=ttl,
        )
        if changed and records:
            obs = conn.execute(
                """SELECT id FROM observation WHERE asset_id=?
                   AND source='dns_history' AND key=? ORDER BY id DESC LIMIT 1""",
                (source_id, rrtype),
            ).fetchone()
            obs_ids = [int(obs["id"])] if obs else []
            for value in records:
                mapping = LINK_TYPES.get(rrtype)
                if not mapping:
                    continue
                asset_kind, relationship = mapping
                target_value = _linked_value(rrtype, value)
                if not target_value:
                    continue
                target_id, _ = db.insert_asset(
                    conn, org_id, asset_kind, target_value, scope="THIRD_PARTY"
                )
                store.edge(
                    conn, source_id, target_id, relationship,
                    confidence=0.95, obs_ids=obs_ids,
                )
    conn.commit()
    return {"added": added, "removed": removed}


def collect(
    roots: Iterable[str],
    *,
    org_name: str = "Local",
    path=None,
    resolvers: Iterable[str] | None = None,
    timeout: float = 5.0,
    delay_seconds: float = 0.05,
    record_types: Iterable[str] = DEFAULT_TYPES,
    include_ct: bool = True,
    include_inventory: bool = True,
    query_fn: Callable | None = None,
) -> dict[str, Any]:
    """Poll every known in-scope name and retain all changes, without a row cap."""
    normalized_roots = sorted({normalize_domain(root) for root in roots})
    if not normalized_roots:
        raise ValueError("Provide at least one --dns-root or positional domain")
    if timeout <= 0 or delay_seconds < 0:
        raise ValueError("DNS timeout must be positive and delay cannot be negative")
    selected_types = tuple(dict.fromkeys(str(value).upper() for value in record_types))
    resolver_ips = tuple(str(value).strip() for value in (resolvers or config.DNS_RESOLVERS) if str(value).strip())
    resolver_label = ",".join(resolver_ips) if resolver_ips else "system"

    conn = _connect(path)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO organization(name,created) VALUES(?,?)",
            (org_name, time.time()),
        )
        org_id = int(conn.execute(
            "SELECT id FROM organization WHERE name=?", (org_name,)
        ).fetchone()["id"])
        names = _names_for_roots(
            conn, org_id, normalized_roots,
            include_ct=include_ct, include_inventory=include_inventory,
        )
        summary = {
            "status": "updated",
            "roots": normalized_roots,
            "names": sum(len(values) for values in names.values()),
            "queries": 0, "added": 0, "removed": 0,
            "errors": [],
        }
        for root in normalized_roots:
            for qname in sorted(names[root]):
                qtypes = selected_types if qname != "_dmarc." + root else ("TXT",)
                for rrtype in qtypes:
                    outcome, records, ttl, error = _query(
                        qname, rrtype, resolver_ips=resolver_ips,
                        timeout=timeout, query_fn=query_fn,
                    )
                    counts = _apply_result(
                        conn, org_id=org_id, root=root, qname=qname,
                        rrtype=rrtype, resolver=resolver_label,
                        outcome=outcome, records=records, ttl=ttl,
                        error=error, observed_at=time.time(),
                    )
                    summary["queries"] += 1
                    summary["added"] += counts["added"]
                    summary["removed"] += counts["removed"]
                    if error:
                        summary["errors"].append({
                            "qname": qname, "rrtype": rrtype, "error": error,
                        })
                    if delay_seconds:
                        time.sleep(delay_seconds)
        if summary["errors"]:
            summary["status"] = "partial"
        summary["current_records"] = int(conn.execute(
            "SELECT COUNT(*) FROM dns_history_current WHERE org_id=?", (org_id,)
        ).fetchone()[0])
        summary["history_events"] = int(conn.execute(
            "SELECT COUNT(*) FROM dns_history_event WHERE org_id=?", (org_id,)
        ).fetchone()[0])
        return summary
    finally:
        conn.close()


def history(
    qname: str,
    rrtype: str | None = None,
    *,
    org_name: str = "Local",
    path=None,
) -> list[dict[str, Any]]:
    conn = _connect(path)
    try:
        org = conn.execute(
            "SELECT id FROM organization WHERE name=?", (org_name,)
        ).fetchone()
        if not org:
            return []
        sql = """SELECT root_domain,qname,rrtype,rdata,ttl,resolver,event_type,observed_at,evidence_ref
                 FROM dns_history_event WHERE org_id=? AND qname=?"""
        params: list[Any] = [int(org["id"]), normalize_domain(qname)]
        if rrtype:
            sql += " AND rrtype=?"
            params.append(rrtype.upper())
        sql += " ORDER BY observed_at,id"
        return [dict(row) for row in conn.execute(sql, params).fetchall()]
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
                "current_records": 0, "history_events": 0, "queries": 0,
            }
        org_id = int(org["id"])
        return {
            "database": str(database_path(path)),
            "current_records": int(conn.execute(
                "SELECT COUNT(*) FROM dns_history_current WHERE org_id=?", (org_id,)
            ).fetchone()[0]),
            "history_events": int(conn.execute(
                "SELECT COUNT(*) FROM dns_history_event WHERE org_id=?", (org_id,)
            ).fetchone()[0]),
            "queries": int(conn.execute(
                "SELECT COUNT(*) FROM dns_history_query WHERE org_id=?", (org_id,)
            ).fetchone()[0]),
        }
    finally:
        conn.close()


__all__ = [
    "DEFAULT_TYPES", "database_path", "normalize_domain", "collect",
    "history", "status",
]
