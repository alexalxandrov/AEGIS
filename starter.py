#!/usr/bin/env python3
"""Local entry point for AEGIS.

Passive collection is the default. Active collectors run only when explicitly
selected with --active and every target has VERIFIED scope.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import logging
import os
import platform
import shutil
import socket
import sqlite3
import sys
import time
from pathlib import Path
from tempfile import mkstemp
from typing import Any

from aegis import config, db, jobs, sources
from aegis.engine import AEGISEngine
from aegis.tentacles import (
    ActiveDNSBruteTentacle,
    CrawlerTentacle,
    CTLogsTentacle,
    DNSTentacle,
    HTTPTentacle,
    PortScanTentacle,
    TLSTentacle,
)

log = logging.getLogger("aegis.starter")

PASSIVE_TENTACLES = (
    DNSTentacle,
    CTLogsTentacle,
)
ACTIVE_TENTACLES = (
    ActiveDNSBruteTentacle,
    PortScanTentacle,
    TLSTentacle,
    HTTPTentacle,
    CrawlerTentacle,
)


def _data_path() -> Path:
    directory = Path(os.environ.get("AEGIS_DATA", str(config.DATA_DIR))).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    # Keep db.connect() without an explicit path aligned with runtime overrides.
    config.DATA_DIR = directory
    config.DB_PATH = directory / "aegis.db"
    return config.DB_PATH


def _ensure_database() -> None:
    connection = db.connect(_data_path())
    connection.close()


def _ensure_organization(conn, name: str = "Local") -> int:
    if not name or not name.strip():
        raise ValueError("Organization name cannot be empty")
    conn.execute(
        "INSERT OR IGNORE INTO organization(name,created) VALUES(?,?)",
        (name.strip(), time.time()),
    )
    row = conn.execute(
        "SELECT id FROM organization WHERE name=?", (name.strip(),)
    ).fetchone()
    conn.commit()
    if row is None:
        raise RuntimeError("Could not create or load organization")
    return int(row["id"])


def generate_default_plan(target: str, include_active: bool = False) -> Path:
    """Create a temporary, passive-by-default plan for compatibility."""
    classes = PASSIVE_TENTACLES + (ACTIVE_TENTACLES if include_active else ())
    plan = {
        "name": "starter",
        "steps": [{"tentacle": cls.name, "target": target} for cls in classes],
    }
    fd, filename = mkstemp(prefix="aegis-plan-", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(plan, handle, ensure_ascii=False, indent=2)
    return Path(filename)


def main(
    targets: str | list[str] | tuple[str, ...],
    *,
    active: bool = False,
    no_llm: bool = False,
    organization: str = "Local",
    debug: bool = False,
) -> dict[str, Any]:
    """Run the same durable local-first scan pipeline used by the API."""
    target_list = [targets] if isinstance(targets, str) else list(targets)
    target_list = [str(value).strip() for value in target_list if str(value).strip()]
    if not target_list:
        raise ValueError("At least one target is required")
    if not organization or not organization.strip():
        raise ValueError("Organization name cannot be empty")

    log_level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s.%(msecs)03d %(levelname)s %(name)s %(funcName)s:%(lineno)d %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        force=True,
    )
    logging.getLogger().setLevel(log_level)

    started = time.monotonic()
    db_path = _data_path()
    mode = "active" if active else "passive"
    source_profile = jobs.default_sources(mode)
    log.info(
        "starter_run_start targets=%d mode=%s sources=%d llm=%s organization=%s debug=%s",
        len(target_list), mode, len(source_profile), not no_llm, organization, debug,
    )

    engine = AEGISEngine(db_path=db_path, org_name=organization)
    target_summary: dict[str, Any] = {}
    run_id: int | None = None
    org_id = engine.org_id
    try:
        for target in target_list:
            target_started = time.monotonic()
            asset_id = engine.get_or_create_asset_id(target)
            current = engine.db.execute(
                "SELECT kind,scope FROM asset WHERE id=?", (asset_id,)
            ).fetchone()
            if current is None:
                raise RuntimeError(f"Starter failed to materialize target {target!r}")
            engine.db.execute(
                """INSERT INTO seed(org_id,kind,value,verified,created)
                   VALUES(?,?,?,?,?) ON CONFLICT(org_id,kind,value)
                   DO UPDATE SET verified=MAX(seed.verified,excluded.verified)""",
                (
                    engine.org_id,
                    current["kind"],
                    target,
                    int(current["scope"] == "VERIFIED"),
                    time.time(),
                ),
            )
            target_summary[target] = {
                "asset_id": asset_id,
                "kind": current["kind"],
                "scope": current["scope"],
            }
            log.info(
                "target_registered target=%s asset_id=%d scope=%s elapsed=%.3fs",
                target, asset_id, current["scope"], time.monotonic() - target_started,
            )

        engine.db.commit()
        run_id = jobs.create_run(
            engine.db,
            engine.org_id,
            mode=mode,
            source_names=source_profile,
            limit=300,
            brute=False,
            wayback=False,
        )
        engine.db.commit()
        log.info(
            "scan_run_created run_id=%d mode=%s source_profile=%s",
            run_id, mode, ",".join(source_profile),
        )
    finally:
        engine.db.close()

    if run_id is None:
        raise RuntimeError("Starter could not create a scan run")

    # CLI executes synchronously in the foreground, sharing the same durable
    # worker, runner, diff, finding and cancellation code used by API scans.
    jobs.execute_run(run_id)

    # The foreground CLI has no scheduler thread; drain the opt-in outbox
    # after the durable scan worker commits its alert records.
    try:
        from aegis import notifications
        notifications.dispatch_outbox(limit=10)
    except Exception:
        logger.exception("Could not dispatch CLI scan notifications")

    report_conn = db.connect(db_path)
    try:
        scan_run = jobs.get_run(report_conn, run_id)
        if scan_run is None:
            raise RuntimeError(f"Scan run {run_id} disappeared from the database")
        scan_stats = scan_run.get("stats") or {}
        runner_stats = scan_stats.get("runner") or {}
        probe_stats = scan_stats.get("probe") or {}
        result: dict[str, Any] = {
            "organization": organization,
            "org_id": org_id,
            "mode": mode,
            "targets": target_summary,
            "sources": source_profile,
            "scan_run_id": run_id,
            "scan_run": scan_run,
            "summary": {
                "status": scan_run.get("status"),
                "stage": scan_run.get("stage"),
                "progress_done": scan_run.get("progress_done"),
                "progress_total": scan_run.get("progress_total"),
                "observations_new": (
                    int(runner_stats.get("obs_new", 0))
                    + int(probe_stats.get("obs_new", 0))
                ),
                "assets_new": (
                    int(runner_stats.get("assets_new", 0))
                    + int(probe_stats.get("assets_new", 0))
                ),
                "findings_new": int(scan_stats.get("findings_new", 0)),
                "active_scope_denied": int(runner_stats.get("active_scope_denied", 0))
                + int(probe_stats.get("active_scope_denied", 0)),
                "errors": scan_stats.get("errors") or [],
                "source_tasks": scan_run.get("tasks") or [],
            },
            "duration_seconds": round(time.monotonic() - started, 3),
        }
        log.info(
            "starter_run_finished run_id=%d status=%s observations_new=%d assets_new=%d findings_new=%d elapsed=%.3fs",
            run_id,
            result["summary"]["status"],
            result["summary"]["observations_new"],
            result["summary"]["assets_new"],
            result["summary"]["findings_new"],
            result["duration_seconds"],
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))

        if not no_llm:
            from aegis.ai_analyst import ask
            ai_started = time.monotonic()
            log.info("ai_analysis_start org_id=%s run_id=%s", org_id, run_id)
            analysis = ask(
                report_conn,
                org_id,
                "Отдельно суммируй findings, observations и change events. Не называй одиночное observation изменением, если нет соответствующего change event. Пустое observed_value прямо называй пустым; evidence_sha256_metadata — только хеш доказательства, не значение наблюдения. Каждое утверждение должно иметь ссылки на реальные ID.",
            )
            log.info(
                "ai_analysis_finished elapsed=%.3fs model=%s citations=%d insufficient=%s error=%s",
                time.monotonic() - ai_started,
                analysis.get("model"),
                len(analysis.get("cites", [])),
                analysis.get("insufficient"),
                analysis.get("error"),
            )
            print("\nAI Analyst:")
            print(analysis.get("answer", "Анализ не получен."))
            print("Citations:", json.dumps(analysis.get("cites", []), ensure_ascii=False))
        return result
    finally:
        report_conn.close()


def doctor(*, network: bool = True) -> dict[str, Any]:
    """Diagnose local runtime, dependencies, storage, binaries and public sources.

    This command never imports or calls the AI/LLM subsystem and never probes
    operator-supplied targets. Network checks use only fixed public fixtures
    declared in the source registry.
    """
    started = time.time()
    report: dict[str, Any] = {
        "status": "ok",
        "timestamp": started,
        "python": {
            "version": sys.version.split()[0],
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
            "executable": sys.executable,
        },
        "checks": [],
        "sources": [],
        "database": {},
        "summary": {"ok": 0, "warning": 0, "failed": 0},
    }

    def add(name: str, ok: bool, detail: str, severity: str = "failed") -> None:
        level = "ok" if ok else severity
        report["checks"].append({
            "name": name, "status": level, "detail": str(detail)[:500],
        })
        report["summary"][level] += 1

    # Python dependencies: import availability only; do not import AI modules.
    modules = (
        "fastapi", "uvicorn", "pydantic", "httpx", "requests", "bs4",
        "dns", "yaml", "pytest",
    )
    for module in modules:
        try:
            available = importlib.util.find_spec(module) is not None
        except (ImportError, ValueError):
            available = False
        add(f"python:{module}", available, "installed" if available else "not installed", "warning")

    # Optional reconnaissance binaries; detection only, no scans are executed.
    from aegis.tentacles.tool_catalog import inventory as tool_inventory
    toolbox = tool_inventory()
    report["toolbox"] = toolbox
    for tool in toolbox:
        detail = tool["path"] or "not installed (optional)"
        detail += " — " + str(tool.get("purpose") or "")
        detail += " [" + str(tool.get("auth") or "") + "]"
        add(f"binary:{tool['binary']}", bool(tool["installed"]), detail, "warning")

    # Runtime configuration and filesystem checks.
    try:
        db_path = _data_path()
        parent = db_path.parent
        free_bytes = shutil.disk_usage(parent).free
        add("storage:directory", parent.is_dir(), str(parent))
        add("storage:writable", os.access(parent, os.W_OK), "data directory writable")
        add("storage:free_space", free_bytes > 64 * 1024 * 1024, f"{free_bytes} bytes free", "warning")
        report["database"]["path"] = str(db_path)
        report["database"]["size_bytes"] = db_path.stat().st_size if db_path.exists() else 0
        connection = db.connect(db_path)
        try:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            add("database:integrity", integrity == "ok", str(integrity))
            tables = {
                row["name"] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            required = {
                "organization", "seed", "asset", "observation", "edge",
                "finding", "task", "scan_run", "scan_task", "source_registry",
                "source_health", "risk_assessment",
            }
            missing = sorted(required - tables)
            add("database:schema", not missing, "all core tables present" if not missing else "missing: " + ", ".join(missing))
            report["database"]["tables"] = len(tables)
            report["database"]["missing_core_tables"] = missing
            report["database"]["journal_mode"] = connection.execute("PRAGMA journal_mode").fetchone()[0]
            add("database:foreign_keys", bool(connection.execute("PRAGMA foreign_keys").fetchone()[0]), "SQLite foreign-key enforcement")
        finally:
            connection.close()
    except Exception as exc:
        add("database:open", False, f"{type(exc).__name__}: {exc}")

    # Local vulnerability datasets. No per-CVE external API requests are made.
    try:
        from aegis.tentacles import local_vuln_db
        intel_status = local_vuln_db.status()
        report["local_intel"] = intel_status
        ready = bool(intel_status.get("nvd_cves") and intel_status.get("epss_scores"))
        add(
            "local_intel:datasets",
            ready,
            (
                f"NVD CVEs={intel_status.get('nvd_cves', 0)}, "
                f"CPE matches={intel_status.get('nvd_cpe_matches', 0)}, "
                f"EPSS scores={intel_status.get('epss_scores', 0)}"
            ),
            "warning",
        )
    except Exception as exc:
        add("local_intel:datasets", False, f"{type(exc).__name__}: {exc}", "warning")

    try:
        from aegis.tentacles import local_geoip
        geoip_status = local_geoip.status()
        report["local_geoip"] = geoip_status
        add(
            "local_geoip:snapshot",
            bool(geoip_status.get("ready")),
            (
                f"ranges={geoip_status.get('ranges', 0)}, "
                f"release={geoip_status.get('release') or 'unknown'}, "
                f"attribution={geoip_status.get('attribution', 'DB-IP')}"
            ),
            "warning",
        )
    except Exception as exc:
        add("local_geoip:snapshot", False, f"{type(exc).__name__}: {exc}", "warning")

    try:
        from aegis.tentacles import rir_stats
        rir_status = rir_stats.status()
        report["local_rir_stats"] = rir_status
        add(
            "local_rir_stats:snapshot",
            bool(rir_status.get("ready")),
            f"records={rir_status.get('records', 0)}",
            "warning",
        )
    except Exception as exc:
        add("local_rir_stats:snapshot", False, f"{type(exc).__name__}: {exc}", "warning")

    try:
        from aegis.tentacles import local_osv_db
        osv_status = local_osv_db.status()
        report["local_osv"] = osv_status
        add(
            "local_osv:snapshot",
            bool(osv_status.get("ready")),
            (
                f"vulnerabilities={osv_status.get('vulnerabilities', 0)}, "
                f"package mappings={osv_status.get('package_mappings', 0)}, "
                f"ecosystems={osv_status.get('ecosystems', 0)}"
            ),
            "warning",
        )
    except Exception as exc:
        add("local_osv:snapshot", False, f"{type(exc).__name__}: {exc}", "warning")

    try:
        from aegis.tentacles import local_ip_asn
        ip_asn_status = local_ip_asn.status()
        report["local_ip_asn"] = ip_asn_status
        add(
            "local_ip_asn:snapshot",
            bool(ip_asn_status.get("ready")),
            f"IP ranges={ip_asn_status.get('ranges', 0)}",
            "warning",
        )
    except Exception as exc:
        add("local_ip_asn:snapshot", False, f"{type(exc).__name__}: {exc}", "warning")

    try:
        from aegis.tentacles import certificate_intel
        certificate_status = certificate_intel.status()
        report["certificate_intel"] = certificate_status
        has_data = bool(
            certificate_status.get("certificate_current")
            or certificate_status.get("ct_inventory_records")
        )
        add(
            "certificate_intel:local_inventory",
            has_data,
            (
                f"TLS endpoints={certificate_status.get('certificate_current', 0)}, "
                f"CT records={certificate_status.get('ct_inventory_records', 0)}, "
                f"history events={certificate_status.get('certificate_history_events', 0)}, "
                f"invalid current={certificate_status.get('invalid_current', 0)}"
            ),
            "warning",
        )
    except Exception as exc:
        add("certificate_intel:local_inventory", False, f"{type(exc).__name__}: {exc}", "warning")

    # Basic network stack diagnostics.
    try:
        socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
        add("network:dns", True, "system resolver resolved example.com")
    except Exception as exc:
        add("network:dns", False, f"{type(exc).__name__}: {exc}", "warning")
    try:
        import ssl
        add("network:tls", bool(ssl.create_default_context()), "default TLS context available")
    except Exception as exc:
        add("network:tls", False, f"{type(exc).__name__}: {exc}")

    # Public source diagnostics. Every check uses a fixed source fixture,
    # never a user's seed or an arbitrary host.
    if network:
        for source in sources.REGISTRY:
            try:
                ok, note = sources.check_source(source, timeout=8.0)
            except Exception as exc:
                ok, note = False, f"{type(exc).__name__}: {exc}"
            level = "ok" if ok else "warning"
            report["sources"].append({
                "name": source.get("name"),
                "mode": source.get("mode", "passive"),
                "status": level,
                "detail": str(note)[:500],
            })
            report["summary"][level] += 1
    else:
        report["checks"].append({
            "name": "sources:network",
            "status": "warning",
            "detail": "skipped by --doctor-no-network",
        })
        report["summary"]["warning"] += 1

    failed = report["summary"]["failed"]
    warnings = report["summary"]["warning"]
    report["status"] = "failed" if failed else ("degraded" if warnings else "ok")
    report["duration_seconds"] = round(time.time() - started, 3)
    return report



def sync_local_all(*, full_intel: bool = False) -> dict:
    """Update all local bulk intelligence snapshots sequentially.

    Each source is isolated: one failed publisher/import does not prevent the
    remaining independent datasets from refreshing. Existing SQLite snapshots
    are preserved by each source's staged importer.
    """
    from aegis.tentacles import local_geoip, local_ip_asn, local_osv_db, local_vuln_db, rir_stats

    tasks = [
        ("ip_asn", local_ip_asn.sync),
        ("rir_stats", rir_stats.sync),
        ("geoip", local_geoip.sync),
        ("osv", local_osv_db.sync),
        (
            "nvd",
            local_vuln_db.sync_nvd_full if full_intel else local_vuln_db.sync_nvd_recent,
        ),
        ("epss", local_vuln_db.sync_epss),
    ]
    results = {}
    errors = {}
    for name, function in tasks:
        try:
            results[name] = function()
        except Exception as exc:
            errors[name] = {
                "error": type(exc).__name__,
                "message": str(exc)[:500],
            }

    snapshots = {
        "ip_asn": local_ip_asn.status(),
        "rir_stats": rir_stats.status(),
        "geoip": local_geoip.status(),
        "osv": local_osv_db.status(),
        "vulnerability_intel": local_vuln_db.status(),
    }
    return {
        "status": "partial" if errors else "updated",
        "full_nvd_history": bool(full_intel),
        "results": results,
        "errors": errors,
        "snapshots": snapshots,
        "geoip_attribution": local_geoip.ATTRIBUTION,
        "geoip_attribution_url": local_geoip.ATTRIBUTION_URL,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run passive discovery, optionally including active collectors."
    )
    parser.add_argument("targets", nargs="*", help="IP addresses or domain names")
    parser.add_argument("--doctor", action="store_true", help="Run comprehensive local and public-source diagnostics")
    parser.add_argument("--doctor-no-network", action="store_true", help="Skip external public-source health checks")
    parser.add_argument("--doctor-json", action="store_true", help="Emit machine-readable doctor JSON only")
    parser.add_argument("--debug", action="store_true", help="Enable maximum debug output")
    parser.add_argument("--sync-local-intel", action="store_true", help="Update local NVD recent/modified feeds and the daily EPSS CSV")
    parser.add_argument("--sync-local-intel-full", action="store_true", help="Build/refresh the full local NVD yearly mirror plus daily EPSS CSV")
    parser.add_argument("--sync-local-asn", action="store_true", help="Download/update the local IPv4/IPv6 IPtoASN snapshot")
    parser.add_argument("--sync-local-osv", action="store_true", help="Download/import the complete OSV vulnerability database into local SQLite")
    parser.add_argument("--sync-local-rir", action="store_true", help="Download/update consolidated NRO/RIR IPv4, IPv6 and ASN allocation records")
    parser.add_argument("--sync-local-geoip", action="store_true", help="Download/import the monthly DB-IP City Lite IPv4/IPv6 geolocation database")
    parser.add_argument("--sync-local-all", action="store_true", help="Refresh all local bulk snapshots sequentially (NVD recent/modified + daily EPSS)")
    parser.add_argument("--sync-local-all-full", action="store_true", help="Refresh all local bulk snapshots and build the full NVD yearly history")
    parser.add_argument("--refresh-ct-log-list", action="store_true", help="Refresh the public Certificate Transparency log list")
    parser.add_argument("--list-ct-logs", action="store_true", help="List available and selected CT logs")
    parser.add_argument("--sync-ct-selected", action="store_true", help="Resume every CT log previously selected by --sync-ct-log")
    parser.add_argument("--sync-ct-log", action="append", default=[], metavar="LOG_NAME", help="Incrementally mirror one CT log; may be repeated")
    parser.add_argument("--ct-max-entries-per-run", type=int, default=10000, help="CT entries per selected log per invocation; 0 catches up the full reported backlog in one run")
    parser.add_argument("--ct-batch-size", type=int, default=128, help="Requested entries per CT HTTP batch (the log may return fewer)")
    parser.add_argument("--ct-delay-seconds", type=float, default=1.0, help="Minimum delay between requests to the same CT log")
    parser.add_argument("--collect-intel", action="store_true", help="Run combined DNS-history and certificate-intelligence collection for explicit root domains")
    parser.add_argument("--cert-intel", action="store_true", help="Ingest matching CT certificates and verify TLS for in-scope names")
    parser.add_argument("--cert-root", action="append", default=[], metavar="DOMAIN", help="Root domain for certificate intelligence; may be repeated (otherwise positional targets are used)")
    parser.add_argument("--cert-no-tls", action="store_true", help="Only ingest passive CT metadata; do not open TLS connections")
    parser.add_argument("--cert-no-sslbl", action="store_true", help="Skip public SSLBL SHA-1 fingerprint correlation")
    parser.add_argument("--cert-no-ptr", action="store_true", help="Skip reverse-DNS PTR correlation for discovered public IPs")
    parser.add_argument("--cert-port", type=int, default=443, help="Single TLS service port to check (default 443)")
    parser.add_argument("--cert-timeout", type=float, default=8.0, help="DNS/TLS timeout in seconds")
    parser.add_argument("--cert-delay-seconds", type=float, default=0.25, help="Delay between TLS/PTR checks")
    parser.add_argument("--sync-dns-history", action="store_true", help="Poll DNS records for explicitly supplied root domains and append changes to local history")
    parser.add_argument("--dns-root", action="append", default=[], metavar="DOMAIN", help="Root domain for DNS history; may be repeated (otherwise positional targets are used)")
    parser.add_argument("--dns-delay-seconds", type=float, default=0.05, help="Delay between DNS queries; does not cap total collected names")
    parser.add_argument("--dns-timeout", type=float, default=5.0, help="DNS query timeout in seconds")
    parser.add_argument("--dns-no-ct", action="store_true", help="Do not seed DNS history with names from the local CT mirror")
    parser.add_argument("--dns-no-inventory", action="store_true", help="Do not add previously discovered in-scope domain assets")
    parser.add_argument("--sync-bgp-ris", action="store_true", help="Index public RIPE RIS MRT archives for explicitly monitored prefixes")
    parser.add_argument("--bgp-prefix", action="append", default=[], metavar="CIDR", help="IP or prefix to monitor in RIPE RIS; may be repeated")
    parser.add_argument("--bgp-rrc", action="append", default=[], metavar="RRC", help="RIPE RIS collector (e.g. rrc00); may be repeated, default rrc00")
    parser.add_argument("--bgp-kind", choices=("updates", "ribs", "both"), default="updates", help="Archive class: 5-minute updates, 8-hour RIB snapshots, or both")
    parser.add_argument("--bgp-since", default=None, help="UTC start timestamp (ISO-8601); default: one hour before the latest completed update interval")
    parser.add_argument("--bgp-until", default=None, help="UTC end timestamp (ISO-8601); default: latest completed update interval")
    parser.add_argument("--bgp-batch-size", type=int, default=10000, help="In-memory/database batch size, not a total record limit")
    parser.add_argument("--bgp-force", action="store_true", help="Reprocess previously completed RIPE RIS archive files")
    parser.add_argument("--org", default="Local", help="Organization profile name")
    parser.add_argument(
        "--active", action="store_true",
        help="Include active collectors for the supplied targets",
    )
    parser.add_argument("--no-llm", action="store_true", help="Do not contact local Ollama")
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    try:
        if args.collect_intel or args.cert_intel:
            roots = args.cert_root or args.dns_root or args.targets
            if not roots:
                raise SystemExit("--collect-intel/--cert-intel requires --cert-root DOMAIN or a positional root domain")
            bundle = {}
            if args.collect_intel:
                from aegis.tentacles import dns_history
                bundle["dns_history"] = dns_history.collect(
                    roots,
                    org_name=args.org,
                    timeout=args.dns_timeout,
                    delay_seconds=args.dns_delay_seconds,
                    include_ct=not args.dns_no_ct,
                    include_inventory=not args.dns_no_inventory,
                )
            from aegis.tentacles import certificate_intel
            bundle["certificate_intel"] = certificate_intel.collect(
                roots,
                org_name=args.org,
                port=args.cert_port,
                timeout=args.cert_timeout,
                delay_seconds=args.cert_delay_seconds,
                check_tls=not args.cert_no_tls,
                check_sslbl=not args.cert_no_sslbl,
                check_ptr=not args.cert_no_ptr,
            )
            try:
                from aegis.tentacles import bgp_ris
                bundle["bgp_correlation"] = bgp_ris.correlate_assets(org_name=args.org)
            except Exception as exc:
                bundle["bgp_correlation"] = {
                    "status": "unavailable",
                    "error": f"{type(exc).__name__}: {str(exc)[:240]}",
                }
            print(json.dumps(bundle, ensure_ascii=False, indent=2))
            partial = any(
                isinstance(value, dict) and value.get("status") == "partial"
                for value in bundle.values()
            )
            raise SystemExit(1 if partial else 0)
        if args.sync_dns_history:
            from aegis.tentacles import dns_history
            roots = args.dns_root or args.targets
            if not roots:
                raise SystemExit("--sync-dns-history requires --dns-root DOMAIN or a positional root domain")
            result = dns_history.collect(
                roots,
                org_name=args.org,
                timeout=args.dns_timeout,
                delay_seconds=args.dns_delay_seconds,
                include_ct=not args.dns_no_ct,
                include_inventory=not args.dns_no_inventory,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            raise SystemExit(1 if result["status"] == "partial" else 0)
        if args.sync_bgp_ris:
            from aegis.tentacles import bgp_ris
            if not args.bgp_prefix:
                raise SystemExit("--sync-bgp-ris requires at least one --bgp-prefix")
            kinds = ("updates", "ribs") if args.bgp_kind == "both" else (args.bgp_kind,)
            result = bgp_ris.sync_range(
                args.bgp_prefix,
                since=args.bgp_since,
                until=args.bgp_until,
                collectors=args.bgp_rrc or ("rrc00",),
                kinds=kinds,
                batch_size=args.bgp_batch_size,
                force=args.bgp_force,
            )
            correlation = bgp_ris.correlate_assets(org_name=args.org)
            result["correlation"] = correlation
            result["snapshot"] = bgp_ris.status()
            print(json.dumps(result, ensure_ascii=False, indent=2))
            raise SystemExit(1 if result["status"] == "partial" else 0)
        if args.refresh_ct_log_list or args.list_ct_logs or args.sync_ct_log or args.sync_ct_selected:
            from aegis.tentacles import ct_mirror
            refresh = ct_mirror.refresh_log_list(force=args.refresh_ct_log_list)
            if args.sync_ct_log:
                results = ct_mirror.sync_all(
                    args.sync_ct_log,
                    max_entries_per_run=args.ct_max_entries_per_run,
                    batch_size=args.ct_batch_size,
                    delay_seconds=args.ct_delay_seconds,
                )
                print(json.dumps({
                    "log_list": refresh,
                    "sync": results,
                    "status": ct_mirror.status(),
                }, ensure_ascii=False, indent=2))
                raise SystemExit(0)
            if args.sync_ct_selected:
                selected = ct_mirror.list_logs(selected_only=True)
                names = [str(item["name"]) for item in selected]
                if not names:
                    raise RuntimeError(
                        "No CT logs selected yet; choose a log first with --sync-ct-log LOG_NAME"
                    )
                results = ct_mirror.sync_all(
                    names,
                    max_entries_per_run=args.ct_max_entries_per_run,
                    batch_size=args.ct_batch_size,
                    delay_seconds=args.ct_delay_seconds,
                )
                print(json.dumps({
                    "log_list": refresh,
                    "selected_logs": names,
                    "sync": results,
                    "status": ct_mirror.status(),
                }, ensure_ascii=False, indent=2))
                raise SystemExit(0)
            print(json.dumps({
                "log_list": refresh,
                "logs": ct_mirror.list_logs(),
                "status": ct_mirror.status(),
            }, ensure_ascii=False, indent=2))
            raise SystemExit(0)
        if args.sync_local_all or args.sync_local_all_full:
            result = sync_local_all(full_intel=args.sync_local_all_full)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            raise SystemExit(1 if result["errors"] else 0)
        if args.sync_local_geoip:
            from aegis.tentacles import local_geoip
            result = local_geoip.sync()
            print(json.dumps({
                "geoip": result,
                "status": local_geoip.status(),
                "attribution": local_geoip.ATTRIBUTION,
                "attribution_url": local_geoip.ATTRIBUTION_URL,
            }, ensure_ascii=False, indent=2))
            raise SystemExit(0)
        if args.sync_local_rir:
            from aegis.tentacles import rir_stats
            result = rir_stats.sync()
            print(json.dumps({
                "rir_stats": result,
                "status": rir_stats.status(),
            }, ensure_ascii=False, indent=2))
            raise SystemExit(0)
        if args.sync_local_osv:
            from aegis.tentacles import local_osv_db
            result = local_osv_db.sync()
            print(json.dumps({
                "osv": result,
                "status": local_osv_db.status(),
            }, ensure_ascii=False, indent=2))
            raise SystemExit(0)
        if args.sync_local_asn:
            from aegis.tentacles import local_ip_asn
            result = local_ip_asn.sync()
            print(json.dumps({
                "ip_asn": result,
                "status": local_ip_asn.status(),
            }, ensure_ascii=False, indent=2))
            raise SystemExit(0)
        if args.sync_local_intel or args.sync_local_intel_full:
            from aegis.tentacles import local_vuln_db
            if args.sync_local_intel_full:
                nvd_result = local_vuln_db.sync_nvd_full()
            else:
                nvd_result = local_vuln_db.sync_nvd_recent()
            epss_result = local_vuln_db.sync_epss()
            print(json.dumps({
                "nvd": nvd_result,
                "epss": epss_result,
                "status": local_vuln_db.status(),
            }, ensure_ascii=False, indent=2))
            raise SystemExit(0)
        if args.doctor:
            result = doctor(network=not args.doctor_no_network)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            raise SystemExit(0 if result["status"] != "failed" else 2)
        if not args.targets:
            raise SystemExit("Provide at least one target, or use --doctor")
        main(args.targets, active=args.active, no_llm=args.no_llm, organization=args.org, debug=args.debug)
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        raise SystemExit(130)
    except Exception as exc:
        print(f"AEGIS failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
