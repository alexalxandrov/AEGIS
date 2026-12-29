"""Фоновые сканы: статусы, стадии, отмена, устойчивость к перезапуску."""
from __future__ import annotations
import ipaddress, json, logging, os, re, threading, time, traceback
from urllib.parse import urlsplit
from . import db, runner, diff, sources, scope

_lock = threading.Lock()
_threads: dict[int, threading.Thread] = {}
_cancel: dict[int, bool] = {}
_scheduler_lock = threading.Lock()
_scheduler_stop = threading.Event()
_scheduler_thread: threading.Thread | None = None
log = logging.getLogger("aegis.jobs")

MONITORING_CADENCES = {
    "critical": 3600,
    "high": 21600,
    "standard": 86400,
}
MONITORING_PASSIVE_SOURCES = ["crt.sh", "dns", "email_policy", "sslbl_cert"]
MONITORING_IP_PASSIVE_SOURCES = ["dns", "local_ip2asn", "local_rir_stats", "local_geoip", "public_feeds"]
MONITORING_IP_ACTIVE_SOURCES = MONITORING_IP_PASSIVE_SOURCES + ["network_scan"]
MONITORING_ACTIVE_SOURCES = MONITORING_PASSIVE_SOURCES + ["http_tls", "crawler"]
MONITORING_SERVICE_ACTIVE_SOURCES = ["service_tcp"]
MONITORING_CERT_PASSIVE_SOURCES = ["certificate_expiry", "sslbl_cert"]


def _conn():
    return db.connect()


def mark_stale_on_boot(c=None):
    """Interrupt in-flight work while preserving runs that were still queued."""
    own = c is None
    if own:
        c = _conn()
    try:
        c.execute(
            """UPDATE scan_run SET status='interrupted', stage='interrupted',
               finished=COALESCE(finished,?), error=COALESCE(error,'process restarted')
               WHERE status='running'""",
            (time.time(),),
        )
        c.execute(
            """UPDATE task SET status='failed', error='interrupted on restart', finished=?
               WHERE status='running'""",
            (time.time(),),
        )
        c.execute(
            """UPDATE scan_task SET status='failed', message='interrupted on restart', finished=?
               WHERE status='running'""",
            (time.time(),),
        )
        if own:
            c.commit()
    finally:
        if own:
            c.close()


def list_runs(c, org_id=None, limit=50):
    if org_id:
        rows = c.execute(
            "SELECT * FROM scan_run WHERE org_id=? ORDER BY id DESC LIMIT ?", (org_id, limit)
        ).fetchall()
    else:
        rows = c.execute("SELECT * FROM scan_run ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_run_dict(r) for r in rows]


def get_run(c, run_id):
    r = c.execute("SELECT * FROM scan_run WHERE id=?", (run_id,)).fetchone()
    if not r:
        return None
    d = _run_dict(r)
    tasks = c.execute("SELECT * FROM scan_task WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
    d["tasks"] = [db.row_to_dict(t) for t in tasks]
    return d


def _run_dict(r):
    d = db.row_to_dict(r)
    for k in ("sources_json", "stats_json"):
        try:
            d[k.replace("_json", "")] = json.loads(d.pop(k) or ("[]" if "sources" in k else "{}"))
        except Exception:
            d[k.replace("_json", "")] = [] if "sources" in k else {}
    return d


def create_run(
    c, org_id, mode="passive", source_names=None, limit=300,
    brute=False, wayback=False, hours=48, asset_ids=None,
    monitoring_schedule_id=None, commit=True,
):
    if mode not in ("passive", "active", "full"):
        raise ValueError("mode must be passive|active|full")
    if brute and mode not in ("active", "full"):
        raise ValueError("brute force requires active or full mode")
    srcs = list(default_sources(mode) if source_names is None else dict.fromkeys(str(name).strip().lower() for name in source_names if str(name).strip()))
    if brute and "dns_brute" not in srcs:
        srcs.append("dns_brute")
    if not srcs:
        raise ValueError("at least one source must be selected")
    now = time.time()
    cur = c.execute(
        """INSERT INTO scan_run(org_id,mode,status,stage,sources_json,stats_json,created,progress_done,progress_total)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (org_id, mode, "queued", "queued", json.dumps(srcs), "{}", now, 0, max(1, len(srcs))),
    )
    run_id = cur.lastrowid
    for s in srcs:
        c.execute(
            "INSERT INTO scan_task(run_id,source,status) VALUES(?,?,?)",
            (run_id, s, "queued"),
        )
    payload = {
        "org_id": org_id,
        "mode": mode,
        "limit": limit,
        "brute": brute,
        "hours": hours,
    }
    if asset_ids is not None:
        payload["asset_ids"] = sorted({
            int(value) for value in asset_ids
            if isinstance(value, int) and not isinstance(value, bool) and value > 0
        })
    if monitoring_schedule_id is not None:
        payload["monitoring_schedule_id"] = int(monitoring_schedule_id)
    db.enqueue(c, "scan", payload, run_id=run_id, commit=False)
    if commit:
        c.commit()
    return run_id


def default_sources(mode):
    """Return the canonical local-first source profile for CLI and API scans."""
    if mode not in ("passive", "active", "full"):
        raise ValueError("mode must be passive|active|full")
    base = [
        "crt.sh", "dns", "email_policy", "local_ip2asn", "local_rir_stats", "local_geoip", "sslbl_cert",
        "nvd", "gov_advisories", "vuln_intel", "osv_packages", "public_feeds",
    ]
    if mode in ("active", "full"):
        base += ["http_tls", "network_scan"]
    return base


def _default_sources(mode):
    """Backward-compatible alias for the canonical scan source profile."""
    return default_sources(mode)



def create_monitoring_schedule(
    c,
    org_id: int,
    asset_id: int,
    *,
    cadence_tier: str = "standard",
    mode: str = "passive",
    now: float | None = None,
) -> dict:
    """Create or update a durable schedule for a supported, explicitly selected asset."""
    tier = str(cadence_tier or "").strip().lower()
    scan_mode = str(mode or "").strip().lower()
    if tier not in MONITORING_CADENCES:
        raise ValueError("cadence_tier must be critical, high or standard")
    if scan_mode not in {"passive", "active"}:
        raise ValueError("monitoring mode must be passive or active")
    asset = c.execute(
        "SELECT id,org_id,kind,value,scope FROM asset WHERE id=? AND org_id=?",
        (int(asset_id), int(org_id)),
    ).fetchone()
    if asset is None:
        raise ValueError("asset not found in organization")
    asset_kind = str(asset["kind"] or "").lower()
    if asset_kind not in {"domain", "ip", "service", "certificate_sha1"}:
        raise ValueError("unsupported asset kind for per-asset monitoring")
    if asset_kind == "service" and scan_mode != "active":
        raise ValueError("service monitoring requires active mode")
    if asset_kind == "certificate_sha1" and scan_mode != "passive":
        raise ValueError("certificate monitoring supports passive mode only")
    if scan_mode == "active":
        try:
            scope.require_active(
                c,
                int(asset_id),
                ai_decision="monitoring_schedule",
                action="schedule_active",
            )
            if asset_kind == "service":
                parent = c.execute(
                    """SELECT p.id,p.value FROM edge e
                       JOIN asset p ON p.id=e.src
                       WHERE e.dst=? AND e.rel='exposes_service'
                         AND p.org_id=? AND p.kind='ip'
                       ORDER BY e.id LIMIT 1""",
                    (int(asset_id), int(org_id)),
                ).fetchone()
                if parent is None:
                    raise scope.ScopeDenied("service asset has no parent IP edge")
                scope.require_active(
                    c,
                    int(parent["id"]),
                    ai_decision="monitoring_schedule",
                    action="schedule_service_parent",
                )
                parsed = urlsplit(str(asset["value"]))
                service_host = ipaddress.ip_address(parsed.hostname or "")
                parent_ip = ipaddress.ip_address(str(parent["value"]))
                if (
                    parsed.scheme != "tcp" or parsed.username is not None
                    or parsed.password is not None or parsed.path not in ("", "/")
                    or parsed.query or parsed.fragment or service_host != parent_ip
                    or parsed.port is None or not 1 <= parsed.port <= 65535
                ):
                    raise ValueError("service asset must be tcp://parent-ip:port")
        except scope.ScopeDenied as exc:
            # Persist the denied scheduling attempt in the caller's audit log.
            c.commit()
            raise ValueError(f"active monitoring is not authorized: {exc}") from exc
    elif asset_kind == "certificate_sha1":
        if not re.fullmatch(r"[a-f0-9]{40}", str(asset["value"] or "").strip().lower()):
            raise ValueError("certificate_sha1 asset value must be a 40-character SHA-1 fingerprint")
        try:
            scope.require_not_out_of_scope(
                c, int(asset_id), ai_decision="monitoring_schedule",
                action="schedule_certificate_passive",
            )
        except scope.ScopeDenied as exc:
            c.commit()
            raise ValueError(f"certificate monitoring is not authorized: {exc}") from exc

    interval_seconds = MONITORING_CADENCES[tier]
    source_names = (
        MONITORING_ACTIVE_SOURCES if scan_mode == "active" and asset_kind == "domain"
        else MONITORING_IP_ACTIVE_SOURCES if scan_mode == "active" and asset_kind == "ip"
        else MONITORING_SERVICE_ACTIVE_SOURCES if asset_kind == "service"
        else MONITORING_CERT_PASSIVE_SOURCES if asset_kind == "certificate_sha1"
        else MONITORING_IP_PASSIVE_SOURCES if asset_kind == "ip"
        else MONITORING_PASSIVE_SOURCES
    )
    current = time.time() if now is None else float(now)
    c.execute(
        """INSERT INTO monitoring_schedule(
               org_id,asset_id,cadence_tier,interval_seconds,mode,sources_json,
               enabled,next_run_at,last_scheduled_at,last_run_id,created,updated
           ) VALUES(?,?,?,?,?,?,1,?,NULL,NULL,?,?)
           ON CONFLICT(asset_id) DO UPDATE SET
               org_id=excluded.org_id,
               cadence_tier=excluded.cadence_tier,
               interval_seconds=excluded.interval_seconds,
               mode=excluded.mode,
               sources_json=excluded.sources_json,
               enabled=1,
               next_run_at=excluded.next_run_at,
               last_scheduled_at=NULL,
               last_run_id=NULL,
               updated=excluded.updated""",
        (
            int(org_id), int(asset_id), tier, interval_seconds, scan_mode,
            json.dumps(source_names), current, current, current,
        ),
    )
    c.commit()
    row = c.execute(
        "SELECT * FROM monitoring_schedule WHERE asset_id=?", (int(asset_id),)
    ).fetchone()
    return dict(row)


def list_monitoring_schedules(c, org_id: int) -> list[dict]:
    rows = c.execute(
        """SELECT s.*,a.kind asset_kind,a.value asset_value,a.scope asset_scope,
                  r.status last_run_status,r.stage last_run_stage,r.finished last_run_finished
           FROM monitoring_schedule s
           JOIN asset a ON a.id=s.asset_id AND a.org_id=s.org_id
           LEFT JOIN scan_run r ON r.id=s.last_run_id
           WHERE s.org_id=? ORDER BY s.id""",
        (int(org_id),),
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        try:
            item["sources"] = json.loads(item.pop("sources_json") or "[]")
        except (TypeError, ValueError):
            item["sources"] = []
        result.append(item)
    return result


def delete_monitoring_schedule(c, asset_id: int, org_id: int | None = None) -> bool:
    if org_id is None:
        changed = c.execute(
            "DELETE FROM monitoring_schedule WHERE asset_id=?", (int(asset_id),)
        ).rowcount
    else:
        changed = c.execute(
            "DELETE FROM monitoring_schedule WHERE asset_id=? AND org_id=?",
            (int(asset_id), int(org_id)),
        ).rowcount
    if changed:
        c.commit()
    return bool(changed)


def dispatch_due_schedules(
    c=None, *, now: float | None = None, limit: int = 25
) -> list[int]:
    """Atomically turn due schedules into durable scan jobs, without duplicate dispatch."""
    own = c is None
    if own:
        c = _conn()
    current = time.time() if now is None else float(now)
    scheduled_run_ids: list[int] = []
    try:
        c.execute("BEGIN IMMEDIATE")
        rows = c.execute(
            """SELECT s.*,a.kind asset_kind,a.scope asset_scope
               FROM monitoring_schedule s
               JOIN asset a ON a.id=s.asset_id AND a.org_id=s.org_id
               WHERE s.enabled=1 AND s.next_run_at<=?
                 AND (
                     s.last_run_id IS NULL
                     OR NOT EXISTS (
                         SELECT 1 FROM scan_run r
                         WHERE r.id=s.last_run_id AND r.status IN ('queued','running')
                     )
                 )
               ORDER BY s.next_run_at,s.id LIMIT ?""",
            (current, max(1, min(int(limit), 250))),
        ).fetchall()
        for row in rows:
            try:
                source_names = json.loads(row["sources_json"] or "[]")
            except (TypeError, ValueError):
                source_names = []
            if (
                row["asset_kind"] not in {"domain", "ip", "service", "certificate_sha1"}
                or not source_names
                or (row["asset_kind"] == "service" and row["mode"] != "active")
                or (row["asset_kind"] == "certificate_sha1" and row["mode"] != "passive")
                or str(row["asset_scope"] or "").upper() == scope.OUT_OF_SCOPE
            ):
                c.execute(
                    "UPDATE monitoring_schedule SET enabled=0,updated=? WHERE id=?",
                    (current, row["id"]),
                )
                continue
            run_id = create_run(
                c,
                row["org_id"],
                mode=row["mode"],
                source_names=source_names,
                limit=300,
                brute=False,
                wayback=False,
                hours=max(1.0, float(row["interval_seconds"]) / 3600.0),
                asset_ids=[int(row["asset_id"])],
                monitoring_schedule_id=int(row["id"]),
                commit=False,
            )
            next_run = current + max(3600, int(row["interval_seconds"]))
            c.execute(
                """UPDATE monitoring_schedule
                   SET next_run_at=?,last_scheduled_at=?,last_run_id=?,updated=?
                   WHERE id=? AND enabled=1 AND next_run_at<=?""",
                (next_run, current, run_id, current, row["id"], current),
            )
            scheduled_run_ids.append(int(run_id))
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        if own:
            c.close()

    for run_id in scheduled_run_ids:
        start_run_async(run_id)
    return scheduled_run_ids


def _scheduler_loop(poll_seconds: float) -> None:
    while not _scheduler_stop.wait(poll_seconds):
        try:
            dispatch_due_schedules()
            kick_queued()
            from . import notifications
            notifications.enqueue_due_digests()
            notifications.dispatch_outbox(limit=2)
        except Exception:
            log.exception("monitoring_scheduler_tick_failed")


def start_scheduler(poll_seconds: float = 15.0) -> bool:
    """Start the in-process durable schedule dispatcher once per process."""
    global _scheduler_thread
    interval = max(1.0, min(float(poll_seconds), 300.0))
    with _scheduler_lock:
        if _scheduler_thread is not None and _scheduler_thread.is_alive():
            return False
        _scheduler_stop.clear()
        _scheduler_thread = threading.Thread(
            target=_scheduler_loop,
            args=(interval,),
            name="aegis-monitoring-scheduler",
            daemon=True,
        )
        _scheduler_thread.start()
        log.info("monitoring_scheduler_started poll_seconds=%.1f", interval)
        return True


def stop_scheduler(timeout: float = 5.0) -> None:
    """Stop the scheduler thread during application shutdown."""
    global _scheduler_thread
    with _scheduler_lock:
        thread = _scheduler_thread
        if thread is None:
            return
        _scheduler_stop.set()
    if thread is not threading.current_thread():
        thread.join(max(0.1, float(timeout)))
    with _scheduler_lock:
        if _scheduler_thread is thread and not thread.is_alive():
            _scheduler_thread = None
            log.info("monitoring_scheduler_stopped")

def request_cancel(c, run_id):
    r = c.execute("SELECT status FROM scan_run WHERE id=?", (run_id,)).fetchone()
    if not r:
        return False
    if r["status"] not in ("queued", "running"):
        return False
    c.execute("UPDATE scan_run SET cancel_requested=1, message='cancel requested' WHERE id=?", (run_id,))
    c.commit()
    with _lock:
        _cancel[run_id] = True
    return True


def _cancelled(run_id):
    with _lock:
        if _cancel.get(run_id):
            return True
    c = _conn()
    try:
        r = c.execute("SELECT cancel_requested FROM scan_run WHERE id=?", (run_id,)).fetchone()
        return bool(r and r["cancel_requested"])
    finally:
        c.close()


def _set_stage(c, run_id, stage, done=None, total=None, message=None, status=None):
    parts = ["stage=?"]
    args = [stage]
    if done is not None:
        parts.append("progress_done=?")
        args.append(done)
    if total is not None:
        parts.append("progress_total=?")
        args.append(total)
    if message is not None:
        parts.append("message=?")
        args.append(message)
    if status is not None:
        parts.append("status=?")
        args.append(status)
    args.append(run_id)
    c.execute(f"UPDATE scan_run SET {', '.join(parts)} WHERE id=?", args)
    c.commit()


def _task_status(c, run_id, source, status, message=""):
    now = time.time()
    c.execute(
        """UPDATE scan_task SET status=?, message=?,
           started=CASE WHEN ?='running' THEN COALESCE(started,?) ELSE started END,
           finished=CASE WHEN ? IN ('done','failed','skipped','partial','cancelled') THEN COALESCE(finished,?) ELSE finished END
           WHERE run_id=? AND source=?""",
        (status, message, status, now, status, now, run_id, source),
    )
    # Progress is source-task based, not phase based. Every source contributes
    # once it reaches a terminal state, including skipped and partial results.
    c.execute(
        """UPDATE scan_run SET
             progress_done=(SELECT COUNT(*) FROM scan_task
                            WHERE run_id=? AND status IN ('done','failed','skipped','partial','cancelled')),
             progress_total=MAX(1,(SELECT COUNT(*) FROM scan_task WHERE run_id=?))
           WHERE id=?""",
        (run_id, run_id, run_id),
    )
    c.commit()


def execute_run(run_id: int):
    """Claim and execute one queued scan exactly once per run."""
    c = _conn()
    payload_row = None
    stats = {"partial": False, "errors": [], "runner": {}, "probe": {}, "findings_new": 0}
    try:
        # A conditional run transition plus an exact task lease prevents two
        # API workers (or two processes) from executing the same queued run.
        c.execute("BEGIN IMMEDIATE")
        run = c.execute("SELECT * FROM scan_run WHERE id=?", (run_id,)).fetchone()
        if not run or run["status"] != "queued":
            c.rollback()
            return

        payload_row = db.claim(c, run_id=run_id, kind="scan", strict_run_id=True)
        if payload_row is None:
            c.execute(
                """UPDATE scan_run SET status='failed', stage='failed', error=?,
                   finished=? WHERE id=? AND status='queued'""",
                ("queued run has no claimable scan task", time.time(), run_id),
            )
            c.commit()
            return

        payload = json.loads(payload_row.get("payload") or "{}")
        if not isinstance(payload, dict):
            raise ValueError("scan task payload must be a JSON object")
        srcs = json.loads(run["sources_json"] or "[]")
        if not isinstance(srcs, list):
            raise ValueError("scan sources must be a JSON array")
        srcs = list(dict.fromkeys(str(source).strip().lower() for source in srcs if str(source).strip()))
        mode = run["mode"]
        limit = int(payload.get("limit", 300))
        brute = bool(payload.get("brute", False) or "dns_brute" in srcs)
        hours = float(payload.get("hours", 48))
        raw_asset_ids = payload.get("asset_ids")
        asset_ids = None
        if raw_asset_ids is not None:
            if not isinstance(raw_asset_ids, list) or not raw_asset_ids:
                raise ValueError("asset_ids must be a non-empty JSON array")
            asset_ids = sorted({
                int(value) for value in raw_asset_ids
                if isinstance(value, int) and not isinstance(value, bool) and value > 0
            })
            if not asset_ids or len(asset_ids) != len(raw_asset_ids):
                raise ValueError("asset_ids must contain unique positive integers")
            placeholders = ",".join("?" for _ in asset_ids)
            count = c.execute(
                f"SELECT COUNT(*) FROM asset WHERE org_id=? AND id IN ({placeholders})",
                [run["org_id"], *asset_ids],
            ).fetchone()[0]
            if int(count) != len(asset_ids):
                raise ValueError("one or more scan target assets do not belong to the organization")

        org = c.execute("SELECT name FROM organization WHERE id=?", (run["org_id"],)).fetchone()
        if not org:
            c.execute(
                "UPDATE scan_run SET status='failed', stage='failed', error='org missing', finished=? WHERE id=?",
                (time.time(), run_id),
            )
            db.finish(c, payload_row["id"], "org missing")
            c.commit()
            return

        changed = c.execute(
            """UPDATE scan_run SET status='running', started=?, stage='starting',
               error=NULL WHERE id=? AND status='queued'""",
            (time.time(), run_id),
        ).rowcount
        if changed != 1:
            c.rollback()
            return
        c.commit()

        total = max(1, len(srcs))

        def log(msg):
            _set_stage(c, run_id, msg[:80], message=msg[:240])

        try:
            if _cancelled(run_id):
                raise InterruptedError("cancelled")

            # Passive discovery via the exact source selection.
            if any(s in srcs for s in ("crt.sh", "dns", "email_policy", "local_ip2asn", "local_rir_stats", "local_geoip", "sslbl_cert", "certificate_expiry", "nvd", "gov_advisories", "vuln_intel", "osv_packages", "public_feeds")):
                _task_status(c, run_id, "crt.sh" if "crt.sh" in srcs else srcs[0], "running")
                _set_stage(c, run_id, "passive_discovery", message="passive discovery")
                try:
                    st = runner.run_org(
                        c,
                        org["name"],
                        limit=limit,
                        brute=brute,
                        wb=False,
                        real_sources=True,
                        enabled_sources=set(srcs),
                        asset_ids=asset_ids,
                    )
                    stats["runner"] = st
                    source_errors = st.get("source_errors", [])
                    failed_sources = {
                        item.get("source") for item in source_errors if item.get("source")
                    }
                    skipped_sources = set(st.get("source_skipped", []))
                    if failed_sources:
                        stats["partial"] = True
                        stats["errors"].extend(
                            f"{item.get('source')}:{item.get('error')}"
                            for item in source_errors
                        )
                    for source_name in srcs:
                        if source_name in ("http_tls", "nuclei", "naabu", "httpx", "dns_brute", "crawler", "network_scan", "service_tcp"):
                            continue
                        if source_name == "certificate_expiry" and not st.get("certificate_expiry_checked"):
                            _task_status(c, run_id, source_name, "skipped", "no stored certificate expiry metadata")
                        elif source_name in skipped_sources:
                            _task_status(c, run_id, source_name, "skipped", "no matching CPE assets")
                        elif source_name == "sslbl_cert" and st.get("sslbl_cert_skipped"):
                            _task_status(c, run_id, source_name, "skipped", "no stored TLS certificate fingerprints")
                        elif source_name in failed_sources:
                            _task_status(c, run_id, source_name, "partial", "one or more assets failed")
                        else:
                            _task_status(c, run_id, source_name, "done")
                except Exception as e:
                    stats["partial"] = True
                    stats["errors"].append(f"runner:{type(e).__name__}:{e}")
                    for source_name in srcs:
                        if source_name not in ("http_tls", "network_scan", "dns_brute", "crawler"):
                            _task_status(c, run_id, source_name, "failed", type(e).__name__)
                _set_stage(c, run_id, "passive_done")

            if _cancelled(run_id):
                raise InterruptedError("cancelled")

            # Active probes run only when explicitly selected by the operator.
            # runner.probe_org re-checks VERIFIED scope for every target.
            active_sources = [name for name in ("http_tls", "network_scan", "dns_brute", "crawler", "service_tcp") if name in srcs]
            if mode in ("active", "full") and active_sources:
                for source_name in active_sources:
                    _task_status(c, run_id, source_name, "running")
                _set_stage(c, run_id, "active_probes", message=", ".join(active_sources))
                try:
                    st = runner.probe_org(
                        c,
                        org["name"],
                        brute=brute,
                        real_sources=True,
                        limit=limit,
                        enabled_sources=set(active_sources),
                        asset_ids=asset_ids,
                    )
                    stats["probe"] = st
                    active_errors = st.get("source_errors", [])
                    errors_by_source = {}
                    for item in active_errors:
                        errors_by_source.setdefault(item.get("source"), []).append(item)
                    if active_errors:
                        stats["partial"] = True
                        stats["errors"].extend(
                            f"{item.get('source')}:{item.get('error')}"
                            for item in active_errors
                        )
                    for source_name in active_sources:
                        failures = errors_by_source.get(source_name, [])
                        if failures:
                            _task_status(c, run_id, source_name, "partial", f"errors={len(failures)}")
                        else:
                            _task_status(c, run_id, source_name, "done")
                except Exception as e:
                    stats["partial"] = True
                    stats["errors"].append(f"probe:{type(e).__name__}")
                    for source_name in active_sources:
                        _task_status(c, run_id, source_name, "failed", type(e).__name__)
            else:
                for source_name in active_sources:
                    _task_status(c, run_id, source_name, "skipped", "active mode not selected")

            if mode in ("active", "full") and "http_tls" in srcs and "sslbl_cert" in srcs:
                try:
                    _task_status(c, run_id, "sslbl_cert", "running", "matching stored TLS certificate fingerprints")
                    sslbl_stats = runner.run_org(
                        c,
                        org["name"],
                        limit=limit,
                        real_sources=True,
                        enabled_sources={"sslbl_cert"},
                        asset_ids=asset_ids,
                    )
                    stats["sslbl_cert"] = sslbl_stats
                    sslbl_errors = [
                        item for item in sslbl_stats.get("source_errors", [])
                        if item.get("source") == "sslbl_cert"
                    ]
                    if sslbl_errors:
                        stats["partial"] = True
                        stats["errors"].extend(
                            f"sslbl_cert:{item.get('error')}" for item in sslbl_errors
                        )
                        _task_status(c, run_id, "sslbl_cert", "partial", f"errors={len(sslbl_errors)}")
                    elif sslbl_stats.get("sslbl_cert_skipped"):
                        _task_status(c, run_id, "sslbl_cert", "skipped", "no stored TLS certificate fingerprints")
                    else:
                        _task_status(c, run_id, "sslbl_cert", "done", f"matches={sslbl_stats.get('sslbl_cert_matches', 0)}")
                except Exception as exc:
                    stats["partial"] = True
                    stats["errors"].append(f"sslbl_cert:{type(exc).__name__}")
                    _task_status(c, run_id, "sslbl_cert", "failed", type(exc).__name__)

            if _cancelled(run_id):
                raise InterruptedError("cancelled")

            integrated = {
                "crt.sh", "dns", "email_policy", "local_ip2asn", "local_rir_stats", "local_geoip", "sslbl_cert",
                "nvd", "gov_advisories", "vuln_intel", "osv_packages", "public_feeds",
                "http_tls", "network_scan", "dns_brute", "crawler", "service_tcp", "certificate_expiry",
            }
            for source_name in srcs:
                if source_name not in integrated:
                    _task_status(c, run_id, source_name, "skipped", "adapter not integrated in scan orchestration")

            _set_stage(c, run_id, "diff_risk", message="computing changes & findings")
            events = diff.compute(c, run["org_id"], time.time() - hours * 3600)
            if asset_ids is not None:
                selected_asset_ids = set(asset_ids)
                events = [
                    event for event in events
                    if int(event.get("asset_id") or 0) in selected_asset_ids
                ]
            new = diff.save(c, events)
            stats["findings_new"] = len(new)
            try:
                from . import notifications
                stats["notifications_queued"] = notifications.enqueue_scan_alert(
                    c, int(run["org_id"]), int(run_id), events, new
                )
            except Exception as exc:
                stats["partial"] = True
                stats["errors"].append(f"notifications:{type(exc).__name__}")
                log.exception("Could not enqueue scan notifications")
            for event in events:
                c.execute(
                    """INSERT INTO change_event(org_id,asset_id,kind,severity,before_json,after_json,text,obs_ids,run_id,created)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (
                        run["org_id"], event["asset_id"], event["kind"], event["severity"],
                        None, None, event["text"], json.dumps(event.get("obs") or []),
                        run_id, time.time(),
                    ),
                )
            status = "partial" if stats["partial"] else "done"
            c.execute(
                """UPDATE scan_run SET status=?, stage=?, progress_done=?, progress_total=?,
                   stats_json=?, finished=?, message=? WHERE id=?""",
                (
                    status, "complete", total, total, json.dumps(stats), time.time(),
                    "completed with source errors" if stats["partial"] else "ok", run_id,
                ),
            )
            db.finish(c, payload_row["id"])
            c.commit()
        except InterruptedError:
            cancelled_at = time.time()
            c.execute(
                """UPDATE scan_run SET status='cancelled', stage='cancelled', finished=?,
                   stats_json=?, message='cancelled by operator' WHERE id=?""",
                (cancelled_at, json.dumps(stats), run_id),
            )
            c.execute(
                """UPDATE scan_task SET status='cancelled', message='cancelled by operator',
                   finished=COALESCE(finished,?) WHERE run_id=? AND status IN ('queued','running')""",
                (cancelled_at, run_id),
            )
            c.execute(
                "UPDATE task SET status='cancelled', error='cancelled', finished=? WHERE id=?",
                (cancelled_at, payload_row["id"]),
            )
            c.execute(
                """UPDATE scan_run SET progress_done=(SELECT COUNT(*) FROM scan_task
                   WHERE run_id=? AND status IN ('done','failed','skipped','partial','cancelled'))
                   WHERE id=?""",
                (run_id, run_id),
            )
            c.commit()
        except Exception as e:
            c.execute(
                """UPDATE scan_run SET status='failed', stage='failed', finished=?, error=?, stats_json=? WHERE id=?""",
                (time.time(), f"{type(e).__name__}: {e}", json.dumps({**stats, "trace": traceback.format_exc()[-800:]}), run_id),
            )
            db.finish(c, payload_row["id"], str(e))
            c.commit()
    except Exception as e:
        # Includes malformed persisted payloads and failures during the claim
        # phase; do not leave a run marked queued with a leaked connection.
        try:
            c.execute(
                """UPDATE scan_run SET status='failed', stage='failed', finished=?, error=?,
                   stats_json=? WHERE id=? AND status IN ('queued','running')""",
                (time.time(), f"{type(e).__name__}: {e}", json.dumps({**stats, "trace": traceback.format_exc()[-800:]}), run_id),
            )
            c.execute(
                """UPDATE scan_task SET status='failed', message='worker failed before completion',
                   finished=COALESCE(finished,?) WHERE run_id=? AND status IN ('queued','running')""",
                (time.time(), run_id),
            )
            if payload_row:
                db.finish(c, payload_row["id"], str(e))
            else:
                c.commit()
        except Exception:
            c.rollback()
    finally:
        c.close()


def start_run_async(run_id: int):
    with _lock:
        t = _threads.get(run_id)
        if t and t.is_alive():
            return

        def _wrap():
            try:
                execute_run(run_id)
            finally:
                with _lock:
                    _threads.pop(run_id, None)
                    _cancel.pop(run_id, None)

        th = threading.Thread(target=_wrap, name=f"aegis-scan-{run_id}", daemon=True)
        _threads[run_id] = th
        th.start()


def kick_queued(c=None):
    """Start queued runs; interrupted runs are deliberately not resumed implicitly."""
    own = c is None
    if own:
        c = _conn()
    try:
        for row in c.execute("SELECT id FROM scan_run WHERE status='queued' ORDER BY id").fetchall():
            start_run_async(row["id"])
    finally:
        if own:
            c.close()
