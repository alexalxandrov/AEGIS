"""Фоновые сканы: статусы, стадии, отмена, устойчивость к перезапуску."""
from __future__ import annotations
import json, logging, os, random, sqlite3, threading, time, traceback
from . import db, runner, diff, sources, scope
from .source_evidence import (
    apply_dns_a_lifecycle_policy, apply_dns_aaaa_lifecycle_policy,
    apply_email_policy_lifecycle_policy, record_source_evaluation,
)

_lock = threading.Lock()
_threads: dict[int, threading.Thread] = {}
_cancel: dict[int, bool] = {}
_workers_accepting = True
_scheduler_lock = threading.Lock()
_scheduler_stop = threading.Event()
_scheduler_thread: threading.Thread | None = None
_scheduler_poll_seconds = 15.0
_scheduler_last_success_at: float | None = None
_scheduler_last_error: str | None = None
_scheduler_last_error_at: float | None = None
_worker_context = threading.local()
TASK_LEASE_SECONDS = 120.0
TASK_HEARTBEAT_SECONDS = 30.0
TASK_RETRY_BASE_SECONDS = 30.0
TASK_RETRY_CAP_SECONDS = 900.0
log = logging.getLogger("aegis.jobs")


class _LeaseLost(RuntimeError):
    """Raised when a worker no longer owns the durable task lease."""


def _retry_delay(attempts: int) -> float:
    exponent = max(0, min(int(attempts) - 1, 10))
    base = min(TASK_RETRY_CAP_SECONDS, TASK_RETRY_BASE_SECONDS * (2 ** exponent))
    return min(TASK_RETRY_CAP_SECONDS, base * random.uniform(0.8, 1.2))


def _is_transient_worker_error(error: Exception) -> bool:
    if isinstance(error, (TimeoutError, ConnectionError, OSError)):
        return True
    return (
        isinstance(error, sqlite3.OperationalError)
        and any(token in str(error).lower() for token in ("locked", "busy", "temporarily"))
    )


def _schedule_worker_retry(c, task_id: int, run_id: int, lease_token: str, error: Exception) -> bool:
    now = time.time()
    row = c.execute(
        """SELECT attempts,max_attempts FROM task
           WHERE id=? AND status='running' AND lease_token=? AND lease_until>=?""",
        (int(task_id), str(lease_token), now),
    ).fetchone()
    if row is None or int(row["attempts"] or 0) >= int(row["max_attempts"] or 1):
        return False
    delay = _retry_delay(row["attempts"])
    run_after = now + delay
    changed = c.execute(
        """UPDATE task SET status='queued',run_after=?,error=?,finished=NULL,
           lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
           WHERE id=? AND status='running' AND lease_token=? AND lease_until>=?""",
        (
            run_after, f"retry scheduled: {type(error).__name__}: {error}"[:1000],
            int(task_id), str(lease_token), now,
        ),
    ).rowcount
    if not changed:
        return False
    c.execute(
        """UPDATE scan_run SET status='queued',stage='queued',started=NULL,finished=NULL,
           progress_done=0,stats_json='{}',error=NULL,message=? WHERE id=? AND status='running'""",
        (f"transient worker error; retry in {delay:.1f}s", int(run_id)),
    )
    c.execute(
        """UPDATE scan_task SET status='queued',message='retry scheduled after transient worker error',
           started=NULL,finished=NULL,run_after=?,lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
           WHERE run_id=?""",
        (run_after, int(run_id)),
    )
    c.commit()
    log.warning(
        "scan_worker_retry_scheduled run_id=%s task_id=%s attempt=%s delay_seconds=%.1f error=%s",
        run_id, task_id, row["attempts"], delay, type(error).__name__,
    )
    return True


def _assert_worker_lease(c, task_id: int, lease_token: str, lease_lost=None) -> None:
    if (lease_lost is not None and lease_lost.is_set()) or not db.lease_is_current(
        c, task_id, lease_token
    ):
        raise _LeaseLost(f"worker lease lost for task {task_id}")


def _lease_heartbeat_loop(task_id: int, run_id: int, lease_token: str, stop_event, lost_event) -> None:
    while not stop_event.wait(TASK_HEARTBEAT_SECONDS):
        heartbeat_conn = None
        try:
            heartbeat_conn = _conn()
            if not db.heartbeat_task(
                heartbeat_conn, task_id, lease_token,
                lease_seconds=TASK_LEASE_SECONDS, commit=False,
            ):
                lost_event.set()
                log.warning("scan_worker_lease_lost run_id=%s task_id=%s", run_id, task_id)
                return
            now = time.time()
            heartbeat_conn.execute(
                """UPDATE scan_task SET heartbeat_at=?,lease_until=?,lease_token=?
                   WHERE run_id=? AND status='running'""",
                (now, now + TASK_LEASE_SECONDS, lease_token, int(run_id)),
            )
            # The parent task and its active source rows move together.
            heartbeat_conn.commit()
        except sqlite3.OperationalError as exc:
            if _is_transient_worker_error(exc):
                # Do not abandon a still-valid lease because SQLite was
                # briefly busy. The next heartbeat retries before expiry.
                log.warning(
                    "scan_worker_heartbeat_retry run_id=%s task_id=%s error=%s",
                    run_id, task_id, type(exc).__name__,
                )
                continue
            lost_event.set()
            log.exception("scan_worker_heartbeat_failed run_id=%s task_id=%s", run_id, task_id)
            return
        except Exception:
            lost_event.set()
            log.exception("scan_worker_heartbeat_failed run_id=%s task_id=%s", run_id, task_id)
            return
        finally:
            if heartbeat_conn is not None:
                heartbeat_conn.close()

MONITORING_CADENCES = {
    "critical": 3600,
    "high": 21600,
    "standard": 86400,
}
MONITORING_PASSIVE_SOURCES = ["crt.sh", "dns", "email_policy"]
MONITORING_IP_PASSIVE_SOURCES = ["dns", "local_ip2asn", "local_rir_stats", "local_geoip", "public_feeds"]
MONITORING_IP_ACTIVE_SOURCES = MONITORING_IP_PASSIVE_SOURCES + ["network_scan"]
MONITORING_ACTIVE_SOURCES = MONITORING_PASSIVE_SOURCES + ["http_tls", "crawler"]


def _conn():
    return db.connect()


def recover_expired_tasks(
    c=None, *, now: float | None = None, limit: int = 25, force: bool = False,
    exclude_run_ids: list[int] | tuple[int, ...] | set[int] | None = None,
) -> dict:
    """Reclaim expired scan-worker leases with bounded retry and persisted backoff.

    force is used only at process startup, when no worker from the previous
    process can still be executing. During normal operation only expired leases
    are eligible for reclamation.
    """
    own = c is None
    if own:
        c = _conn()
    current = time.time() if now is None else float(now)
    result = {"requeued": [], "exhausted": [], "cancelled": []}
    nested_transaction = c.in_transaction
    savepoint = "aegis_recover_expired_tasks"
    try:
        if nested_transaction:
            c.execute(f"SAVEPOINT {savepoint}")
        else:
            c.execute("BEGIN IMMEDIATE")
        where = "t.kind='scan' AND t.status='running'"
        params: list[Any] = []
        excluded = sorted({int(value) for value in (exclude_run_ids or [])})
        if excluded:
            placeholders = ",".join("?" for _ in excluded)
            where += f" AND t.run_id NOT IN ({placeholders})"
            params.extend(excluded)
        if not force:
            where += " AND t.lease_until IS NOT NULL AND t.lease_until<=?"
            params.append(current)
        rows = c.execute(
            f"""SELECT t.id,t.run_id,t.attempts,t.max_attempts,t.lease_token,
                       r.status run_status,r.cancel_requested
                FROM task t LEFT JOIN scan_run r ON r.id=t.run_id
                WHERE {where} ORDER BY t.id LIMIT ?""",
            [*params, max(1, min(int(limit), 250))],
        ).fetchall()
        for row in rows:
            task_id = int(row["id"])
            run_id = int(row["run_id"] or 0)
            if row["cancel_requested"]:
                c.execute(
                    """UPDATE task SET status='cancelled',error='cancelled during worker recovery',
                       finished=?,lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
                       WHERE id=? AND status='running'""",
                    (current, task_id),
                )
                if run_id:
                    c.execute(
                        """UPDATE scan_run SET status='cancelled',stage='cancelled',
                           finished=COALESCE(finished,?),progress_done=(
                             SELECT COUNT(*) FROM scan_task
                             WHERE run_id=? AND status IN ('done','failed','skipped','partial','cancelled')
                           ),message='cancelled during worker recovery'
                           WHERE id=? AND status IN ('queued','running')""",
                        (current, run_id, run_id),
                    )
                    c.execute(
                        """UPDATE scan_task SET status='cancelled',
                           message='cancelled during worker recovery',finished=COALESCE(finished,?),
                           lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
                           WHERE run_id=? AND status IN ('queued','running')""",
                        (current, run_id),
                    )
                result["cancelled"].append(task_id)
                continue

            attempts = int(row["attempts"] or 0)
            max_attempts = max(1, int(row["max_attempts"] or 1))
            if run_id and attempts < max_attempts and row["run_status"] in {"queued", "running"}:
                delay = _retry_delay(attempts)
                run_after = current + delay
                changed = c.execute(
                    """UPDATE task SET status='queued',run_after=?,error=?,finished=NULL,
                       lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
                       WHERE id=? AND status='running'""",
                    (run_after, f"worker lease expired; retry in {delay:.1f}s", task_id),
                ).rowcount
                if changed:
                    c.execute(
                        """UPDATE scan_run SET status='queued',stage='queued',started=NULL,
                           finished=NULL,progress_done=0,stats_json='{}',error=NULL,message=?
                           WHERE id=?""",
                        (f"worker lease expired; retry in {delay:.1f}s", run_id),
                    )
                    c.execute(
                        """UPDATE scan_task SET status='queued',
                           message='worker lease expired; run will be retried',started=NULL,
                           finished=NULL,run_after=?,lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
                           WHERE run_id=?""",
                        (run_after, run_id),
                    )
                    result["requeued"].append(task_id)
                    continue

            c.execute(
                """UPDATE task SET status='failed',error='worker lease expired; retry budget exhausted',
                   finished=?,lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
                   WHERE id=? AND status='running'""",
                (current, task_id),
            )
            if run_id:
                c.execute(
                    """UPDATE scan_run SET status='failed',stage='failed',finished=?,
                       error='worker lease expired; retry budget exhausted'
                       WHERE id=? AND status IN ('queued','running')""",
                    (current, run_id),
                )
                c.execute(
                    """UPDATE scan_task SET status='failed',
                       message='worker lease expired; retry budget exhausted',
                       finished=COALESCE(finished,?),lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
                       WHERE run_id=? AND status IN ('queued','running')""",
                    (current, run_id),
                )
            result["exhausted"].append(task_id)
        if nested_transaction:
            c.execute(f"RELEASE SAVEPOINT {savepoint}")
        else:
            c.commit()
    except Exception:
        if nested_transaction:
            c.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
            c.execute(f"RELEASE SAVEPOINT {savepoint}")
        else:
            c.rollback()
        raise
    finally:
        if own:
            c.close()
    return result


def mark_stale_on_boot(c=None):
    """Recover prior-process scans without fencing workers still alive in this process."""
    own = c is None
    if own:
        c = _conn()
    current = time.time()
    try:
        # TestClient/app lifespan may be restarted inside one Python process.
        # Never reclaim a lease while its in-process worker thread is still alive.
        live_run_ids = _live_worker_run_ids()
        # Drain in batches: startup must not leave a tail of stale leases when
        # more than one batch of workers was active at shutdown.
        while True:
            recovered = recover_expired_tasks(
                c, now=current, limit=250, force=True,
                exclude_run_ids=live_run_ids,
            )
            processed = sum(len(recovered[key]) for key in ("requeued", "exhausted", "cancelled"))
            if processed < 250:
                break
        c.execute(
            """UPDATE task SET status='failed',error='interrupted on restart',finished=?,
               lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
               WHERE status='running' AND kind!='scan'""",
            (current,),
        )
        c.execute(
            """UPDATE scan_run SET status='interrupted',stage='interrupted',
               finished=COALESCE(finished,?),error=COALESCE(error,'running scan had no recoverable task')
               WHERE status='running' AND NOT EXISTS (
                   SELECT 1 FROM task t WHERE t.run_id=scan_run.id AND t.kind='scan'
                     AND t.status IN ('queued','running')
               )""",
            (current,),
        )
        c.execute(
            """UPDATE scan_task SET status='failed',message='interrupted on restart',
               finished=COALESCE(finished,?),lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
               WHERE status='running' AND run_id IN (
                   SELECT id FROM scan_run WHERE status='interrupted'
               )""",
            (current,),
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
    source_rows = c.execute(
        """SELECT id,run_id,org_id,source,dataset_key,asset_ids_json,status,
                  coverage_complete,absence_authoritative,started,finished,
                  details_json,created
           FROM source_evaluation WHERE run_id=? ORDER BY id""",
        (run_id,),
    ).fetchall()
    source_evaluations = []
    for source_row in source_rows:
        item = db.row_to_dict(source_row)
        try:
            item["asset_ids"] = json.loads(item.pop("asset_ids_json") or "[]")
        except (TypeError, ValueError, json.JSONDecodeError):
            item["asset_ids"] = []
        try:
            item["details"] = json.loads(item.pop("details_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            item["details"] = {}
        item["coverage_complete"] = bool(item["coverage_complete"])
        item["absence_authoritative"] = bool(item["absence_authoritative"])
        source_evaluations.append(item)
    d["source_evaluations"] = source_evaluations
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
    monitoring_schedule_id=None, commit=True, revalidation_finding_id=None,
    remediation_id=None,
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
    if revalidation_finding_id is not None:
        if (
            isinstance(revalidation_finding_id, bool)
            or not isinstance(revalidation_finding_id, int)
            or revalidation_finding_id <= 0
        ):
            raise ValueError("revalidation_finding_id must be a positive integer")
        payload["revalidation_finding_id"] = int(revalidation_finding_id)
    if remediation_id is not None:
        if isinstance(remediation_id, bool) or not isinstance(remediation_id, int) or remediation_id <= 0:
            raise ValueError("remediation_id must be a positive integer")
        payload["remediation_id"] = int(remediation_id)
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
    """Create a durable schedule for one explicitly selected asset."""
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

    if asset_kind in {"service", "certificate"}:
        if scan_mode != "active":
            raise ValueError("service and certificate monitoring requires active mode")
        if asset_kind == "service":
            service_id = int(asset_id)
        else:
            service_parents = c.execute(
                """SELECT s.id FROM edge e JOIN asset s ON s.id=e.src
                   WHERE e.dst=? AND e.rel='presents_tls_certificate'
                     AND s.org_id=? AND s.kind='service'""",
                (int(asset_id), int(org_id)),
            ).fetchall()
            if len(service_parents) != 1:
                raise ValueError("certificate must have exactly one presenting service endpoint")
            service_id = int(service_parents[0]["id"])
        ip_parents = c.execute(
            """SELECT p.id FROM edge e JOIN asset p ON p.id=e.src
               WHERE e.dst=? AND e.rel='exposes_service'
                 AND p.org_id=? AND p.kind='ip'""",
            (service_id, int(org_id)),
        ).fetchall()
        if len(ip_parents) != 1:
            raise ValueError("service must have exactly one parent IP endpoint")
        try:
            scope.require_active(
                c, service_id, ai_decision="monitoring_schedule",
                action="schedule_service_active",
            )
            scope.require_active(
                c, int(ip_parents[0]["id"]), ai_decision="monitoring_schedule",
                action="schedule_service_parent_active",
            )
        except scope.ScopeDenied as exc:
            c.commit()
            raise ValueError(f"active monitoring is not authorized: {exc}") from exc
        source_names = ["service_probe"]
    elif asset_kind in {"domain", "ip"}:
        if scan_mode == "active":
            try:
                scope.require_active(
                    c, int(asset_id), ai_decision="monitoring_schedule",
                    action="schedule_active",
                )
            except scope.ScopeDenied as exc:
                c.commit()
                raise ValueError(f"active monitoring is not authorized: {exc}") from exc
        source_names = (
            MONITORING_ACTIVE_SOURCES if scan_mode == "active" and asset_kind == "domain"
            else MONITORING_IP_ACTIVE_SOURCES if scan_mode == "active" and asset_kind == "ip"
            else MONITORING_IP_PASSIVE_SOURCES if asset_kind == "ip"
            else MONITORING_PASSIVE_SOURCES
        )
    else:
        raise ValueError("monitoring supports domain, IP, service and certificate assets")

    interval_seconds = MONITORING_CADENCES[tier]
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
            if row["asset_kind"] not in {"domain", "ip", "service", "certificate"} or not source_names:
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


def _live_worker_run_ids() -> list[int]:
    with _lock:
        return sorted(
            int(run_id) for run_id, thread in _threads.items() if thread.is_alive()
        )


def _scheduler_loop(poll_seconds: float) -> None:
    global _scheduler_last_success_at, _scheduler_last_error, _scheduler_last_error_at
    while not _scheduler_stop.wait(poll_seconds):
        try:
            # Never reclaim an expired lease while its local worker thread is
            # still alive; fencing protects writes, but not duplicate I/O.
            recover_expired_tasks(exclude_run_ids=_live_worker_run_ids())
            dispatch_due_schedules()
            kick_queued()
            from . import notifications
            notifications.enqueue_due_digests()
            notifications.dispatch_outbox(limit=2)
            _scheduler_last_success_at = time.time()
            _scheduler_last_error = None
            _scheduler_last_error_at = None
        except Exception as exc:
            _scheduler_last_error = type(exc).__name__
            _scheduler_last_error_at = time.time()
            log.exception("monitoring_scheduler_tick_failed")


def get_worker_health(c=None, *, now: float | None = None) -> dict:
    """Return read-only scheduler, worker and durable scan-queue health metrics."""
    own = c is None
    if own:
        c = _conn()
    current = time.time() if now is None else float(now)
    try:
        row = c.execute(
            """SELECT
                 SUM(CASE WHEN status='queued' THEN 1 ELSE 0 END) AS queued,
                 SUM(CASE WHEN status='queued' AND run_after<=? THEN 1 ELSE 0 END) AS due,
                 SUM(CASE WHEN status='running' THEN 1 ELSE 0 END) AS running,
                 SUM(CASE WHEN status='running'
                           AND (lease_until IS NULL OR lease_until<=?) THEN 1 ELSE 0 END) AS expired_leases,
                 MIN(CASE WHEN status='queued'
                          THEN COALESCE(NULLIF(created,0),NULLIF(run_after,0),?) END) AS oldest_queued_at,
                 MIN(CASE WHEN status='running'
                          THEN COALESCE(NULLIF(heartbeat_at,0),NULLIF(created,0),?) END) AS oldest_running_heartbeat_at
               FROM task WHERE kind='scan'""",
            (current, current, current, current),
        ).fetchone()
    finally:
        if own:
            c.close()

    with _lock:
        active_run_ids = sorted(
            int(run_id) for run_id, thread in _threads.items() if thread.is_alive()
        )
    with _scheduler_lock:
        scheduler_thread = _scheduler_thread
        scheduler_thread_alive = bool(
            scheduler_thread is not None and scheduler_thread.is_alive()
        )
        scheduler_running = scheduler_thread_alive and not _scheduler_stop.is_set()
        scheduler_stopping = scheduler_thread_alive and _scheduler_stop.is_set()
        poll_seconds = float(_scheduler_poll_seconds)
    oldest_queued_at = row["oldest_queued_at"]
    oldest_running_heartbeat_at = row["oldest_running_heartbeat_at"]
    return {
        "observed_at": current,
        "scheduler": {
            "running": scheduler_running,
            "stopping": scheduler_stopping,
            "poll_seconds": poll_seconds,
            "last_success_at": _scheduler_last_success_at,
            "last_success_age_seconds": (
                max(0.0, current - _scheduler_last_success_at)
                if _scheduler_last_success_at is not None else None
            ),
            "last_error": _scheduler_last_error,
            "last_error_at": _scheduler_last_error_at,
        },
        "workers": {
            "active_count": len(active_run_ids),
            "active_run_ids": active_run_ids,
        },
        "queue": {
            "queued": int(row["queued"] or 0),
            "due": int(row["due"] or 0),
            "running": int(row["running"] or 0),
            "expired_leases": int(row["expired_leases"] or 0),
            "oldest_queued_at": oldest_queued_at,
            "oldest_queued_age_seconds": (
                max(0.0, current - float(oldest_queued_at))
                if oldest_queued_at is not None else None
            ),
            "oldest_running_heartbeat_at": oldest_running_heartbeat_at,
            "oldest_running_heartbeat_age_seconds": (
                max(0.0, current - float(oldest_running_heartbeat_at))
                if oldest_running_heartbeat_at is not None else None
            ),
        },
    }


def start_scheduler(poll_seconds: float = 15.0) -> bool:
    """Start the in-process durable schedule dispatcher once per process."""
    global _scheduler_thread, _scheduler_poll_seconds, _scheduler_last_error, _scheduler_last_error_at
    interval = max(1.0, min(float(poll_seconds), 300.0))
    with _scheduler_lock:
        if _scheduler_thread is not None and _scheduler_thread.is_alive():
            return False
        with _lock:
            global _workers_accepting
            _workers_accepting = True
        _scheduler_stop.clear()
        _scheduler_poll_seconds = interval
        _scheduler_last_error = None
        _scheduler_last_error_at = None
        _scheduler_thread = threading.Thread(
            target=_scheduler_loop,
            args=(interval,),
            name="aegis-monitoring-scheduler",
            daemon=True,
        )
        _scheduler_thread.start()
        log.info("monitoring_scheduler_started poll_seconds=%.1f", interval)
        return True


def stop_scheduler(timeout: float = 30.0) -> None:
    """Stop dispatching new scans and give current workers a bounded drain window.

    Workers are not forcibly cancelled. If the timeout expires, their durable
    leases remain intact so a subsequent process can recover them after expiry.
    """
    global _scheduler_thread, _workers_accepting
    deadline = time.monotonic() + max(0.1, float(timeout))
    with _scheduler_lock:
        with _lock:
            _workers_accepting = False
        thread = _scheduler_thread
        _scheduler_stop.set()

    if thread is not None and thread is not threading.current_thread():
        thread.join(max(0.0, deadline - time.monotonic()))

    with _lock:
        active = [
            (run_id, worker)
            for run_id, worker in _threads.items()
            if worker is not threading.current_thread() and worker.is_alive()
        ]
    for _run_id, worker in active:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        worker.join(remaining)

    with _scheduler_lock:
        if _scheduler_thread is thread and (thread is None or not thread.is_alive()):
            _scheduler_thread = None
            log.info("monitoring_scheduler_stopped")

    with _lock:
        remaining_runs = sorted(
            run_id for run_id, worker in _threads.items() if worker.is_alive()
        )
    if remaining_runs:
        log.warning(
            "scan_worker_shutdown_drain_incomplete active_runs=%s leases_preserved=true",
            remaining_runs,
        )
    else:
        log.info("scan_worker_shutdown_drain_complete")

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


def _worker_lease_is_current(c) -> bool:
    task_id = getattr(_worker_context, "task_id", None)
    lease_token = getattr(_worker_context, "lease_token", None)
    if task_id is None or lease_token is None:
        return True
    return db.lease_is_current(c, int(task_id), str(lease_token))


def _set_stage(c, run_id, stage, done=None, total=None, message=None, status=None):
    if not _worker_lease_is_current(c):
        return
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
    if not _worker_lease_is_current(c):
        return
    now = time.time()
    lease_token = getattr(_worker_context, "lease_token", None)
    if status == "running":
        c.execute(
            """UPDATE scan_task SET status=?,message=?,
               started=COALESCE(started,?),finished=NULL,attempts=attempts+1,
               run_after=0,heartbeat_at=?,lease_until=?,lease_token=?
               WHERE run_id=? AND source=?""",
            (
                status, message, now, now, now + TASK_LEASE_SECONDS,
                lease_token, run_id, source,
            ),
        )
    else:
        c.execute(
            """UPDATE scan_task SET status=?,message=?,
               started=CASE WHEN ?='running' THEN COALESCE(started,?) ELSE started END,
               finished=CASE WHEN ? IN ('done','failed','skipped','partial','cancelled') THEN COALESCE(finished,?) ELSE finished END,
               lease_until=NULL,heartbeat_at=NULL,lease_token=NULL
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


_SOURCE_EVALUATION_DATASETS = {
    # scope-key: (persisted scan_task source, exact dataset)
    "dns": ("dns", "domain_dns_records"),
    "dns_A_authority": ("dns", "domain_dns_A_rrset"),
    "dns_AAAA_authority": ("dns", "domain_dns_AAAA_rrset"),
    "dns_ptr": ("dns", "ip_reverse_dns_records"),
    "email_policy": ("email_policy", "domain_email_policy"),
    "email_policy_spf": ("email_policy", "domain_email_spf"),
    "email_policy_dmarc": ("email_policy", "domain_email_dmarc"),
    "crt.sh": ("crt.sh", "ct_certificate_names"),
    "local_ip2asn": ("local_ip2asn", "ip_asn_metadata"),
    "local_rir_stats": ("local_rir_stats", "ip_rir_allocation"),
    "local_geoip": ("local_geoip", "ip_geolocation"),
    "public_feeds": ("public_feeds", "ip_public_feed_correlation"),
    "nvd": ("nvd", "cpe_nvd_vulnerability_lookup"),
    "vuln_intel": ("vuln_intel", "cve_enrichment_lookup"),
    "osv_packages": ("osv_packages", "package_osv_vulnerability_lookup"),
    "sslbl_cert": ("sslbl_cert", "domain_sslbl_certificate_correlation"),
    "service_probe_endpoint": ("service_probe", "service_endpoint_tls_probe"),
    "service_probe_certificate": ("service_probe", "certificate_endpoint_tls_validation"),
    "network_scan_ip": ("network_scan", "ip_network_scan"),
    "network_scan_domain": ("network_scan", "domain_network_scan"),
    "http_tls": ("http_tls", "domain_http_tls"),
    "crawler": ("crawler", "domain_crawl_metadata"),
    "dns_brute": ("dns_brute", "domain_subdomain_brute"),
    "dns_brute_via_dns": ("dns", "domain_subdomain_brute"),
}


def _record_source_evaluations(
    c, run_id: int, source_asset_ids: dict,
    source_asset_results: dict | None = None,
) -> dict:
    """Append exact source scopes; only certified DNS A snapshots may authorize absence."""
    recorded = []
    errors = []
    source_asset_results = source_asset_results if isinstance(source_asset_results, dict) else {}
    run_row = c.execute("SELECT status FROM scan_run WHERE id=?", (int(run_id),)).fetchone()
    globally_done = bool(run_row and str(run_row["status"] or "").lower() == "done")
    for scope_key, (source_name, dataset_key) in _SOURCE_EVALUATION_DATASETS.items():
        raw_ids = source_asset_ids.get(scope_key) if isinstance(source_asset_ids, dict) else None
        if not isinstance(raw_ids, (list, tuple, set)) or not raw_ids:
            continue
        asset_ids = sorted({
            int(value) for value in raw_ids
            if isinstance(value, int) and not isinstance(value, bool) and value > 0
        })
        if not asset_ids:
            continue
        task = c.execute(
            "SELECT status FROM scan_task WHERE run_id=? AND source=?",
            (run_id, source_name),
        ).fetchone()
        if task is None:
            continue
        task_status = str(task["status"] or "").strip().lower()
        if task_status not in {"done", "partial", "failed", "skipped", "cancelled"}:
            continue

        details = {
            "collector": "aegis.runner.run_org",
            "scope_key": scope_key,
            "evaluation_mode": "execution_only",
            "coverage_certified": False,
            "absence_authority": False,
            "reason": (
                "The adapter does not provide a complete per-asset result and "
                "registered negative-proof contract."
            ),
        }
        coverage_complete = False
        absence_authoritative = False
        if scope_key in {"dns_A_authority", "dns_AAAA_authority"}:
            raw_results = source_asset_results.get(dataset_key)
            expected = {str(value) for value in asset_ids}
            if isinstance(raw_results, dict) and set(raw_results) == expected:
                complete_results = {
                    str(asset_id): raw_results[str(asset_id)]
                    for asset_id in asset_ids
                    if isinstance(raw_results.get(str(asset_id)), dict)
                    and raw_results[str(asset_id)].get("coverage_complete") is True
                    and raw_results[str(asset_id)].get("outcome") in {"positive", "negative"}
                }
                coverage_complete = (
                    globally_done
                    and task_status == "done"
                    and set(raw_results) == expected
                    and set(complete_results) == expected
                )
                absence_authoritative = coverage_complete
                details = {
                    "collector": "aegis.runner.run_org",
                    "scope_key": scope_key,
                    "evaluation_mode": "per_asset_resolver_consensus",
                    "coverage_certified": coverage_complete,
                    "absence_authority": absence_authoritative,
                    "asset_results": complete_results,
                    "reason": (
                        "Every evaluated domain has a complete resolver-consensus result."
                        if coverage_complete else
                        "At least one domain lacks a complete resolver-consensus result."
                    ),
                }
            else:
                details = {
                    **details,
                    "evaluation_mode": "per_asset_resolver_consensus",
                    "reason": "The exact source scope has no matching per-asset DNS A results.",
                }
        elif scope_key in {"email_policy_spf", "email_policy_dmarc"}:
            policy_key = "spf" if scope_key.endswith("_spf") else "dmarc"
            expected_proof = f"{policy_key}_policy_present_consensus"
            raw_results = source_asset_results.get(dataset_key)
            expected = {str(value) for value in asset_ids}
            per_asset_results = {}
            if isinstance(raw_results, dict) and set(raw_results) == expected:
                for asset_id in asset_ids:
                    result = raw_results.get(str(asset_id))
                    if not isinstance(result, dict):
                        continue
                    if (
                        result.get("coverage_complete") is not True
                        or result.get("outcome") not in {"positive", "negative"}
                        or isinstance(result.get("resolver_count"), bool)
                        or not isinstance(result.get("resolver_count"), int)
                        or result.get("resolver_count") < 2
                        or result.get("cache_hit") is not False
                    ):
                        continue
                    policy_present = result.get("policy_present")
                    if result["outcome"] == "negative":
                        if policy_present is not True or result.get("negative_proof") != expected_proof:
                            continue
                    elif policy_present is not False or result.get("negative_proof") is not None:
                        continue
                    per_asset_results[str(asset_id)] = {
                        **result,
                        "coverage_complete": True,
                        "outcome": result["outcome"],
                        "negative_proof": (
                            expected_proof if result["outcome"] == "negative" else None
                        ),
                    }
            coverage_complete = (
                globally_done
                and task_status == "done"
                and set(per_asset_results) == expected
            )
            absence_authoritative = coverage_complete
            details = {
                "collector": "aegis.runner.run_org",
                "scope_key": scope_key,
                "policy_key": policy_key,
                "evaluation_mode": "per_asset_policy_resolver_consensus",
                "coverage_certified": coverage_complete,
                "absence_authority": absence_authoritative,
                "asset_results": per_asset_results,
                "reason": (
                    f"Every scoped asset has a complete {policy_key.upper()} resolver-consensus result."
                    if coverage_complete
                    else f"At least one scoped asset lacks a complete {policy_key.upper()} resolver-consensus result."
                ),
            }
        elif scope_key == "email_policy":
            raw_results = source_asset_results.get(dataset_key)
            expected = {str(value) for value in asset_ids}
            if isinstance(raw_results, dict) and set(raw_results) == expected:
                per_asset_policy_results = {
                    str(asset_id): {
                        policy: raw_results[str(asset_id)][policy]
                        for policy in ("spf", "dmarc")
                    }
                    for asset_id in asset_ids
                    if isinstance(raw_results.get(str(asset_id)), dict)
                    and all(
                        isinstance(raw_results[str(asset_id)].get(policy), dict)
                        and isinstance(
                            raw_results[str(asset_id)][policy].get("coverage_complete"),
                            bool,
                        )
                        and raw_results[str(asset_id)][policy].get("outcome")
                            in {"positive", "negative", "unknown"}
                        for policy in ("spf", "dmarc")
                    )
                }
                if set(per_asset_policy_results) == expected:
                    details = {
                        "collector": "aegis.runner.run_org",
                        "scope_key": scope_key,
                        "evaluation_mode": "per_asset_policy_resolver_consensus",
                        # This is retained for audit only. Email-policy closure
                        # remains disabled until an exact registry proof contract
                        # and a lifecycle policy exist for each rule identity.
                        "coverage_certified": False,
                        "absence_authority": False,
                        "policy_results": per_asset_policy_results,
                        "reason": (
                            "Per-policy SPF/DMARC resolver evaluations are retained "
                            "for audit; automatic absence authority is not enabled."
                        ),
                    }
                else:
                    details = {
                        **details,
                        "evaluation_mode": "per_asset_policy_resolver_consensus",
                        "reason": (
                            "The email-policy result map is missing SPF/DMARC "
                            "evaluation metadata for one or more scoped assets."
                        ),
                    }
            else:
                details = {
                    **details,
                    "evaluation_mode": "per_asset_policy_resolver_consensus",
                    "reason": (
                        "The exact source scope has no matching per-asset "
                        "email-policy results."
                    ),
                }
        try:
            evaluation_id = record_source_evaluation(
                c,
                run_id=int(run_id),
                source=source_name,
                dataset_key=dataset_key,
                asset_ids=asset_ids,
                status=task_status,
                coverage_complete=coverage_complete,
                absence_authoritative=absence_authoritative,
                details=details,
            )
            recorded.append({
                "id": evaluation_id,
                "source": source_name,
                "scope_key": scope_key,
                "dataset_key": dataset_key,
                "status": task_status,
                "asset_count": len(asset_ids),
                "coverage_complete": coverage_complete,
                "absence_authoritative": absence_authoritative,
            })
        except Exception as exc:
            log.exception(
                "Could not record source evaluation for run %s source %s",
                run_id, source_name,
            )
            errors.append({
                "source": source_name,
                "error": type(exc).__name__,
                "message": str(exc)[:240],
            })
    return {"recorded": recorded, "errors": errors}


def _append_remediation_event(
    c, remediation_id: int, event_type: str, previous_status: str | None,
    new_status: str, *, note: str = "", run_id: int | None = None,
    source_evaluation_ids: list[int] | None = None,
    evidence_ids: list[int] | None = None, details: dict | None = None,
) -> int:
    cursor = c.execute(
        """INSERT INTO remediation_event(
               remediation_id,observed_at,event_type,previous_status,new_status,
               actor,note,run_id,source_evaluation_ids_json,evidence_ids_json,
               details_json
           ) VALUES(?,?,?,?,?,'system',?,?,?,?,?)""",
        (
            int(remediation_id), time.time(), str(event_type),
            previous_status, str(new_status), str(note or "")[:1000],
            int(run_id) if run_id is not None else None,
            json.dumps(sorted({int(v) for v in (source_evaluation_ids or []) if int(v) > 0})),
            json.dumps(sorted({int(v) for v in (evidence_ids or []) if int(v) > 0})),
            json.dumps(details or {}, ensure_ascii=False, sort_keys=True),
        ),
    )
    return int(cursor.lastrowid)


def _finish_remediation_verification(
    c, remediation_id: int | None, run_id: int, run_status: str,
) -> dict | None:
    """Finish one remediation only from source-authoritative evidence in this exact run."""
    if remediation_id is None:
        return None
    row = c.execute(
        """SELECT r.id,r.finding_id,r.org_id,r.status,r.verification_run_id,
                  f.asset_id,f.state finding_state,f.resolution_source_evaluation_id,
                  f.obs_ids,f.resolution_proof
           FROM remediation r
           JOIN finding f ON f.id=r.finding_id
           WHERE r.id=?""",
        (int(remediation_id),),
    ).fetchone()
    if row is None or row["status"] != "verification_pending":
        return None
    if int(row["verification_run_id"] or 0) != int(run_id):
        return None

    # Bind the proof to the exact single-asset passive verification task.
    task = c.execute(
        "SELECT payload FROM task WHERE run_id=? AND kind='scan' ORDER BY id DESC LIMIT 1",
        (int(run_id),),
    ).fetchone()
    try:
        task_payload = json.loads(task["payload"] or "{}") if task else {}
    except (TypeError, ValueError, json.JSONDecodeError):
        task_payload = {}
    task_is_exact = (
        isinstance(task_payload, dict)
        and task_payload.get("mode") == "passive"
        and task_payload.get("remediation_id") == int(remediation_id)
        and task_payload.get("revalidation_finding_id") == int(row["finding_id"])
        and task_payload.get("asset_ids") == [int(row["asset_id"])]
    )

    source_evaluation = None
    evaluation_id = row["resolution_source_evaluation_id"]
    if task_is_exact and row["finding_state"] == "resolved" and evaluation_id is not None:
        source_evaluation = c.execute(
            """SELECT id,source,dataset_key,asset_ids_json,details_json
               FROM source_evaluation
               WHERE id=? AND run_id=? AND org_id=?
                 AND status='done' AND coverage_complete=1
                 AND absence_authoritative=1""",
            (int(evaluation_id), int(run_id), int(row["org_id"])),
        ).fetchone()
        if source_evaluation is not None:
            try:
                evaluated_assets = json.loads(source_evaluation["asset_ids_json"] or "[]")
            except (TypeError, ValueError, json.JSONDecodeError):
                evaluated_assets = []
            if evaluated_assets != [int(row["asset_id"])]:
                source_evaluation = None

    if source_evaluation is not None and run_status == "done":
        new_status = "verified"
        event_type = "verification_verified"
        note = "Finding was resolved by a source-authoritative evaluation recorded in this verification run."
        verified_evaluation_id = int(source_evaluation["id"])
    elif run_status == "done":
        new_status = "failed"
        event_type = "verification_failed"
        note = "The verification run completed but did not produce source-authoritative proof that the finding was resolved."
        verified_evaluation_id = None
    else:
        new_status = "stale"
        event_type = "verification_stale"
        note = f"The verification run ended with status {run_status}; no verified remediation is claimed."
        verified_evaluation_id = None

    try:
        evidence_ids = json.loads(row["obs_ids"] or "[]")
        if not isinstance(evidence_ids, list):
            evidence_ids = []
    except (TypeError, ValueError, json.JSONDecodeError):
        evidence_ids = []
    evidence_ids = [
        int(value) for value in evidence_ids
        if isinstance(value, int) and not isinstance(value, bool) and value > 0
    ]
    details = {
        "run_status": str(run_status),
        "finding_state": str(row["finding_state"]),
        "resolution_source_evaluation_id": verified_evaluation_id,
        "resolution_proof": row["resolution_proof"] if verified_evaluation_id else None,
    }
    c.execute(
        """UPDATE remediation
           SET status=?,updated=?,verified_source_evaluation_id=?,
               verification_note=?
           WHERE id=? AND status='verification_pending'
             AND verification_run_id=?""",
        (
            new_status, time.time(), verified_evaluation_id, note,
            int(remediation_id), int(run_id),
        ),
    )
    _append_remediation_event(
        c, int(remediation_id), event_type, "verification_pending", new_status,
        note=note, run_id=int(run_id),
        source_evaluation_ids=[verified_evaluation_id] if verified_evaluation_id else [],
        evidence_ids=evidence_ids, details=details,
    )
    return {
        "remediation_id": int(remediation_id),
        "finding_id": int(row["finding_id"]),
        "status": new_status,
        "verified_source_evaluation_id": verified_evaluation_id,
    }


def execute_run(run_id: int):
    """Claim and execute one queued scan with a renewable, fenced worker lease."""
    c = _conn()
    payload_row = None
    lease_token = None
    lease_stop = threading.Event()
    lease_lost = threading.Event()
    lease_thread = None
    stats = {"partial": False, "errors": [], "runner": {}, "probe": {}, "findings_new": 0}
    remediation_id = None
    source_asset_scopes: dict[str, list[int]] = {}
    source_asset_results: dict[str, dict[str, dict]] = {}
    try:
        # A conditional run transition plus an exact task lease prevents two
        # API workers (or two processes) from executing the same queued run.
        c.execute("BEGIN IMMEDIATE")
        run = c.execute("SELECT * FROM scan_run WHERE id=?", (run_id,)).fetchone()
        if not run or run["status"] != "queued":
            c.rollback()
            return

        payload_row = db.claim(
            c, run_id=run_id, kind="scan", strict_run_id=True,
            lease_seconds=TASK_LEASE_SECONDS,
        )
        if payload_row is None:
            queued = c.execute(
                """SELECT id,status,run_after FROM task
                   WHERE run_id=? AND kind='scan' ORDER BY id LIMIT 1""",
                (run_id,),
            ).fetchone()
            if queued is not None and queued["status"] == "queued":
                c.rollback()
                return
            c.execute(
                """UPDATE scan_run SET status='failed', stage='failed', error=?,
                   finished=? WHERE id=? AND status='queued'""",
                ("queued run has no claimable scan task", time.time(), run_id),
            )
            c.commit()
            return

        lease_token = str(payload_row["lease_token"])
        payload = json.loads(payload_row.get("payload") or "{}")
        if not isinstance(payload, dict):
            raise ValueError("scan task payload must be a JSON object")
        revalidation_finding_id = payload.get("revalidation_finding_id")
        if (
            isinstance(revalidation_finding_id, int)
            and not isinstance(revalidation_finding_id, bool)
            and revalidation_finding_id > 0
        ):
            stats["revalidation_finding_id"] = int(revalidation_finding_id)
        raw_remediation_id = payload.get("remediation_id")
        if (
            isinstance(raw_remediation_id, int)
            and not isinstance(raw_remediation_id, bool)
            and raw_remediation_id > 0
        ):
            remediation_id = int(raw_remediation_id)
            stats["remediation_id"] = remediation_id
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
            db.finish(c, payload_row["id"], "org missing", lease_token=lease_token)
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
        _worker_context.task_id = int(payload_row["id"])
        _worker_context.lease_token = lease_token
        _worker_context.run_id = int(run_id)
        lease_thread = threading.Thread(
            target=_lease_heartbeat_loop,
            args=(int(payload_row["id"]), int(run_id), lease_token, lease_stop, lease_lost),
            name=f"aegis-lease-{run_id}",
            daemon=True,
        )
        lease_thread.start()

        total = max(1, len(srcs))

        def log(msg):
            _set_stage(c, run_id, msg[:80], message=msg[:240])

        try:
            if _cancelled(run_id):
                raise InterruptedError("cancelled")

            # Passive discovery via the exact source selection.
            if any(s in srcs for s in ("crt.sh", "dns", "email_policy", "local_ip2asn", "local_rir_stats", "local_geoip", "sslbl_cert", "nvd", "gov_advisories", "vuln_intel", "osv_packages", "public_feeds")):
                _task_status(c, run_id, "crt.sh" if "crt.sh" in srcs else srcs[0], "running")
                _set_stage(c, run_id, "passive_discovery", message="passive discovery")
                try:
                    _assert_worker_lease(c, int(payload_row["id"]), lease_token, lease_lost)
                    st = runner.run_org(
                        c,
                        org["name"],
                        limit=limit,
                        brute=brute,
                        wb=False,
                        real_sources=True,
                        enabled_sources=set(srcs),
                        asset_ids=asset_ids,
                        run_id=int(run_id),
                    )
                    _assert_worker_lease(c, int(payload_row["id"]), lease_token, lease_lost)
                    for name, ids in (st.get("source_asset_ids") or {}).items():
                        if not isinstance(ids, (list, tuple, set)):
                            continue
                        source_asset_scopes[str(name)] = sorted(
                            set(source_asset_scopes.get(str(name), []))
                            | {
                                int(value) for value in ids
                                if isinstance(value, int) and not isinstance(value, bool) and value > 0
                            }
                        )
                    for dataset_key, results in (st.get("source_asset_results") or {}).items():
                        if isinstance(results, dict):
                            source_asset_results.setdefault(str(dataset_key), {}).update({
                                str(asset_key): result
                                for asset_key, result in results.items()
                                if str(asset_key).isdecimal() and isinstance(result, dict)
                            })
                    st.pop("source_asset_ids", None)
                    st.pop("source_asset_results", None)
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
                        if source_name in ("http_tls", "nuclei", "naabu", "httpx", "dns_brute", "crawler", "network_scan", "service_probe"):
                            continue
                        if source_name in skipped_sources:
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
                        if source_name not in ("http_tls", "network_scan", "dns_brute", "crawler", "service_probe"):
                            _task_status(c, run_id, source_name, "failed", type(e).__name__)
                _set_stage(c, run_id, "passive_done")

            if _cancelled(run_id):
                raise InterruptedError("cancelled")

            # Active probes run only when explicitly selected by the operator.
            # runner.probe_org re-checks VERIFIED scope for every target.
            active_sources = [name for name in ("http_tls", "network_scan", "dns_brute", "crawler", "service_probe") if name in srcs]
            if mode in ("active", "full") and active_sources:
                for source_name in active_sources:
                    _task_status(c, run_id, source_name, "running")
                _set_stage(c, run_id, "active_probes", message=", ".join(active_sources))
                try:
                    _assert_worker_lease(c, int(payload_row["id"]), lease_token, lease_lost)
                    st = runner.probe_org(
                        c,
                        org["name"],
                        brute=brute,
                        real_sources=True,
                        limit=limit,
                        enabled_sources=set(active_sources),
                        asset_ids=asset_ids,
                        run_id=int(run_id),
                    )
                    _assert_worker_lease(c, int(payload_row["id"]), lease_token, lease_lost)
                    for name, ids in (st.get("source_asset_ids") or {}).items():
                        if not isinstance(ids, (list, tuple, set)):
                            continue
                        source_asset_scopes[str(name)] = sorted(
                            set(source_asset_scopes.get(str(name), []))
                            | {
                                int(value) for value in ids
                                if isinstance(value, int) and not isinstance(value, bool) and value > 0
                            }
                        )
                    st.pop("source_asset_ids", None)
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
                        run_id=int(run_id),
                    )
                    for name, ids in (sslbl_stats.get("source_asset_ids") or {}).items():
                        if isinstance(ids, (list, tuple, set)):
                            source_asset_scopes[str(name)] = sorted(
                                set(source_asset_scopes.get(str(name), []))
                                | {
                                    int(value) for value in ids
                                    if isinstance(value, int) and not isinstance(value, bool) and value > 0
                                }
                            )
                    sslbl_stats.pop("source_asset_ids", None)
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
                "http_tls", "network_scan", "dns_brute", "crawler", "service_probe",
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
            _assert_worker_lease(c, int(payload_row["id"]), lease_token, lease_lost)
            status = "partial" if stats["partial"] else "done"
            c.execute(
                """UPDATE scan_run SET status=?, stage=?, progress_done=?, progress_total=?,
                   stats_json=?, finished=?, message=? WHERE id=?""",
                (
                    status, "complete", total, total, json.dumps(stats), time.time(),
                    "completed with source errors" if stats["partial"] else "ok", run_id,
                ),
            )
            # Absence closure is allowed only when the entire run and exact source
            # evaluation are complete; partial/failed runs remain diagnostic-only.
            evaluation_result = _record_source_evaluations(
                c, int(run_id), source_asset_scopes, source_asset_results
            )
            stats["source_evaluations_recorded"] = evaluation_result["recorded"]
            if evaluation_result["errors"]:
                stats["source_evaluation_errors"] = evaluation_result["errors"]
            lifecycle_results = []
            lifecycle_errors = []
            for evaluation in evaluation_result["recorded"]:
                dataset_key = evaluation.get("dataset_key")
                if dataset_key == "domain_dns_A_rrset":
                    lifecycle_policy = apply_dns_a_lifecycle_policy
                elif dataset_key == "domain_dns_AAAA_rrset":
                    lifecycle_policy = apply_dns_aaaa_lifecycle_policy
                elif dataset_key in {"domain_email_spf", "domain_email_dmarc"}:
                    lifecycle_policy = apply_email_policy_lifecycle_policy
                else:
                    continue
                try:
                    lifecycle_results.append(lifecycle_policy(c, int(evaluation["id"])))
                except Exception as lifecycle_error:
                    log.exception(
                        "Could not apply finding lifecycle for evaluation %s",
                        evaluation.get("id"),
                    )
                    lifecycle_errors.append({
                        "evaluation_id": evaluation.get("id"),
                        "error": type(lifecycle_error).__name__,
                    })
            if lifecycle_results:
                stats["finding_lifecycle_updates"] = lifecycle_results
            if lifecycle_errors:
                stats["finding_lifecycle_errors"] = lifecycle_errors
            remediation_result = _finish_remediation_verification(
                c, remediation_id, int(run_id), status
            )
            if remediation_result:
                stats["remediation_verification"] = remediation_result
            c.execute("UPDATE scan_run SET stats_json=? WHERE id=?", (json.dumps(stats), run_id))
            if not db.finish(c, payload_row["id"], lease_token=lease_token):
                c.rollback()
                return
            c.commit()
        except InterruptedError:
            if not db.lease_is_current(c, int(payload_row["id"]), lease_token):
                c.rollback()
                log.warning("stale_scan_worker_cancel_ignored run_id=%s task_id=%s", run_id, payload_row["id"])
                return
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
            remediation_result = _finish_remediation_verification(
                c, remediation_id, int(run_id), "cancelled"
            )
            if remediation_result:
                stats["remediation_verification"] = remediation_result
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
        except _LeaseLost as e:
            c.rollback()
            log.warning("stale_scan_worker_abandoned run_id=%s task_id=%s reason=%s", run_id, payload_row["id"], e)
            return
        except Exception as e:
            if _is_transient_worker_error(e) and _schedule_worker_retry(
                c, int(payload_row["id"]), int(run_id), lease_token, e
            ):
                return
            if not db.lease_is_current(c, int(payload_row["id"]), lease_token):
                c.rollback()
                log.warning("stale_scan_worker_error_ignored run_id=%s task_id=%s", run_id, payload_row["id"])
                return
            c.execute(
                """UPDATE scan_run SET status='failed', stage='failed', finished=?, error=?, stats_json=? WHERE id=?""",
                (time.time(), f"{type(e).__name__}: {e}", json.dumps({**stats, "trace": traceback.format_exc()[-800:]}), run_id),
            )
            remediation_result = _finish_remediation_verification(
                c, remediation_id, int(run_id), "failed"
            )
            if remediation_result:
                stats["remediation_verification"] = remediation_result
            if not db.finish(c, payload_row["id"], str(e), lease_token=lease_token):
                c.rollback()
                return
            c.commit()
    except _LeaseLost as e:
        c.rollback()
        log.warning("stale_scan_worker_abandoned run_id=%s task_id=%s reason=%s", run_id, payload_row["id"] if payload_row else None, e)
        return
    except Exception as e:
        # Includes malformed persisted payloads and failures during the claim
        # phase; do not leave a run marked queued with a leaked connection.
        if payload_row and lease_token and _is_transient_worker_error(e):
            try:
                if _schedule_worker_retry(c, int(payload_row["id"]), int(run_id), lease_token, e):
                    return
            except Exception:
                c.rollback()
                log.exception("scan_worker_retry_schedule_failed run_id=%s", run_id)
        if payload_row and lease_token and not db.lease_is_current(c, int(payload_row["id"]), lease_token):
            c.rollback()
            log.warning("stale_scan_worker_error_ignored run_id=%s task_id=%s", run_id, payload_row["id"])
            return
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
                if not db.finish(
                    c, payload_row["id"], str(e),
                    lease_token=lease_token,
                ):
                    c.rollback()
                    return
                c.commit()
            else:
                c.commit()
        except Exception:
            c.rollback()
    finally:
        lease_stop.set()
        if lease_thread is not None and lease_thread.is_alive():
            lease_thread.join(timeout=2.0)
        for attr in ("task_id", "lease_token", "run_id"):
            if hasattr(_worker_context, attr):
                delattr(_worker_context, attr)
        c.close()


def start_run_async(run_id: int) -> bool:
    with _lock:
        if not _workers_accepting:
            log.info("scan_worker_dispatch_rejected_shutdown run_id=%s", run_id)
            return False
        t = _threads.get(run_id)
        if t and t.is_alive():
            return False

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
        return True


def kick_queued(c=None):
    """Start due queued runs whose durable scan task is eligible for claim."""
    own = c is None
    if own:
        c = _conn()
    try:
        current = time.time()
        for row in c.execute(
            """SELECT r.id FROM scan_run r
               JOIN task t ON t.run_id=r.id AND t.kind='scan'
               WHERE r.status='queued' AND t.status='queued' AND t.run_after<=?
               ORDER BY r.id""",
            (current,),
        ).fetchall():
            start_run_async(row["id"])
    finally:
        if own:
            c.close()
