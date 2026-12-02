"""Фоновые сканы: статусы, стадии, отмена, устойчивость к перезапуску."""
from __future__ import annotations
import json, threading, time, traceback
from . import db, runner, diff, sources

_lock = threading.Lock()
_threads: dict[int, threading.Thread] = {}
_cancel: dict[int, bool] = {}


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


def create_run(c, org_id, mode="passive", source_names=None, limit=300, brute=False, wayback=True, hours=48):
    if mode not in ("passive", "active", "full"):
        raise ValueError("mode must be passive|active|full")
    if brute and mode not in ("active", "full"):
        raise ValueError("brute force requires active or full mode")
    srcs = list(_default_sources(mode) if source_names is None else dict.fromkeys(str(name).strip().lower() for name in source_names if str(name).strip()))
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
        "wayback": wayback,
        "hours": hours,
    }
    db.enqueue(c, "scan", payload, run_id=run_id)
    return run_id


def _default_sources(mode):
    base = ["crt.sh", "dns", "wayback", "common_crawl", "doh", "email_policy", "rdap", "ripestat", "internetdb", "ipinfo", "team_cymru", "sslbl_cert", "nvd", "gov_advisories", "vuln_intel", "osv_packages", "public_feeds"]
    if mode in ("active", "full"):
        base += ["http_tls", "network_scan"]
    return base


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
        wayback = bool(payload.get("wayback", True))
        hours = float(payload.get("hours", 48))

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
            if any(s in srcs for s in ("crt.sh", "dns", "wayback", "common_crawl", "doh", "email_policy", "rdap", "ripestat", "internetdb", "ipinfo", "team_cymru", "sslbl_cert", "subfinder", "assetfinder", "amass", "nvd", "whois", "gov_advisories", "vuln_intel", "osv_packages", "public_feeds", "gau", "waybackurls")):
                _task_status(c, run_id, "crt.sh" if "crt.sh" in srcs else srcs[0], "running")
                _set_stage(c, run_id, "passive_discovery", message="passive discovery")
                try:
                    if "subfinder" in srcs:
                        try:
                            from .tentacles import pd_tools
                            n = pd_tools.enrich_subfinder(c, run["org_id"], org["name"])
                            stats["subfinder"] = n
                            _task_status(c, run_id, "subfinder", "done", f"hosts+={n}")
                        except Exception as e:
                            stats["partial"] = True
                            stats["errors"].append(f"subfinder:{type(e).__name__}")
                            _task_status(c, run_id, "subfinder", "failed", type(e).__name__)

                    if "assetfinder" in srcs:
                        try:
                            from .tentacles import pd_tools
                            result = pd_tools.enrich_assetfinder(c, run["org_id"], limit=limit)
                            stats["assetfinder"] = result.get("assets_new", 0)
                            assetfinder_errors = result.get("source_errors", [])
                            if assetfinder_errors:
                                stats["partial"] = True
                                stats["errors"].extend(
                                    f"assetfinder:{item.get('error')}"
                                    for item in assetfinder_errors
                                )
                                _task_status(c, run_id, "assetfinder", "partial", f"errors={len(assetfinder_errors)}")
                            else:
                                _task_status(c, run_id, "assetfinder", "done", f"hosts+={stats['assetfinder']}")
                        except FileNotFoundError:
                            _task_status(c, run_id, "assetfinder", "skipped", "assetfinder binary is not installed")
                        except Exception as e:
                            stats["partial"] = True
                            stats["errors"].append(f"assetfinder:{type(e).__name__}")
                            _task_status(c, run_id, "assetfinder", "failed", type(e).__name__)

                    for archive_source in ("gau", "waybackurls"):
                        if archive_source not in srcs:
                            continue
                        try:
                            from .tentacles import pd_tools
                            result = pd_tools.enrich_archive_urls(
                                c, run["org_id"], archive_source, limit=limit
                            )
                            stats[archive_source] = result.get("urls_seen", 0)
                            archive_errors = result.get("source_errors", [])
                            if archive_errors:
                                stats["partial"] = True
                                stats["errors"].extend(
                                    f"{archive_source}:{item.get('error')}"
                                    for item in archive_errors
                                )
                                _task_status(c, run_id, archive_source, "partial", f"errors={len(archive_errors)}")
                            else:
                                _task_status(c, run_id, archive_source, "done", f"urls+={stats[archive_source]}")
                        except FileNotFoundError:
                            _task_status(c, run_id, archive_source, "skipped", f"{archive_source} binary is not installed")
                        except Exception as e:
                            stats["partial"] = True
                            stats["errors"].append(f"{archive_source}:{type(e).__name__}")
                            _task_status(c, run_id, archive_source, "failed", type(e).__name__)

                    if "amass" in srcs:
                        try:
                            from .tentacles import pd_tools
                            result = pd_tools.enrich_amass(c, run["org_id"], org["name"], limit=limit)
                            stats["amass"] = result.get("assets_new", 0)
                            amass_errors = result.get("source_errors", [])
                            if amass_errors:
                                stats["partial"] = True
                                stats["errors"].extend(
                                    f"amass:{item.get('error')}"
                                    for item in amass_errors
                                )
                                _task_status(c, run_id, "amass", "partial", f"errors={len(amass_errors)}")
                            else:
                                _task_status(c, run_id, "amass", "done", f"hosts+={stats['amass']}")
                        except Exception as e:
                            stats["partial"] = True
                            stats["errors"].append(f"amass:{type(e).__name__}")
                            _task_status(c, run_id, "amass", "failed", type(e).__name__)

                    st = runner.run_org(
                        c,
                        org["name"],
                        limit=limit,
                        brute=brute,
                        wb=wayback and "wayback" in srcs,
                        real_sources=True,
                        enabled_sources=set(srcs),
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
                        if source_name in ("http_tls", "nuclei", "naabu", "httpx", "subfinder", "assetfinder", "amass", "gau", "waybackurls", "dns_brute", "crawler", "network_scan"):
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
                        if source_name not in ("http_tls", "network_scan", "dns_brute", "crawler"):
                            _task_status(c, run_id, source_name, "failed", type(e).__name__)
                _set_stage(c, run_id, "passive_done")

            if _cancelled(run_id):
                raise InterruptedError("cancelled")

            # Active probes run only when explicitly selected by the operator;
            # scope/ownership labels are not consulted by this execution path.
            active_sources = [name for name in ("http_tls", "network_scan", "dns_brute", "crawler") if name in srcs]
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
                "crt.sh", "dns", "wayback", "common_crawl", "doh", "email_policy", "rdap",
                "ripestat", "internetdb", "ipinfo", "team_cymru", "sslbl_cert", "subfinder", "assetfinder", "amass", "nvd", "whois", "gov_advisories", "vuln_intel", "osv_packages", "public_feeds", "http_tls",
                "network_scan", "dns_brute", "crawler", "gau", "waybackurls",
            }
            for source_name in srcs:
                if source_name not in integrated:
                    _task_status(c, run_id, source_name, "skipped", "adapter not integrated in scan orchestration")

            _set_stage(c, run_id, "diff_risk", message="computing changes & findings")
            events = diff.compute(c, run["org_id"], time.time() - hours * 3600)
            new = diff.save(c, events)
            stats["findings_new"] = len(new)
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
