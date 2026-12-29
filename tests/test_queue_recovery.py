"""Crash-recovery invariants for durable scan runs."""

import time

from aegis import db, jobs


def test_boot_interrupts_running_work_but_preserves_queued_runs():
    conn = db.connect(":memory:")
    try:
        org_id = conn.execute(
            "INSERT INTO organization(name,created) VALUES(?,?)",
            ("Queue recovery", time.time()),
        ).lastrowid
        running_id = jobs.create_run(conn, org_id, mode="passive")
        queued_id = jobs.create_run(conn, org_id, mode="passive")
        conn.execute(
            "UPDATE scan_run SET status='running',stage='collecting' WHERE id=?",
            (running_id,),
        )
        conn.execute(
            "UPDATE scan_task SET status='running' WHERE run_id=?",
            (running_id,),
        )
        conn.execute(
            "UPDATE task SET status='running' WHERE run_id=?",
            (running_id,),
        )
        conn.commit()

        jobs.mark_stale_on_boot(conn)

        interrupted = conn.execute(
            "SELECT status,stage,error,finished FROM scan_run WHERE id=?",
            (running_id,),
        ).fetchone()
        assert interrupted["status"] == "interrupted"
        assert interrupted["stage"] == "interrupted"
        assert interrupted["error"] == "process restarted"
        assert interrupted["finished"] is not None

        assert conn.execute(
            "SELECT status FROM scan_task WHERE run_id=? AND status='running'",
            (running_id,),
        ).fetchone() is None
        assert conn.execute(
            "SELECT status FROM task WHERE run_id=?", (running_id,)
        ).fetchone()["status"] == "failed"

        queued = conn.execute(
            "SELECT status,stage FROM scan_run WHERE id=?", (queued_id,)
        ).fetchone()
        assert queued["status"] == "queued"
        assert queued["stage"] == "queued"
        assert conn.execute(
            "SELECT status FROM task WHERE run_id=?", (queued_id,)
        ).fetchone()["status"] == "queued"
    finally:
        conn.close()
