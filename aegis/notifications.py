"""Durable, opt-in notification delivery for AEGIS.

Credentials and destinations are read only from the operator's environment.
No network delivery occurs unless a channel is explicitly configured.
"""
from __future__ import annotations

import json
import math
import os
import smtplib
import ssl
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate
from typing import Any

MAX_ATTEMPTS = 8
LEASE_SECONDS = 60.0
BASE_RETRY_SECONDS = 30.0
MAX_RETRY_SECONDS = 24 * 3600.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_https_request(request, timeout: float):
    opener = urllib.request.build_opener(_NoRedirect)
    return opener.open(request, timeout=timeout)


def _recipients(value: str) -> list[str]:
    return sorted({item.strip() for item in value.replace(";", ",").split(",") if item.strip()})


def configured_channels(environ: dict[str, str] | None = None) -> list[str]:
    env = os.environ if environ is None else environ
    channels = []
    if env.get("AEGIS_TELEGRAM_BOT_TOKEN") and env.get("AEGIS_TELEGRAM_CHAT_ID"):
        channels.append("telegram")
    webhook = str(env.get("AEGIS_WEBHOOK_URL") or "").strip()
    try:
        parsed = urllib.parse.urlparse(webhook)
        webhook_valid = (
            parsed.scheme == "https" and parsed.hostname
            and not parsed.username and not parsed.password
        )
    except ValueError:
        webhook_valid = False
    if webhook_valid:
        channels.append("webhook")
    if (
        env.get("AEGIS_SMTP_HOST")
        and env.get("AEGIS_SMTP_FROM")
        and _recipients(env.get("AEGIS_SMTP_TO", ""))
    ):
        channels.append("email")
    return channels


def enqueue_message(
    connection,
    *,
    org_id: int,
    event_type: str,
    dedupe_key: str,
    subject: str,
    message: str,
    created: float | None = None,
) -> int:
    """Insert one idempotent outbox item per configured channel."""
    channels = configured_channels()
    if not channels:
        return 0
    now = time.time() if created is None else float(created)
    payload = json.dumps(
        {"subject": str(subject)[:240], "message": str(message)[:12000]},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    inserted = 0
    for channel in channels:
        cursor = connection.execute(
            """INSERT OR IGNORE INTO notification_outbox(
                   org_id,channel,event_type,dedupe_key,payload_json,status,
                   attempts,run_after,created
               ) VALUES(?,?,?,?,?,'queued',0,?,?)""",
            (int(org_id), channel, str(event_type), str(dedupe_key), payload, now, now),
        )
        inserted += max(0, int(cursor.rowcount))
    return inserted


def enqueue_scan_alert(connection, org_id: int, run_id: int, events: list[dict], new_findings: list[dict]) -> int:
    new_keys = {
        (
            int(item.get("asset_id") or 0),
            str(item.get("kind") or ""),
            tuple(sorted(int(value) for value in (item.get("obs") or []) if str(value).isdigit())),
        )
        for item in new_findings
    }
    alert_events = []
    for event in events:
        key = (
            int(event.get("asset_id") or 0),
            str(event.get("kind") or ""),
            tuple(sorted(int(value) for value in (event.get("obs") or []) if str(value).isdigit())),
        )
        if event.get("kind") == "NEW_ASSET" or key in new_keys:
            alert_events.append(event)
    if not alert_events and not new_findings:
        return 0
    org = connection.execute(
        "SELECT name FROM organization WHERE id=?", (int(org_id),)
    ).fetchone()
    org_name = str(org["name"]) if org else f"organization:{org_id}"
    lines = [
        f"Организация: {org_name}",
        f"Scan run: {int(run_id)}",
        f"Новых findings: {len(new_findings)}",
        f"Изменений: {len(alert_events)}",
    ]
    for event in alert_events[:10]:
        asset = connection.execute(
            "SELECT kind,value FROM asset WHERE id=? AND org_id=?",
            (int(event.get("asset_id") or 0), int(org_id)),
        ).fetchone()
        target = f"{asset['kind']} {asset['value']}" if asset else f"asset:{event.get('asset_id')}"
        severity = str(event.get("severity") or "info").upper()
        description = str(event.get("text") or event.get("kind") or "изменение").replace("\n", " ")
        lines.append(f"- [{severity}] {target}: {description[:400]}")
    if len(alert_events) > 10:
        lines.append(f"- Ещё изменений: {len(alert_events) - 10}")
    return enqueue_message(
        connection,
        org_id=org_id,
        event_type="scan_alert",
        dedupe_key=f"scan:{int(run_id)}:summary",
        subject=f"AEGIS: scan завершён — findings {len(new_findings)}, изменений {len(alert_events)}",
        message="\n".join(lines),
    )


def enqueue_due_digests(connection=None, *, now: float | None = None) -> int:
    """Queue deterministic scheduled digests when AEGIS_DIGEST_INTERVAL_HOURS is enabled."""
    from . import db, digest

    own = connection is None
    c = db.connect() if own else connection
    current = time.time() if now is None else float(now)
    try:
        try:
            interval_hours = float(os.environ.get("AEGIS_DIGEST_INTERVAL_HOURS", "0"))
        except (TypeError, ValueError):
            return 0
        if not math.isfinite(interval_hours) or interval_hours <= 0 or not configured_channels():
            return 0
        if not c.in_transaction:
            c.execute("BEGIN IMMEDIATE")
        interval = max(3600.0, min(interval_hours * 3600.0, 365 * 86400.0))
        queued = 0
        organizations = c.execute("SELECT id,name FROM organization ORDER BY id").fetchall()
        for organization in organizations:
            org_id = int(organization["id"])
            key = f"notifications.digest.next:{org_id}"
            row = c.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
            if row is None:
                c.execute(
                    "INSERT INTO state(key,value) VALUES(?,?)",
                    (key, str(current + interval)),
                )
                continue
            try:
                next_due = float(row["value"])
            except (TypeError, ValueError):
                next_due = current + interval
            if current < next_due:
                continue
            hours = max(1, min(8760, int(interval / 3600.0)))
            report = digest.make(c, org_id, hours=hours, use_llm=False)
            queued += enqueue_message(
                c,
                org_id=org_id,
                event_type="scheduled_digest",
                dedupe_key=f"digest:{org_id}:{int(next_due)}",
                subject=f"AEGIS: периодический дайджест — {organization['name']}",
                message=(
                    f"Организация: {organization['name']}\n"
                    f"Период: последние {hours} ч.\n\n{report}"
                ),
                created=current,
            )
            c.execute(
                "UPDATE state SET value=? WHERE key=?",
                (str(current + interval), key),
            )
        if own:
            c.commit()
        return queued
    except Exception:
        if own:
            c.rollback()
        raise
    finally:
        if own:
            c.close()


def _deliver(channel: str, payload: dict[str, Any], timeout: float = 10.0) -> None:
    subject = str(payload.get("subject") or "AEGIS notification")
    message = str(payload.get("message") or "")
    if channel == "telegram":
        token = os.environ["AEGIS_TELEGRAM_BOT_TOKEN"]
        chat_id = os.environ["AEGIS_TELEGRAM_CHAT_ID"]
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=json.dumps(
                {"chat_id": chat_id, "text": f"{subject}\n\n{message}"[:4096]}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with _open_https_request(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
        if not isinstance(result, dict) or not result.get("ok"):
            raise RuntimeError("Telegram API rejected the message")
        return

    if channel == "webhook":
        url = str(os.environ.get("AEGIS_WEBHOOK_URL") or "").strip()
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("AEGIS_WEBHOOK_URL must be an HTTPS URL without embedded credentials")
        body = json.dumps(
            {"source": "AEGIS", "subject": subject, "message": message},
            ensure_ascii=False,
        ).encode("utf-8")
        request = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/json", "User-Agent": "AEGIS-notifier/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if not 200 <= int(response.status) < 300:
                raise RuntimeError(f"Webhook returned HTTP {response.status}")
        return

    if channel == "email":
        host = os.environ["AEGIS_SMTP_HOST"]
        port = int(os.environ.get("AEGIS_SMTP_PORT", "587"))
        sender = os.environ["AEGIS_SMTP_FROM"]
        recipients = _recipients(os.environ["AEGIS_SMTP_TO"])
        if not recipients:
            raise ValueError("AEGIS_SMTP_TO has no recipients")
        email = EmailMessage()
        email["Subject"] = subject
        email["From"] = sender
        email["To"] = ", ".join(recipients)
        email["Date"] = formatdate(localtime=False)
        email.set_content(message)
        context = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
                user = os.environ.get("AEGIS_SMTP_USER")
                password = os.environ.get("AEGIS_SMTP_PASSWORD")
                if user:
                    smtp.login(user, password or "")
                refused = smtp.send_message(email)
                if refused:
                    raise RuntimeError(f"SMTP refused recipients: {len(refused)}")
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                user = os.environ.get("AEGIS_SMTP_USER")
                password = os.environ.get("AEGIS_SMTP_PASSWORD")
                if user:
                    smtp.login(user, password or "")
                refused = smtp.send_message(email)
                if refused:
                    raise RuntimeError(f"SMTP refused recipients: {len(refused)}")
        return

    raise ValueError(f"Unsupported notification channel: {channel}")


def dispatch_outbox(connection=None, *, limit: int = 10, now: float | None = None) -> dict[str, int]:
    """Claim and deliver due notifications with bounded retries and crash recovery."""
    from . import db

    own = connection is None
    c = db.connect() if own else connection
    current = time.time() if now is None else float(now)
    result = {"sent": 0, "retried": 0, "failed": 0}
    try:
        for _ in range(max(1, min(int(limit), 100))):
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                """SELECT * FROM notification_outbox
                   WHERE (status='queued' AND run_after<=?)
                      OR (status='sending' AND COALESCE(lease_until,0)<=?)
                   ORDER BY created,id LIMIT 1""",
                (current, current),
            ).fetchone()
            if row is None:
                c.commit()
                break
            attempts = int(row["attempts"] or 0) + 1
            c.execute(
                """UPDATE notification_outbox
                   SET status='sending',attempts=?,lease_until=?,last_error=NULL
                   WHERE id=?""",
                (attempts, current + LEASE_SECONDS, row["id"]),
            )
            c.commit()
            try:
                _deliver(str(row["channel"]), json.loads(row["payload_json"] or "{}"))
            except Exception as exc:
                exhausted = attempts >= MAX_ATTEMPTS
                delay = min(MAX_RETRY_SECONDS, BASE_RETRY_SECONDS * (2 ** max(0, attempts - 1)))
                c.execute(
                    """UPDATE notification_outbox SET status=?,run_after=?,lease_until=NULL,last_error=?
                       WHERE id=? AND status='sending'""",
                    (
                        "failed" if exhausted else "queued",
                        current + delay,
                        f"{type(exc).__name__}: {exc}"[:500],
                        row["id"],
                    ),
                )
                c.commit()
                result["failed" if exhausted else "retried"] += 1
            else:
                c.execute(
                    """UPDATE notification_outbox SET status='sent',sent_at=?,lease_until=NULL,last_error=NULL
                       WHERE id=? AND status='sending'""",
                    (current, row["id"]),
                )
                c.commit()
                result["sent"] += 1
        return result
    except Exception:
        c.rollback()
        raise
    finally:
        if own:
            c.close()
