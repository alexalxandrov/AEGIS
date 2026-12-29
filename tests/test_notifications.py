from __future__ import annotations

import json
from unittest.mock import patch

from aegis import db, notifications


def _connection():
    connection = db.connect(":memory:")
    connection.execute(
        "INSERT INTO organization(id,name,created) VALUES(1,'Notification test',1)"
    )
    connection.commit()
    return connection


def _telegram_env():
    return {
        "AEGIS_TELEGRAM_BOT_TOKEN": "test-token",
        "AEGIS_TELEGRAM_CHAT_ID": "test-chat",
    }


def test_scan_alert_outbox_is_opt_in_and_idempotent_per_channel():
    connection = _connection()
    try:
        asset_id, _ = db.insert_asset(
            connection, 1, "domain", "notify.example", "CANDIDATE"
        )
        connection.commit()
        event = {
            "asset_id": asset_id,
            "severity": "high",
            "kind": "dns_A",
            "text": "Изменился DNS A",
            "obs": [11],
        }
        finding = {
            "asset_id": asset_id,
            "kind": "dns_A",
            "obs": [11],
        }
        with patch.dict("os.environ", _telegram_env(), clear=True):
            first = notifications.enqueue_scan_alert(
                connection, 1, 42, [event], [finding]
            )
            second = notifications.enqueue_scan_alert(
                connection, 1, 42, [event], [finding]
            )
        assert first == 1
        assert second == 0
        row = connection.execute(
            "SELECT channel,event_type,dedupe_key,payload_json,status FROM notification_outbox"
        ).fetchone()
        payload = json.loads(row["payload_json"])
        assert row["channel"] == "telegram"
        assert row["event_type"] == "scan_alert"
        assert row["dedupe_key"] == "scan:42:summary"
        assert row["status"] == "queued"
        assert "notify.example" in payload["message"]
    finally:
        connection.close()


def test_outbox_delivery_success_and_retry_backoff():
    connection = _connection()
    try:
        with patch.dict("os.environ", _telegram_env(), clear=True):
            notifications.enqueue_message(
                connection,
                org_id=1,
                event_type="test",
                dedupe_key="retry-1",
                subject="Test",
                message="Body",
                created=1000,
            )
        connection.commit()

        with patch("aegis.notifications._deliver") as deliver:
            sent = notifications.dispatch_outbox(connection, now=1001)
        assert sent == {"sent": 1, "retried": 0, "failed": 0}
        deliver.assert_called_once()
        row = connection.execute(
            "SELECT status,attempts,sent_at FROM notification_outbox"
        ).fetchone()
        assert row["status"] == "sent"
        assert row["attempts"] == 1
        assert row["sent_at"] == 1001

        with patch.dict("os.environ", _telegram_env(), clear=True):
            notifications.enqueue_message(
                connection,
                org_id=1,
                event_type="test",
                dedupe_key="retry-2",
                subject="Test",
                message="Body",
                created=2000,
            )
        connection.commit()
        with patch(
            "aegis.notifications._deliver",
            side_effect=RuntimeError("temporary transport failure"),
        ):
            failed = notifications.dispatch_outbox(connection, now=2001)
        assert failed == {"sent": 0, "retried": 1, "failed": 0}
        retry = connection.execute(
            "SELECT status,attempts,run_after,last_error FROM notification_outbox WHERE dedupe_key='retry-2'"
        ).fetchone()
        assert retry["status"] == "queued"
        assert retry["attempts"] == 1
        assert retry["run_after"] == 2031
        assert "temporary transport failure" in retry["last_error"]
        with patch("aegis.notifications._deliver") as deliver:
            not_due = notifications.dispatch_outbox(connection, now=2030)
        assert not_due == {"sent": 0, "retried": 0, "failed": 0}
        deliver.assert_not_called()
        with patch("aegis.notifications._deliver") as deliver:
            due = notifications.dispatch_outbox(connection, now=2031)
        assert due == {"sent": 1, "retried": 0, "failed": 0}
        deliver.assert_called_once()
    finally:
        connection.close()


def test_scheduled_digest_is_disabled_by_default_and_uses_deterministic_facts():
    connection = _connection()
    try:
        with patch.dict("os.environ", {}, clear=True):
            assert notifications.enqueue_due_digests(connection, now=1000) == 0
            assert connection.execute(
                "SELECT COUNT(*) FROM notification_outbox"
            ).fetchone()[0] == 0

        env = {
            **_telegram_env(),
            "AEGIS_DIGEST_INTERVAL_HOURS": "1",
        }
        with patch.dict("os.environ", env, clear=True):
            # First scheduler tick establishes the due time; it does not send immediately.
            assert notifications.enqueue_due_digests(connection, now=1000) == 0
            connection.commit()
            with patch("aegis.digest.make", return_value="# Daily digest\nNo new events.") as make:
                queued = notifications.enqueue_due_digests(connection, now=4600)
        assert queued == 1
        make.assert_called_once()
        row = connection.execute(
            "SELECT event_type,dedupe_key,payload_json FROM notification_outbox"
        ).fetchone()
        assert row["event_type"] == "scheduled_digest"
        assert row["dedupe_key"] == "digest:1:4600"
        assert "Daily digest" in json.loads(row["payload_json"])["message"]
        next_due = connection.execute(
            "SELECT value FROM state WHERE key='notifications.digest.next:1'"
        ).fetchone()
        assert float(next_due["value"]) == 8200
    finally:
        connection.close()


def test_webhook_channel_requires_https_and_email_requires_destination():
    assert "webhook" not in notifications.configured_channels({
        "AEGIS_WEBHOOK_URL": "http://hooks.example.test/notify"
    })
    assert "webhook" not in notifications.configured_channels({
        "AEGIS_WEBHOOK_URL": "https://user:password@hooks.example.test/notify"
    })
    assert "webhook" not in notifications.configured_channels({
        "AEGIS_WEBHOOK_URL": "https://["
    })
    assert "webhook" in notifications.configured_channels({
        "AEGIS_WEBHOOK_URL": "https://hooks.example.test/notify"
    })
    assert "email" not in notifications.configured_channels({
        "AEGIS_SMTP_HOST": "mail.example.test",
        "AEGIS_SMTP_FROM": "aegis@example.test",
        "AEGIS_SMTP_TO": "",
    })
    assert "email" in notifications.configured_channels({
        "AEGIS_SMTP_HOST": "mail.example.test",
        "AEGIS_SMTP_FROM": "aegis@example.test",
        "AEGIS_SMTP_TO": "ops@example.test",
    })


def test_outbox_recovers_expired_delivery_lease():
    connection = _connection()
    try:
        with patch.dict("os.environ", _telegram_env(), clear=True):
            notifications.enqueue_message(
                connection,
                org_id=1,
                event_type="test",
                dedupe_key="expired-lease",
                subject="Test",
                message="Body",
                created=1000,
            )
        connection.execute(
            """UPDATE notification_outbox
               SET status='sending',attempts=1,lease_until=1050
               WHERE dedupe_key='expired-lease'"""
        )
        connection.commit()
        with patch("aegis.notifications._deliver") as deliver:
            result = notifications.dispatch_outbox(connection, now=1051)
        assert result == {"sent": 1, "retried": 0, "failed": 0}
        deliver.assert_called_once()
        row = connection.execute(
            "SELECT status,attempts FROM notification_outbox WHERE dedupe_key='expired-lease'"
        ).fetchone()
        assert row["status"] == "sent"
        assert row["attempts"] == 2
    finally:
        connection.close()


def test_repeated_static_event_does_not_enqueue_an_alert_without_a_new_finding():
    connection = _connection()
    try:
        asset_id, _ = db.insert_asset(
            connection, 1, "domain", "static.example", "CANDIDATE"
        )
        connection.commit()
        event = {
            "asset_id": asset_id,
            "severity": "medium",
            "kind": "NO_DMARC",
            "text": "static.example: нет DMARC",
            "obs": [19],
        }
        with patch.dict("os.environ", _telegram_env(), clear=True):
            queued = notifications.enqueue_scan_alert(
                connection, 1, 43, [event], []
            )
        assert queued == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM notification_outbox"
        ).fetchone()[0] == 0
    finally:
        connection.close()
