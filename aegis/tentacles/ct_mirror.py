"""Incremental Certificate Transparency log mirror.

CT logs expose a public RFC6962 get-sth/get-entries interface. This module
maintains durable cursors and a local DNS/IP SAN index. It respects the log
operator's dynamic response truncation and rate limits: the cursor advances
only by the number of entries actually returned, and 429/503 responses trigger
Retry-After/exponential backoff.
"""
from __future__ import annotations

import base64
from email.utils import parsedate_to_datetime
import hashlib
import ipaddress
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import requests

from .. import config

LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
DEFAULT_BATCH_SIZE = 128
DEFAULT_ENTRIES_PER_RUN = 10_000
DEFAULT_DELAY_SECONDS = 1.0
MAX_HTTP_BODY = 32 * 1024 * 1024


def database_path(path=None) -> Path:
    return Path(path or (Path(config.DATA_DIR).expanduser() / "ct_mirror.sqlite3"))


def _connect(path=None):
    target = database_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=60)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=60000")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS ct_mirror_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ct_log_state (
            log_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            operator TEXT NOT NULL,
            description TEXT NOT NULL,
            url TEXT NOT NULL,
            state TEXT NOT NULL,
            tree_size INTEGER NOT NULL DEFAULT 0,
            next_index INTEGER NOT NULL DEFAULT 0,
            selected INTEGER NOT NULL DEFAULT 0,
            retry_after REAL NOT NULL DEFAULT 0,
            last_error TEXT,
            last_sync REAL
        );
        CREATE INDEX IF NOT EXISTS idx_ct_log_name ON ct_log_state(name);
        CREATE TABLE IF NOT EXISTS ct_certificate (
            log_id TEXT NOT NULL,
            leaf_index INTEGER NOT NULL,
            timestamp_ms INTEGER NOT NULL,
            entry_type INTEGER NOT NULL,
            entry_sha256 TEXT NOT NULL,
            subject_cn TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(log_id,leaf_index)
        );
        CREATE TABLE IF NOT EXISTS ct_name (
            log_id TEXT NOT NULL,
            leaf_index INTEGER NOT NULL,
            name TEXT NOT NULL,
            name_kind TEXT NOT NULL,
            timestamp_ms INTEGER NOT NULL,
            entry_sha256 TEXT NOT NULL,
            PRIMARY KEY(log_id,leaf_index,name)
        );
        CREATE INDEX IF NOT EXISTS idx_ct_name_name ON ct_name(name);
        CREATE INDEX IF NOT EXISTS idx_ct_name_time ON ct_name(timestamp_ms);
    """)
    # Migration for development databases created before entry_sha256 was
    # named generically for both X.509 and precertificate CT leaves.
    for table in ("ct_certificate", "ct_name"):
        columns = {
            row["name"] for row in conn.execute(f"PRAGMA table_info({table})")
        }
        if "cert_sha256" in columns and "entry_sha256" not in columns:
            conn.execute(
                f"ALTER TABLE {table} RENAME COLUMN cert_sha256 TO entry_sha256"
            )
    conn.commit()
    return conn


def status(path=None) -> dict[str, Any]:
    conn = _connect(path)
    try:
        logs = conn.execute(
            """SELECT COUNT(*) total,
                      SUM(CASE WHEN selected=1 THEN 1 ELSE 0 END) selected,
                      SUM(CASE WHEN selected=1 AND next_index>=tree_size THEN 1 ELSE 0 END) caught_up,
                      SUM(tree_size) tree_size,
                      SUM(next_index) next_index
               FROM ct_log_state"""
        ).fetchone()
        certs = int(conn.execute("SELECT COUNT(*) FROM ct_certificate").fetchone()[0])
        names = int(conn.execute("SELECT COUNT(*) FROM ct_name").fetchone()[0])
        meta = {
            row["key"]: {"value": row["value"], "updated_at": row["updated_at"]}
            for row in conn.execute("SELECT key,value,updated_at FROM ct_mirror_meta")
        }
        selected = int(logs["selected"] or 0)
        caught_up = int(logs["caught_up"] or 0)
        return {
            "database": str(database_path(path)),
            "logs_known": int(logs["total"] or 0),
            "logs_selected": selected,
            "logs_caught_up": caught_up,
            "tree_size_selected": int(logs["tree_size"] or 0),
            "entries_indexed": int(logs["next_index"] or 0),
            "certificates": certs,
            "names": names,
            "ready": selected > 0,
            "complete_to_reported_tree_size": selected > 0 and selected == caught_up,
            "metadata": meta,
        }
    finally:
        conn.close()


def _request_json(url: str, *, params=None, timeout: float = 30.0, retries: int = 5):
    headers = {
        "User-Agent": getattr(config, "USER_AGENT", "AEGIS-local-recon/1.0"),
        "Accept": "application/json",
    }
    last_error = None
    for attempt in range(max(1, min(int(retries), 8))):
        response = None
        try:
            response = requests.get(
                url, params=params, timeout=(10, max(5.0, min(float(timeout), 180.0))),
                headers=headers,
            )
            if response.status_code in {429, 503, 502, 504}:
                retry_header = response.headers.get("Retry-After", "")
                try:
                    delay = max(1.0, float(retry_header))
                except (TypeError, ValueError):
                    try:
                        retry_at = parsedate_to_datetime(retry_header)
                        delay = max(1.0, retry_at.timestamp() - time.time())
                    except (TypeError, ValueError, OverflowError):
                        delay = min(300.0, 2.0 ** attempt * 5.0)
                last_error = RuntimeError(
                    f"CT_RATE_LIMIT HTTP {response.status_code} retry_after={int(delay)}s"
                )
                response.close()
                response = None
                if attempt + 1 >= retries or delay > 300:
                    break
                time.sleep(delay)
                continue
            response.raise_for_status()
            body = response.content
            if len(body) > MAX_HTTP_BODY:
                raise ValueError(f"CT response exceeds {MAX_HTTP_BODY} bytes")
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("CT endpoint returned a non-object JSON response")
            return payload
        except Exception as exc:
            last_error = exc
            if attempt + 1 >= retries:
                break
            time.sleep(min(120.0, 2.0 ** attempt))
        finally:
            if response is not None:
                response.close()
    raise last_error or RuntimeError("CT request failed")


def refresh_log_list(*, path=None, force=False, timeout: float = 30.0) -> dict[str, Any]:
    """Refresh the official CT log list and upsert currently usable/readonly logs."""
    conn = _connect(path)
    try:
        cached = conn.execute(
            "SELECT value FROM ct_mirror_meta WHERE key='log_list_timestamp'"
        ).fetchone()
        cached_at = conn.execute(
            "SELECT updated_at FROM ct_mirror_meta WHERE key='log_list_timestamp'"
        ).fetchone()
        if (
            not force and cached and cached_at
            and time.time() - float(cached_at["updated_at"]) < 24 * 3600
        ):
            return {
                "status": "cached", "timestamp": cached["value"],
                "logs": int(conn.execute("SELECT COUNT(*) FROM ct_log_state").fetchone()[0]),
            }
    finally:
        conn.close()

    payload = _request_json(LOG_LIST_URL, timeout=timeout)
    stamp = str(payload.get("log_list_timestamp") or "")
    operators = payload.get("operators") or []
    rows = []
    for operator in operators:
        if not isinstance(operator, dict):
            continue
        operator_name = str(operator.get("name") or "unknown")
        for log in operator.get("logs") or []:
            if not isinstance(log, dict):
                continue
            log_state = log.get("state") or {}
            if "usable" in log_state:
                state = "usable"
            elif "readonly" in log_state:
                state = "readonly"
            else:
                continue
            log_id = str(log.get("log_id") or "").strip()
            url = str(log.get("url") or "").strip()
            name = str(log.get("name") or log.get("description") or "").strip()
            if not log_id or not url.startswith("https://") or not name:
                continue
            rows.append((
                log_id, name, operator_name,
                str(log.get("description") or name)[:500],
                url.rstrip("/") + "/", state,
            ))

    conn = _connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        for row in rows:
            conn.execute(
                """INSERT INTO ct_log_state(
                       log_id,name,operator,description,url,state
                   ) VALUES(?,?,?,?,?,?)
                   ON CONFLICT(log_id) DO UPDATE SET
                     name=excluded.name,operator=excluded.operator,
                     description=excluded.description,url=excluded.url,
                     state=excluded.state""",
                row,
            )
        now = time.time()
        for key, value in (
            ("log_list_timestamp", stamp),
            ("log_list_count", str(len(rows))),
            ("log_list_url", LOG_LIST_URL),
        ):
            conn.execute(
                """INSERT INTO ct_mirror_meta(key,value,updated_at) VALUES(?,?,?)
                   ON CONFLICT(key) DO UPDATE SET
                     value=excluded.value,updated_at=excluded.updated_at""",
                (key, value, now),
            )
        conn.commit()
        return {"status": "updated", "timestamp": stamp, "logs": len(rows)}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def list_logs(*, path=None, selected_only=False) -> list[dict[str, Any]]:
    conn = _connect(path)
    try:
        query = "SELECT * FROM ct_log_state"
        if selected_only:
            query += " WHERE selected=1"
        query += " ORDER BY operator,name"
        return [dict(row) for row in conn.execute(query).fetchall()]
    finally:
        conn.close()


def _read_tlv(data: bytes, offset: int):
    if offset >= len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("DER value exceeds input")
    return tag, offset, end, end


def _children(data: bytes) -> list[tuple[int, int, int]]:
    result = []
    offset = 0
    while offset < len(data):
        tag, start, end, next_offset = _read_tlv(data, offset)
        result.append((tag, start, end))
        offset = next_offset
    return result


def _text_value(tag: int, raw: bytes) -> str:
    encodings = {
        0x0C: "utf-8", 0x13: "ascii", 0x14: "latin-1",
        0x16: "ascii", 0x1E: "utf-16-be",
    }
    try:
        return raw.decode(encodings.get(tag, "utf-8"), errors="replace").strip()
    except Exception:
        return ""


def _extract_names_from_tbs(tbs: bytes) -> tuple[str, list[tuple[str, str]]]:
    root_tag, root_start, root_end, _ = _read_tlv(tbs, 0)
    if root_tag != 0x30:
        raise ValueError("TBSCertificate is not an ASN.1 SEQUENCE")
    fields = _children(tbs[root_start:root_end])
    if not fields:
        return "", []
    offset = 1 if fields[0][0] == 0xA0 else 0
    subject_cn = ""
    if len(fields) > offset + 4:
        subject_tag, subject_start, subject_end = fields[offset + 4]
        if subject_tag == 0x30:
            subject = tbs[root_start:root_end][subject_start:subject_end]
            for set_tag, set_start, set_end in _children(subject):
                if set_tag != 0x31:
                    continue
                rdn = subject[set_start:set_end]
                for seq_tag, seq_start, seq_end in _children(rdn):
                    if seq_tag != 0x30:
                        continue
                    pair = rdn[seq_start:seq_end]
                    parts = _children(pair)
                    if len(parts) >= 2 and pair[parts[0][1]:parts[0][2]] == b"\x55\x04\x03":
                        subject_cn = _text_value(
                            parts[1][0], pair[parts[1][1]:parts[1][2]]
                        )[:500]
                        if subject_cn:
                            break

    names: set[tuple[str, str]] = set()
    tbs_content = tbs[root_start:root_end]
    for tag, start, end in fields:
        if tag != 0xA3:
            continue
        explicit = tbs_content[start:end]
        try:
            seq_tag, seq_start, seq_end, _ = _read_tlv(explicit, 0)
            if seq_tag != 0x30:
                continue
            extensions = explicit[seq_start:seq_end]
            for ext_tag, ext_start, ext_end in _children(extensions):
                if ext_tag != 0x30:
                    continue
                ext = extensions[ext_start:ext_end]
                parts = _children(ext)
                if len(parts) < 2:
                    continue
                oid = ext[parts[0][1]:parts[0][2]]
                if oid != b"\x55\x1d\x11":
                    continue
                octet = next((part for part in parts[1:] if part[0] == 0x04), None)
                if octet is None:
                    continue
                san = ext[octet[1]:octet[2]]
                san_tag, san_start, san_end, _ = _read_tlv(san, 0)
                if san_tag != 0x30:
                    continue
                general_names = san[san_start:san_end]
                for name_tag, name_start, name_end in _children(general_names):
                    raw = general_names[name_start:name_end]
                    if name_tag == 0x82:
                        value = raw.decode("ascii", errors="ignore").strip().lower().rstrip(".")
                        value = value.lstrip("*.")
                        try:
                            value = value.encode("idna").decode("ascii")
                        except UnicodeError:
                            continue
                        if _valid_domain(value):
                            names.add(("domain", value))
                    elif name_tag == 0x87:
                        try:
                            names.add(("ip", str(ipaddress.ip_address(raw))))
                        except ValueError:
                            pass
        except (ValueError, IndexError):
            continue
    if subject_cn:
        candidate = subject_cn.strip().lower().rstrip(".").lstrip("*.")
        try:
            candidate = candidate.encode("idna").decode("ascii")
        except UnicodeError:
            candidate = ""
        if _valid_domain(candidate):
            names.add(("domain", candidate))
    return subject_cn, sorted(names)


def _valid_domain(value: str) -> bool:
    if not value or len(value) > 253 or "." not in value:
        return False
    if value.startswith(".") or value.endswith(".") or ".." in value:
        return False
    labels = value.split(".")
    return all(
        label and len(label) <= 63 and label[0].isalnum() and label[-1].isalnum()
        and all(ch.isalnum() or ch == "-" for ch in label)
        for label in labels
    )


def parse_leaf_input(value: str) -> dict[str, Any] | None:
    """Extract timestamp, certificate/precertificate TBS and entry type."""
    try:
        leaf = base64.b64decode(value, validate=True)
        if len(leaf) < 16 or leaf[0] != 0 or leaf[1] != 0:
            return None
        timestamp = int.from_bytes(leaf[2:10], "big")
        entry_type = int.from_bytes(leaf[10:12], "big")
        offset = 12
        if entry_type == 0:
            if offset + 3 > len(leaf):
                return None
            size = int.from_bytes(leaf[offset:offset + 3], "big")
            offset += 3
            if size <= 0 or offset + size > len(leaf):
                return None
            cert_der = leaf[offset:offset + size]
            outer_tag, outer_start, outer_end, _ = _read_tlv(cert_der, 0)
            if outer_tag != 0x30:
                return None
            outer = cert_der[outer_start:outer_end]
            fields = _children(outer)
            if not fields or fields[0][0] != 0x30:
                return None
            tbs = outer[:fields[0][2]]
            digest_input = cert_der
        elif entry_type == 1:
            if offset + 35 > len(leaf):
                return None
            offset += 32  # issuer_key_hash
            size = int.from_bytes(leaf[offset:offset + 3], "big")
            offset += 3
            if size <= 0 or offset + size > len(leaf):
                return None
            tbs = leaf[offset:offset + size]
            digest_input = tbs
        else:
            return None
        subject_cn, names = _extract_names_from_tbs(tbs)
        return {
            "timestamp_ms": timestamp,
            "entry_type": entry_type,
            "entry_sha256": hashlib.sha256(digest_input).hexdigest(),
            "subject_cn": subject_cn,
            "names": names,
        }
    except Exception:
        return None


def sync_log(
    name: str,
    *,
    path=None,
    max_entries_per_run: int | None = DEFAULT_ENTRIES_PER_RUN,
    batch_size: int = DEFAULT_BATCH_SIZE,
    delay_seconds: float = DEFAULT_DELAY_SECONDS,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Incrementally index one log and resume from the exact last returned leaf.

    max_entries_per_run only limits one invocation; all historical entries are
    retained and later runs continue from the durable cursor.
    """
    if max_entries_per_run is not None and max_entries_per_run < 0:
        raise ValueError("max_entries_per_run cannot be negative; use 0 for all backlog")
    batch_size = max(1, min(int(batch_size), 512))
    delay_seconds = max(1.0, float(delay_seconds))
    conn = _connect(path)
    try:
        log = conn.execute(
            "SELECT * FROM ct_log_state WHERE name=?", (str(name),)
        ).fetchone()
        if log is None:
            raise KeyError(f"unknown CT log {name!r}; refresh/list the official log list first")
        retry_after = float(log["retry_after"] or 0)
        if retry_after > time.time():
            raise RuntimeError(
                f"CT log backoff active for {name}; retry in {int(retry_after-time.time())}s"
            )
        log_id = log["log_id"]
        base_url = log["url"].rstrip("/") + "/"
        old_cursor = int(log["next_index"])
    finally:
        conn.close()

    try:
        sth = _request_json(urljoin(base_url, "ct/v1/get-sth"), timeout=timeout)
    except Exception as exc:
        failure = _connect(path)
        try:
            retry_match = re.search(r"retry_after=(\d+)", str(exc))
            retry_seconds = int(retry_match.group(1)) if retry_match else (300 if "429" in str(exc) or "503" in str(exc) else 60)
            failure.execute(
                "UPDATE ct_log_state SET retry_after=?,last_error=? WHERE log_id=?",
                (time.time() + retry_seconds, str(exc)[:500], log_id),
            )
            failure.commit()
        finally:
            failure.close()
        raise
    tree_size = int(sth.get("tree_size") or 0)
    if tree_size < 0:
        raise ValueError("CT signed tree head has an invalid tree_size")
    if old_cursor > tree_size:
        raise RuntimeError(
            f"CT tree size moved behind saved cursor for {name}: "
            f"cursor={old_cursor}, tree_size={tree_size}"
        )
    state_conn = _connect(path)
    try:
        state_conn.execute(
            "UPDATE ct_log_state SET tree_size=?,selected=1,last_sync=?,retry_after=0,last_error=NULL WHERE log_id=?",
            (tree_size, time.time(), log_id),
        )
        state_conn.commit()
    finally:
        state_conn.close()
    stop = tree_size if max_entries_per_run in (None, 0) else min(tree_size, old_cursor + int(max_entries_per_run))
    processed = 0
    cert_count = 0
    name_count = 0
    cursor = old_cursor

    while cursor < stop:
        end = min(stop - 1, cursor + batch_size - 1)
        try:
            payload = _request_json(
                urljoin(base_url, "ct/v1/get-entries"),
                params={"start": cursor, "end": end},
                timeout=timeout,
            )
            entries = payload.get("entries")
            if not isinstance(entries, list):
                raise ValueError("CT get-entries response lacks entries[]")
            if not entries:
                raise RuntimeError(f"CT log returned no entries at cursor {cursor}")
            if len(entries) > (end - cursor + 1):
                raise ValueError("CT log returned more entries than requested")
            conn = _connect(path)
            try:
                conn.execute("BEGIN IMMEDIATE")
                for offset, entry in enumerate(entries):
                    if not isinstance(entry, dict):
                        continue
                    parsed = parse_leaf_input(str(entry.get("leaf_input") or ""))
                    leaf_index = cursor + offset
                    if parsed is None:
                        continue
                    conn.execute(
                        """INSERT OR REPLACE INTO ct_certificate(
                               log_id,leaf_index,timestamp_ms,entry_type,entry_sha256,subject_cn
                           ) VALUES(?,?,?,?,?,?)""",
                        (
                            log_id, leaf_index, parsed["timestamp_ms"],
                            parsed["entry_type"], parsed["entry_sha256"],
                            parsed["subject_cn"],
                        ),
                    )
                    for kind, value in parsed["names"]:
                        conn.execute(
                            """INSERT OR IGNORE INTO ct_name(
                                   log_id,leaf_index,name,name_kind,timestamp_ms,entry_sha256
                               ) VALUES(?,?,?,?,?,?)""",
                            (
                                log_id, leaf_index, value, kind,
                                parsed["timestamp_ms"], parsed["entry_sha256"],
                            ),
                        )
                        name_count += 1
                    cert_count += 1
                cursor += len(entries)
                processed += len(entries)
                conn.execute(
                    """UPDATE ct_log_state
                       SET tree_size=?,next_index=?,selected=1,last_sync=?,
                           retry_after=0,last_error=NULL
                       WHERE log_id=?""",
                    (tree_size, cursor, time.time(), log_id),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
            if len(entries) < (end - (cursor - len(entries)) + 1):
                # CT operators may return shorter slices. Cursor movement is
                # based on response length, not the requested end index.
                pass
            if cursor < stop:
                time.sleep(delay_seconds)
        except Exception as exc:
            failure = _connect(path)
            try:
                retry_match = re.search(r"retry_after=(\d+)", str(exc))
                retry_seconds = int(retry_match.group(1)) if retry_match else (300 if "429" in str(exc) or "503" in str(exc) else 60)
                failure.execute(
                    """UPDATE ct_log_state SET retry_after=?,last_error=?
                       WHERE log_id=?""",
                    (time.time() + retry_seconds, str(exc)[:500], log_id),
                )
                failure.commit()
            finally:
                failure.close()
            raise

    return {
        "log": name,
        "log_id": log_id,
        "tree_size": tree_size,
        "start_index": old_cursor,
        "next_index": cursor,
        "entries_processed": processed,
        "certificates_indexed": cert_count,
        "names_indexed": name_count,
        "caught_up": cursor >= tree_size,
    }


def sync_all(
    names,
    *,
    path=None,
    max_entries_per_run: int = DEFAULT_ENTRIES_PER_RUN,
    batch_size: int = DEFAULT_BATCH_SIZE,
    delay_seconds: float = DEFAULT_DELAY_SECONDS,
) -> list[dict[str, Any]]:
    results = []
    for name in names or []:
        results.append(sync_log(
            str(name), path=path,
            max_entries_per_run=max_entries_per_run,
            batch_size=batch_size, delay_seconds=delay_seconds,
        ))
    return results


def names_for_domain(domain: str, *, path=None) -> dict[str, Any]:
    root = str(domain or "").strip().lower().rstrip(".")
    if not _valid_domain(root):
        raise ValueError("a valid root domain is required")
    conn = _connect(path)
    try:
        selected = conn.execute(
            """SELECT COUNT(*) total,
                      SUM(CASE WHEN next_index>=tree_size THEN 1 ELSE 0 END) caught_up
               FROM ct_log_state WHERE selected=1"""
        ).fetchone()
        selected_count = int(selected["total"] or 0)
        complete = selected_count > 0 and int(selected["caught_up"] or 0) == selected_count
        rows = conn.execute(
            """SELECT n.name,n.name_kind,n.timestamp_ms,n.entry_sha256,
                      l.name log_name,l.operator
               FROM ct_name n JOIN ct_log_state l USING(log_id)
               WHERE l.selected=1 AND (n.name=? OR n.name LIKE ?)
               ORDER BY n.timestamp_ms DESC""",
            (root, "%." + root),
        ).fetchall()
        names: dict[str, dict[str, Any]] = {}
        for row in rows:
            value = str(row["name"])
            entry = names.setdefault(value, {"certs": []})
            entry["certs"].append({
                "id": f"{row['log_name']}:{row['entry_sha256']}",
                "timestamp": int(row["timestamp_ms"]),
                "log": row["log_name"],
                "operator": row["operator"],
                "name_kind": row["name_kind"],
                "name_value": value,
            })
        return {
            "domain": root,
            "complete": complete,
            "selected_logs": selected_count,
            "names": names,
            "count": len(names),
        }
    finally:
        conn.close()


__all__ = [
    "LOG_LIST_URL", "database_path", "status", "refresh_log_list",
    "list_logs", "parse_leaf_input", "sync_log", "sync_all",
    "names_for_domain",
]
