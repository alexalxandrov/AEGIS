import base64
import json

from aegis.tentacles import ct_mirror


def _length(value):
    if value < 128:
        return bytes([value])
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, body):
    return bytes([tag]) + _length(len(body)) + body


def _certificate_tbs():
    oid_cn = _tlv(0x06, bytes.fromhex("550403"))
    cn = _tlv(0x0c, b"example.com")
    subject = _tlv(0x30, _tlv(0x31, _tlv(0x30, oid_cn + cn)))

    san_names = _tlv(0x82, b"www.example.com") + _tlv(0x82, b"api.example.com")
    san = _tlv(0x30, san_names)
    san_oid = _tlv(0x06, bytes.fromhex("551d11"))
    extension = _tlv(0x30, san_oid + _tlv(0x04, san))
    extensions = _tlv(0xA3, _tlv(0x30, extension))

    fields = (
        _tlv(0x02, b"\x01")
        + _tlv(0x30, b"")
        + _tlv(0x30, b"")
        + _tlv(0x30, b"")
        + subject
        + _tlv(0x30, b"")
        + extensions
    )
    return _tlv(0x30, fields)


def _leaf_input(entry_type=0, timestamp=123456789):
    tbs = _certificate_tbs()
    if entry_type == 0:
        cert = _tlv(0x30, tbs + _tlv(0x30, b"") + _tlv(0x03, b"\x00"))
        entry = len(cert).to_bytes(3, "big") + cert
    else:
        entry = b"\x00" * 32 + len(tbs).to_bytes(3, "big") + tbs
    leaf = (
        b"\x00\x00"
        + int(timestamp).to_bytes(8, "big")
        + int(entry_type).to_bytes(2, "big")
        + entry
        + b"\x00\x00"
    )
    return base64.b64encode(leaf).decode("ascii")


def test_parse_ct_x509_and_precertificate_san_names():
    x509 = ct_mirror.parse_leaf_input(_leaf_input(0))
    precert = ct_mirror.parse_leaf_input(_leaf_input(1, 987654321))

    assert x509["entry_type"] == 0
    assert x509["subject_cn"] == "example.com"
    assert {value for kind, value in x509["names"] if kind == "domain"} == {
        "example.com", "www.example.com", "api.example.com",
    }
    assert precert["entry_type"] == 1
    assert precert["timestamp_ms"] == 987654321
    assert {value for kind, value in precert["names"] if kind == "domain"} == {
        "example.com", "www.example.com", "api.example.com",
    }


def test_ct_log_mirror_resumes_short_get_entries_responses(tmp_path, monkeypatch):
    database = tmp_path / "ct.sqlite3"
    log_list = {
        "log_list_timestamp": "2026-12-02T00:00:00Z",
        "operators": [{
            "name": "Fixture Operator",
            "logs": [{
                "name": "fixture_log",
                "description": "fixture log",
                "log_id": base64.b64encode(b"fixture-log-id").decode("ascii"),
                "url": "https://ct.example.test/",
                "state": {"usable": {"timestamp": "2026-01-01T00:00:00Z"}},
            }],
        }],
    }
    monkeypatch.setattr(
        ct_mirror, "_request_json",
        lambda url, **kwargs: log_list if url == ct_mirror.LOG_LIST_URL else None,
    )
    assert ct_mirror.refresh_log_list(
        path=database,
        force=True,
    )["logs"] == 1

    entries = [{"leaf_input": _leaf_input(0, i + 1), "extra_data": ""} for i in range(5)]
    calls = []

    def fake_request(url, *, params=None, timeout=30.0, retries=5):
        if url.endswith("ct/v1/get-sth"):
            return {"tree_size": 5, "timestamp": 1, "sha256_root_hash": "fixture"}
        calls.append(dict(params))
        start = params["start"]
        end = params["end"]
        # The server may return fewer entries than requested.
        actual_end = min(end, start + 1) if start == 0 else end
        return {"entries": entries[start:actual_end + 1]}

    # First call above fetches the official list; subsequent calls fetch STH
    # and get-entries. Patch the list refresh response separately.
    monkeypatch.setattr(
        ct_mirror, "_request_json",
        lambda url, **kwargs: log_list if url == ct_mirror.LOG_LIST_URL else fake_request(url, **kwargs),
    )
    monkeypatch.setattr(ct_mirror.time, "sleep", lambda seconds: None)

    result = ct_mirror.sync_log(
        "fixture_log",
        path=database,
        max_entries_per_run=5,
        batch_size=3,
        delay_seconds=1,
    )
    assert result["entries_processed"] == 5
    assert result["next_index"] == 5
    assert result["caught_up"] is True
    assert calls == [{"start": 0, "end": 2}, {"start": 2, "end": 4}]

    lookup = ct_mirror.names_for_domain("example.com", path=database)
    assert lookup["complete"] is True
    assert lookup["selected_logs"] == 1
    assert set(lookup["names"]) == {"example.com", "www.example.com", "api.example.com"}
    assert len(lookup["names"]["www.example.com"]["certs"]) == 5

    # A later run should start at the saved cursor, not at zero.
    second_calls = []

    def caught_up_request(url, *, params=None, timeout=30.0, retries=5):
        if url.endswith("ct/v1/get-sth"):
            return {"tree_size": 5}
        second_calls.append(params)
        return {"entries": []}

    monkeypatch.setattr(ct_mirror, "_request_json", caught_up_request)
    next_run = ct_mirror.sync_log("fixture_log", path=database)
    assert next_run["entries_processed"] == 0
    assert second_calls == []


def test_ct_log_list_cache_and_state_are_persistent(tmp_path, monkeypatch):
    database = tmp_path / "ct.sqlite3"
    payload = {
        "log_list_timestamp": "2026-12-02T12:00:00Z",
        "operators": [{
            "name": "Operator",
            "logs": [{
                "name": "read_only_log",
                "description": "readonly",
                "log_id": base64.b64encode(b"log").decode("ascii"),
                "url": "https://ct.example.test/",
                "state": {"readonly": {"final_tree_head": {"tree_size": 5}}},
            }],
        }],
    }
    monkeypatch.setattr(ct_mirror, "_request_json", lambda *args, **kwargs: payload)
    first = ct_mirror.refresh_log_list(path=database)
    assert first["status"] == "updated"
    assert first["logs"] == 1

    # Fresh log list should be served locally without another HTTP request.
    def fail(*args, **kwargs):
        raise AssertionError("cached log list must not make another request")
    monkeypatch.setattr(ct_mirror, "_request_json", fail)
    second = ct_mirror.refresh_log_list(path=database)
    assert second["status"] == "cached"
    assert ct_mirror.list_logs(path=database)[0]["state"] == "readonly"



def test_empty_ct_log_is_marked_selected_and_caught_up(tmp_path, monkeypatch):
    database = tmp_path / "ct-empty.sqlite3"
    log_list = {
        "log_list_timestamp": "2026-12-02T00:00:00Z",
        "operators": [{
            "name": "Fixture Operator",
            "logs": [{
                "name": "empty_log",
                "description": "empty fixture log",
                "log_id": base64.b64encode(b"empty-log-id").decode("ascii"),
                "url": "https://ct.example.test/",
                "state": {"usable": {"timestamp": "2026-01-01T00:00:00Z"}},
            }],
        }],
    }
    monkeypatch.setattr(ct_mirror, "_request_json", lambda url, **kwargs: log_list)
    ct_mirror.refresh_log_list(path=database, force=True)

    def sth_only(url, **kwargs):
        if url.endswith("ct/v1/get-sth"):
            return {"tree_size": 0}
        raise AssertionError("zero-sized log must not request entries")

    monkeypatch.setattr(ct_mirror, "_request_json", sth_only)
    result = ct_mirror.sync_log("empty_log", path=database)
    assert result["entries_processed"] == 0
    assert result["caught_up"] is True
    assert ct_mirror.status(database)["complete_to_reported_tree_size"] is True



def test_ct_zero_entry_budget_catches_up_complete_reported_backlog(tmp_path, monkeypatch):
    database = tmp_path / "ct-unbounded.sqlite3"
    log_list = {
        "log_list_timestamp": "2026-12-02T00:00:00Z",
        "operators": [{
            "name": "Fixture Operator",
            "logs": [{
                "name": "unbounded_fixture",
                "description": "unbounded fixture",
                "log_id": base64.b64encode(b"unbounded-log-id").decode("ascii"),
                "url": "https://ct.example.test/",
                "state": {"usable": {"timestamp": "2026-01-01T00:00:00Z"}},
            }],
        }],
    }
    monkeypatch.setattr(
        ct_mirror, "_request_json",
        lambda url, **kwargs: log_list if url == ct_mirror.LOG_LIST_URL else None,
    )
    ct_mirror.refresh_log_list(path=database, force=True)
    entries = [
        {"leaf_input": _leaf_input(0, i + 1), "extra_data": ""}
        for i in range(7)
    ]
    calls = []

    def fake_request(url, *, params=None, timeout=30.0, retries=5):
        if url.endswith("ct/v1/get-sth"):
            return {"tree_size": len(entries)}
        calls.append(dict(params))
        start, end = params["start"], params["end"]
        return {"entries": entries[start:end + 1]}

    monkeypatch.setattr(
        ct_mirror, "_request_json",
        lambda url, **kwargs: log_list if url == ct_mirror.LOG_LIST_URL else fake_request(url, **kwargs),
    )
    monkeypatch.setattr(ct_mirror.time, "sleep", lambda seconds: None)

    result = ct_mirror.sync_log(
        "unbounded_fixture", path=database, max_entries_per_run=0,
        batch_size=3, delay_seconds=1,
    )
    assert result["entries_processed"] == 7
    assert result["next_index"] == 7
    assert result["caught_up"] is True
    assert calls == [
        {"start": 0, "end": 2},
        {"start": 3, "end": 5},
        {"start": 6, "end": 6},
    ]
