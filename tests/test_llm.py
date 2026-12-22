import json
import urllib.error

import pytest

from aegis import llm


def test_chat_json_disables_thinking_and_parses_json(monkeypatch):
    captured = {}

    def fake_post(body):
        captured.update(body)
        return {
            "model": "test-model",
            "done_reason": "stop",
            "prompt_eval_count": 12,
            "eval_count": 20,
            "message": {
                "role": "assistant",
                "content": json.dumps({"answer": "Проверено", "cites": ["obs:1"], "insufficient": False}),
            },
        }

    monkeypatch.setattr(llm, "_post", fake_post)
    result = llm.chat_json("system", "user")

    assert captured["think"] is False
    assert captured["options"]["num_predict"] >= 1024
    assert result == {"answer": "Проверено", "cites": ["obs:1"], "insufficient": False}


def test_chat_json_retries_without_unsupported_think_field(monkeypatch):
    requests = []

    def fake_post(body):
        requests.append(dict(body))
        if "think" in body:
            raise urllib.error.HTTPError("http://ollama/api/chat", 400, "unsupported", {}, None)
        return {"message": {"content": '{"answer":"ok","cites":[],"insufficient":true}'}}

    monkeypatch.setattr(llm, "_post", fake_post)
    assert llm.chat_json("system", "user")["answer"] == "ok"
    assert len(requests) == 2
    assert "think" in requests[0]
    assert "think" not in requests[1]


def test_chat_json_reports_empty_model_content(monkeypatch):
    monkeypatch.setattr(
        llm,
        "_post",
        lambda body: {"done_reason": "length", "eval_count": 512, "message": {"content": "", "thinking": "hidden"}},
    )
    with pytest.raises(ValueError, match="empty assistant content"):
        llm.chat_json("system", "user")
