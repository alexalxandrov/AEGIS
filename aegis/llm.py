"""Клиент Ollama с управляемым JSON-ответом и диагностическими логами."""
from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
from typing import Any

from . import config

log = logging.getLogger("aegis.llm")


def _post(body: dict[str, Any]) -> dict[str, Any]:
    """Send one request to the configured Ollama endpoint."""
    url = config.OLLAMA_URL.rstrip("/") + "/api/chat"
    request = urllib.request.Request(
        url,
        json.dumps(body, ensure_ascii=False).encode("utf-8"),
        {"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=config.LLM_TIMEOUT) as response:
        payload = json.load(response)
    if not isinstance(payload, dict):
        raise ValueError("Ollama returned a non-object response")
    return payload


def chat_json(system: str, user: str) -> dict[str, Any]:
    """Request a concise JSON answer without spending the output budget on thoughts."""
    body: dict[str, Any] = {
        "model": config.MODEL,
        "stream": False,
        "format": "json",
        # Qwen thinking could consume the complete 512-token generation budget,
        # yielding an empty message.content despite a successful HTTP response.
        "think": False,
        "options": {"temperature": 0.1, "num_predict": 1024},
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    started = time.monotonic()
    log.debug(
        "ollama_request_start model=%s system_chars=%d user_chars=%d timeout=%.1fs",
        config.MODEL, len(system), len(user), config.LLM_TIMEOUT,
    )
    try:
        try:
            response = _post(body)
        except urllib.error.HTTPError as exc:
            if exc.code != 400 or "think" not in body:
                raise
            # Older Ollama releases may not accept the `think` field.
            log.debug("ollama_retry_without_think status=%s", exc.code)
            compatible_body = dict(body)
            compatible_body.pop("think", None)
            response = _post(compatible_body)
    except Exception:
        log.exception("ollama_request_failed model=%s elapsed=%.2fs", config.MODEL, time.monotonic() - started)
        raise

    message = response.get("message")
    if not isinstance(message, dict):
        raise ValueError("Ollama response has no message object")
    text = message.get("content")
    if not isinstance(text, str):
        raise ValueError("Ollama message content is not text")
    text = text.strip()
    log.debug(
        "ollama_response model=%s elapsed=%.2fs done_reason=%s prompt_tokens=%s output_tokens=%s content_chars=%d",
        response.get("model", config.MODEL),
        time.monotonic() - started,
        response.get("done_reason", "unknown"),
        response.get("prompt_eval_count", "unknown"),
        response.get("eval_count", "unknown"),
        len(text),
    )
    if not text:
        raise ValueError(
            "Ollama returned an empty assistant content field "
            f"(done_reason={response.get('done_reason', 'unknown')}, "
            f"output_tokens={response.get('eval_count', 'unknown')})"
        )

    # Models may wrap JSON in markdown or add a short preamble despite format=json.
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end >= start:
        candidate = text[start : end + 1]
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            log.warning("ollama_json_parse_failed content_chars=%d", len(text))
        else:
            if isinstance(parsed, dict):
                return parsed
            log.warning("ollama_json_root_is_%s", type(parsed).__name__)
    # Preserve a non-empty plain-text answer for the caller's citation validator.
    return {"answer": text[:3000], "cites": [], "insufficient": False}
