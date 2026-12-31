"""Small bounded retry policy for transient upstream failures.

The helper never retries validation, scope, authorization, negative-DNS or
other permanent results. Retry-After is honored only when it fits inside the
per-call delay budget; otherwise the caller returns the current failure rather
than violating publisher pacing.
"""
from __future__ import annotations

import errno
import socket
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable


RETRYABLE_HTTP_STATUS = {408, 425, 429, 500, 502, 503, 504}
TRANSIENT_ERRNOS = {
    errno.EAGAIN,
    errno.EINTR,
    errno.ETIMEDOUT,
    errno.ECONNRESET,
    errno.ECONNABORTED,
    errno.ENETDOWN,
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
}
DEFAULT_MAX_ATTEMPTS = 2
DEFAULT_BASE_DELAY_SECONDS = 0.15
DEFAULT_MAX_DELAY_SECONDS = 0.75


class RetryableNoResponse(ConnectionError):
    """An adapter completed without a response; safe to retry once."""


def _retry_after_seconds(exc: BaseException, now: float | None = None) -> float | None:
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if headers is None:
        headers = getattr(exc, "headers", None)
    if not headers:
        return None
    raw = None
    try:
        raw = headers.get("Retry-After")
    except Exception:
        return None
    if raw is None:
        return None
    text = str(raw).strip()
    try:
        return max(0.0, float(text))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            reference = time.time() if now is None else float(now)
            return max(0.0, parsed.timestamp() - reference)
        except (TypeError, ValueError, OverflowError):
            return None


def is_transient_exception(exc: BaseException) -> bool:
    """Classify a narrow set of retryable transport errors."""
    if isinstance(exc, (ValueError, TypeError, PermissionError, ssl_error_type())):
        return False
    if isinstance(exc, RetryableNoResponse):
        return True
    if isinstance(exc, (TimeoutError, socket.timeout, ConnectionError)):
        return True
    if isinstance(exc, OSError):
        if getattr(exc, "errno", None) in TRANSIENT_ERRNOS:
            return True
        if isinstance(exc, socket.gaierror) and getattr(exc, "errno", None) == getattr(socket, "EAI_AGAIN", None):
            return True
    try:
        import dns.exception
        import dns.resolver
        if isinstance(exc, (dns.exception.Timeout, dns.resolver.NoNameservers)):
            return True
    except Exception:
        pass
    module = type(exc).__module__
    name = type(exc).__name__
    if module.startswith("dns.") and name.casefold() in {
        "timeout", "lifetimetimeout", "nonameservers"
    }:
        return True
    response = getattr(exc, "response", None)
    status_code = getattr(response, "status_code", None)
    if status_code is None:
        status_code = getattr(exc, "code", None)
    if isinstance(status_code, int) and status_code in RETRYABLE_HTTP_STATUS:
        return True
    return False


def ssl_error_type():
    try:
        import ssl
        return ssl.SSLError
    except Exception:
        return OSError


def retry_call(
    operation: Callable[..., Any],
    *args: Any,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
    max_delay_seconds: float = DEFAULT_MAX_DELAY_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    retry_if: Callable[[BaseException], bool] = is_transient_exception,
    on_retry: Callable[[int, BaseException, float], None] | None = None,
    **kwargs: Any,
) -> Any:
    """Call an adapter with at most two attempts by default.

    The initial call counts as attempt 1. Any Retry-After greater than the
    configured delay budget stops retries so the caller cannot poll faster
    than the upstream requested interval.
    """
    attempts = max(1, min(int(max_attempts), 3))
    base_delay = max(0.0, min(float(base_delay_seconds), 5.0))
    max_delay = max(0.0, min(float(max_delay_seconds), 5.0))
    for attempt in range(1, attempts + 1):
        try:
            return operation(*args, **kwargs)
        except Exception as exc:
            if attempt >= attempts or not retry_if(exc):
                raise
            requested = _retry_after_seconds(exc)
            delay = base_delay * (2 ** (attempt - 1))
            if requested is not None:
                if requested > max_delay:
                    raise
                delay = requested
            delay = min(max_delay, max(0.0, delay))
            if on_retry is not None:
                on_retry(attempt, exc, delay)
            if delay > 0:
                sleep(delay)
    raise RuntimeError("retry loop exited without a result")
