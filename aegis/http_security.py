"""Strict URL normalization for AEGIS metadata-only HTTP probes.

This validates syntax and strips query/fragment data. It is not an SSRF
authorization decision: callers must still enforce asset scope and exclusions
immediately before connecting. DNS resolution/pinning is a separate control.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class UnsafeHTTPURL(ValueError):
    """The value cannot be used as a normalized metadata-probe URL."""


def normalize_http_url(
    value: str,
    *,
    default_scheme: str | None = None,
    allow_path: bool = True,
) -> str:
    raw = str(value or "").strip()
    if not raw or len(raw) > 4096:
        raise UnsafeHTTPURL("empty_or_oversized_url")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise UnsafeHTTPURL("control_character_in_url")
    if any(char.isspace() for char in raw):
        raise UnsafeHTTPURL("whitespace_in_url")

    candidate = raw
    if "://" not in candidate:
        if default_scheme not in {"http", "https"}:
            raise UnsafeHTTPURL("explicit_http_scheme_required")
        candidate = f"{default_scheme}://{candidate}"

    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise UnsafeHTTPURL("unsupported_scheme")
        if parsed.username is not None or parsed.password is not None:
            raise UnsafeHTTPURL("userinfo_not_allowed")
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        if isinstance(exc, UnsafeHTTPURL):
            raise
        raise UnsafeHTTPURL("malformed_url") from exc

    if not hostname:
        raise UnsafeHTTPURL("missing_hostname")
    if port is not None and not 1 <= int(port) <= 65535:
        raise UnsafeHTTPURL("invalid_port")

    host = hostname.rstrip(".")
    try:
        address = ipaddress.ip_address(host)
        normalized_host = address.compressed.lower()
        is_ipv6 = address.version == 6
    except ValueError:
        if ":" in host or "%" in host:
            raise UnsafeHTTPURL("invalid_ip_literal")
        try:
            normalized_host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise UnsafeHTTPURL("invalid_idna_hostname") from exc
        if len(normalized_host) > 253:
            raise UnsafeHTTPURL("hostname_too_long")
        labels = normalized_host.split(".")
        if any(not label or len(label) > 63 or not _HOST_LABEL.fullmatch(label) for label in labels):
            raise UnsafeHTTPURL("invalid_hostname")
        is_ipv6 = False

    authority_host = f"[{normalized_host}]" if is_ipv6 else normalized_host
    authority = authority_host + (f":{port}" if port is not None else "")

    path = parsed.path or "/"
    if not path.startswith("/"):
        raise UnsafeHTTPURL("invalid_path")
    if not allow_path and path not in {"", "/"}:
        raise UnsafeHTTPURL("path_not_allowed_for_host_probe")

    # Query/fragment values can contain identifiers or credentials. They are
    # never forwarded to metadata collectors or persisted in observations.
    return urlunsplit((scheme, authority, path, "", ""))
