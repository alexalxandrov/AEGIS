"""Narrow TCP service reachability probe.

This opens one TCP connection to one explicitly selected IP/port and sends no
application payload. Callers must enforce VERIFIED scope for both the service
asset and its parent IP before invoking it.
"""
from __future__ import annotations

import ipaddress
import socket


def check_tcp_endpoint(host: str, port: int, timeout: float = 3.0) -> dict:
    address = ipaddress.ip_address(str(host))
    number = int(port)
    if not 1 <= number <= 65535:
        raise ValueError("port must be between 1 and 65535")
    bounded_timeout = max(1.0, min(float(timeout), 5.0))
    try:
        with socket.create_connection((str(address), number), timeout=bounded_timeout):
            return {
                "reachable": True,
                "transport": "tcp",
                "host": str(address),
                "port": number,
            }
    except OSError as exc:
        return {
            "reachable": False,
            "transport": "tcp",
            "host": str(address),
            "port": number,
            "error": type(exc).__name__,
        }


__all__ = ["check_tcp_endpoint"]
