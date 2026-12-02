"""Bounded port-scanning tentacle using the shared naabu/nmap adapter.

Only confirmed open ports are stored. A timeout or filtered port is not
misreported as a closed service.
"""

import logging
from typing import Any

from .base import BaseTentacle
from .network_scan import run_network_scan

log = logging.getLogger("aegis.tentacles.port_scan")


class PortScanTentacle(BaseTentacle):
    name = "port_scan"
    mode = "active"
    requires_scope = True

    def run(self, target: str) -> dict[str, Any]:
        timeout = int(self.config.get("PORTSCAN_TIMEOUT", 30)) if self.config else 30
        try:
            results = run_network_scan(target, timeout=timeout)
        except FileNotFoundError as exc:
            return {"scan_status": "unavailable", "error": str(exc)}
        ports = sorted({
            int(item["port"])
            for item in results
            if str(item.get("port", "")).isdigit()
        })
        return {
            "scan_status": "completed",
            "open_ports": ports,
            "scanner_results": results,
        }


__all__ = ["PortScanTentacle"]
