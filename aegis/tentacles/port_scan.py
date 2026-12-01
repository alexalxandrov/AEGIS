# aegis/tentacles/port_scan.py
"""Port‑scan tentacle – performs a simple SYN/CONNECT scan.

It supports scanning the first ``max_ports`` TCP ports with a configurable timeout.
The results are stored as ``"port_{port}"`` → ``"open"`` or ``"closed"``.
"""

import socket
import logging
from typing import Dict

from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.port_scan")

class PortScanTentacle(BaseTentacle):
    name = "port_scan"
    mode = "active"
    requires_scope = True

    def __init__(self, engine: "aegis.engine.AEGISEngine") -> None:
        super().__init__(engine)
        self.max_ports = int(self.config.get("PORTSCAN_MAX_PORTS", 1024)) if self.config else 1024
        self.timeout = float(self.config.get("PORTSCAN_TIMEOUT", 1)) if self.config else 1.0

    def run(self, target: str) -> Dict[str, str]:
        results: Dict[str, str] = {}
        for port in range(1, self.max_ports + 1):
            try:
                sock = socket.create_connection((target, port), timeout=self.timeout)
                sock.close()
                results[f"port_{port}"] = "open"
            except Exception:
                results[f"port_{port}"] = "closed"
        return results

# End of file
