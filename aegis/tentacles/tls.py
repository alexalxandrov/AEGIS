# aegis/tentacles/tls.py
"""TLS tentacle – retrieves server certificate information.

It connects to ``target`` on port 443 (or custom ``tls_port`` from config)
and extracts subject, issuer, validity period, SANs and supported protocols.
The data is stored under ``tls_cert`` as JSON string.
"""

import hashlib
import json
import ssl
import socket
import logging
from typing import Dict

from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.tls")

class TLSTentacle(BaseTentacle):
    name = "tls"
    mode = "active"
    requires_scope = True

    def run(self, target: str) -> Dict[str, str]:
        port = int(self.config.get("TLS_PORT", 443)) if self.config else 443
        timeout = float(self.config.get("TLS_TIMEOUT", 5)) if self.config else 5.0
        cert_info = {}
        try:
            context = ssl.create_default_context()
            with socket.create_connection((target, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    cert_info = {
                        "subject": cert.get("subject", []),
                        "issuer": cert.get("issuer", []),
                        "notBefore": cert.get("notBefore"),
                        "notAfter": cert.get("notAfter"),
                        "serialNumber": cert.get("serialNumber"),
                        "version": cert.get("version"),
                        "fingerprint_sha256": hashlib.sha256(ssock.getpeercert(binary_form=True)).hexdigest(),
                    }
        except Exception as e:
            log.debug("TLS scan failed for %s:%s – %s", target, port, e)
            cert_info["error"] = str(e)
        return {"tls_cert": json.dumps(cert_info)}

# End of file
