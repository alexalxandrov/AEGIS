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



TLS_SERVICE_PORTS = frozenset({443, 465, 636, 853, 989, 990, 992, 993, 995, 8443, 9443})


def probe_service(host: str, port: int, *, server_name: str | None = None,
                  timeout: float = 5.0, force_tls: bool = False) -> dict:
    """Perform a real, bounded TCP reachability check and optional TLS inspection.

    Certificate verification is attempted first. If verification fails, a second
    TLS handshake with verification disabled is used only to retrieve the peer
    certificate; the result remains explicitly marked invalid.
    """
    import hashlib
    import socket

    host = str(host).strip()
    port = int(port)
    if not host or not 1 <= port <= 65535:
        raise ValueError("host and a valid TCP port are required")
    if not 0.1 <= float(timeout) <= 30.0:
        raise ValueError("timeout must be between 0.1 and 30 seconds")

    result = {"host": host, "port": port, "protocol": "tcp",
              "reachable": False, "tls": None}
    try:
        with socket.create_connection((host, port), timeout=float(timeout)) as raw:
            result["reachable"] = True
            if not force_tls and port not in TLS_SERVICE_PORTS:
                return result
            name = str(server_name or "").strip() or None
            try:
                context = ssl.create_default_context()
                with context.wrap_socket(raw, server_hostname=name or host) as secured:
                    certificate = secured.getpeercert()
                    der = secured.getpeercert(binary_form=True)
                    result["tls"] = {
                        "valid": True,
                        "version": secured.version(),
                        "cipher": secured.cipher()[0] if secured.cipher() else None,
                        "subject": certificate.get("subject", ()),
                        "issuer": certificate.get("issuer", ()),
                        "not_after": certificate.get("notAfter"),
                        "sha1_fingerprint": hashlib.sha1(der).hexdigest() if der else None,
                        "sha256_fingerprint": hashlib.sha256(der).hexdigest() if der else None,
                        "server_name": name,
                    }
                    return result
            except ssl.SSLCertVerificationError as verify_error:
                result["tls"] = {"valid": False, "verification_error": verify_error.verify_message}
            except ssl.SSLError as tls_error:
                result["tls"] = {"valid": False, "error": type(tls_error).__name__}
                return result

        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=float(timeout)) as raw:
                with unverified.wrap_socket(raw, server_hostname=name or host) as secured:
                    der = secured.getpeercert(binary_form=True)
                    result["tls"].update({
                        "version": secured.version(),
                        "cipher": secured.cipher()[0] if secured.cipher() else None,
                        "sha1_fingerprint": hashlib.sha1(der).hexdigest() if der else None,
                        "sha256_fingerprint": hashlib.sha256(der).hexdigest() if der else None,
                        "server_name": name,
                    })
        except Exception as inspect_error:
            result["tls"]["inspection_error"] = type(inspect_error).__name__
    except (OSError, TimeoutError) as error:
        result["error"] = type(error).__name__
        result["message"] = str(error)[:240]
    return result
