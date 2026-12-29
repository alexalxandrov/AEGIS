"""Активные HTTP/TLS metadata-пробы.

HTTP выполняется только методом HEAD. Содержимое страниц, cookies, favicon и
query-параметры не загружаются и не сохраняются. Вызывать через scope-gated
runner/engine entry point.
"""
import datetime
import hashlib
import http.client
import ssl
from urllib.parse import urljoin, urlsplit, urlunsplit

from .. import config
from ..tentacle import Tentacle

SEC = {
    "hsts": "strict-transport-security",
    "csp": "content-security-policy",
    "xfo": "x-frame-options",
    "xcto": "x-content-type-options",
    "refpol": "referrer-policy",
}
SAFE_HEADERS = {
    "server", "x-powered-by", "content-type", "content-length",
    "last-modified", "etag", "strict-transport-security",
    "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
}


def _name(t):
    d = {k: v for rdn in t for k, v in rdn}
    return d.get("commonName") or d.get("organizationName") or ""


def _safe_location(host, scheme, raw_location):
    if not raw_location:
        return "", False
    try:
        base = f"{scheme}://{host}/"
        parsed = urlsplit(urljoin(base, raw_location))
        expected = urlsplit(base)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.hostname.lower().rstrip(".") != (expected.hostname or "").lower().rstrip(".")
            or parsed.username is not None
            or parsed.password is not None
        ):
            return "", True
        # Query and fragment values may contain session identifiers; never store them.
        return urlunsplit((parsed.scheme, expected.netloc, parsed.path or "/", "", "")), False
    except ValueError:
        return "", True


def _fetch(conn, host, scheme="http"):
    conn.request(
        "HEAD",
        "/",
        headers={
            "Host": host,
            "User-Agent": config.USER_AGENT,
            "Accept": "*/*",
        },
    )
    response = conn.getresponse()
    raw_headers = {key.lower(): value for key, value in response.getheaders()}
    headers = {
        key: str(value)[:4096]
        for key, value in raw_headers.items()
        if key in SAFE_HEADERS
    }
    location, external_redirect = _safe_location(host, scheme, raw_headers.get("location"))
    return {
        "status": response.status,
        "method": "HEAD",
        "server": headers.get("server", ""),
        "powered": headers.get("x-powered-by", ""),
        "content_type": headers.get("content-type", ""),
        "content_length": headers.get("content-length", ""),
        "location": location,
        "external_redirect": external_redirect,
        "body_downloaded": False,
        "title": None,
        "sec": {key: (header in raw_headers) for key, header in SEC.items()},
    }


def probe_https(host, port=443, timeout=None):
    timeout_value = timeout or config.HTTP_TIMEOUT
    out = {"http": None, "tls": None}
    conn = None
    try:
        conn = http.client.HTTPSConnection(
            host, port, timeout=timeout_value,
            context=ssl.create_default_context(),
        )
        out["http"] = _fetch(conn, host, "https")
        sock = conn.sock
        cert = sock.getpeercert()
        certificate_der = sock.getpeercert(binary_form=True)
        out["tls"] = {
            "issuer": _name(cert.get("issuer", ())),
            "subject": _name(cert.get("subject", ())),
            "serial": cert.get("serialNumber", ""),
            "not_after": datetime.datetime.fromtimestamp(
                ssl.cert_time_to_seconds(cert["notAfter"]), datetime.timezone.utc
            ).isoformat(),
            "san": sorted(
                value.lower()
                for kind, value in cert.get("subjectAltName", ())
                if kind == "DNS"
            ),
            "version": sock.version(),
            "valid": True,
            "sha1_fingerprint": hashlib.sha1(certificate_der).hexdigest() if certificate_der else None,
            "sha256_fingerprint": hashlib.sha256(certificate_der).hexdigest() if certificate_der else None,
        }
    except ssl.SSLCertVerificationError as exc:
        out["tls"] = {"valid": False, "error": exc.verify_message}
        if conn is not None:
            conn.close()
        conn = None
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout_value, context=context
            )
            out["http"] = _fetch(conn, host, "https")
            sock = conn.sock
            cert = sock.getpeercert() if sock else {}
            certificate_der = sock.getpeercert(binary_form=True) if sock else None
            out["tls"] = {
                "issuer": _name(cert.get("issuer", ())),
                "subject": _name(cert.get("subject", ())),
                "serial": cert.get("serialNumber", ""),
                "not_after": (
                    datetime.datetime.fromtimestamp(
                        ssl.cert_time_to_seconds(cert["notAfter"]),
                        datetime.timezone.utc,
                    ).isoformat() if cert.get("notAfter") else None
                ),
                "san": sorted(
                    value.lower()
                    for kind, value in cert.get("subjectAltName", ())
                    if kind == "DNS"
                ),
                "version": sock.version() if sock else None,
                "valid": False,
                "error": exc.verify_message,
                "sha1_fingerprint": hashlib.sha1(certificate_der).hexdigest() if certificate_der else None,
                "sha256_fingerprint": hashlib.sha256(certificate_der).hexdigest() if certificate_der else None,
            }
        except Exception as fallback_exc:
            out["http"] = {"error": type(fallback_exc).__name__}
    except Exception as exc:
        out["http"] = {"error": type(exc).__name__}
    finally:
        if conn is not None:
            conn.close()
    return out


def probe_http(host, port=80, timeout=None):
    conn = None
    try:
        conn = http.client.HTTPConnection(
            host, port, timeout=timeout or config.HTTP_TIMEOUT
        )
        return _fetch(conn, host, "http")
    except Exception as exc:
        return {"error": type(exc).__name__}
    finally:
        if conn is not None:
            conn.close()


class Web(Tentacle):
    name = "web"
    active = True

    def run(self, target: str, ports=(443, 80)):
        https = probe_https(target, ports[0])
        items = []
        if https["http"]:
            items.append({"key": "http_443", "value": https["http"]})
        if https["tls"]:
            items.append({"key": "tls", "value": https["tls"]})
        items.append({"key": "http_80", "value": probe_http(target, ports[1])})
        return items
