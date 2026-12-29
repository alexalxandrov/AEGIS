import unittest, threading, http.server
from unittest.mock import patch
from aegis import db, store, runner, diff, scope
from aegis.tentacles import web
class H(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Server", "T/1")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", "20")
        self.end_headers()
    def do_GET(self):
        self.send_response(500)
        self.end_headers()
    def log_message(self, *a): pass
class T(unittest.TestCase):
    def test_http(self):
        s = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
        r = web.probe_http("127.0.0.1", s.server_port, 3); s.shutdown()
        self.assertEqual((r["status"], r["method"], r["server"], r["sec"]["xfo"], r["sec"]["hsts"]), (200, "HEAD", "T/1", True, False))
        self.assertFalse(r["body_downloaded"])
        self.assertIsNone(r["title"])
    def test_scope_gates_active_probes(self):
        c = db.connect(":memory:"); c.execute("INSERT INTO organization(name) VALUES('o')")
        store.upsert_asset(c, 1, "domain", "a.test")
        store.upsert_asset(c, 1, "domain", "b.test", scope="VERIFIED")
        called = []
        runner.probe_org(c, "o", log=lambda *_: 0, web_fn=lambda cn, a: called.append(a["value"]) or [])
        self.assertEqual(called, ["b.test"])
        self.assertEqual(c.execute("SELECT count(*) FROM action_log WHERE allowed=0").fetchone()[0], 1)
        self.assertEqual(c.execute("SELECT count(*) FROM action_log WHERE allowed=1").fetchone()[0], 1)
    def test_findings(self):
        c = db.connect(":memory:"); a, _ = store.upsert_asset(c, 1, "domain", "a.test")
        store.observe(c, a, "web", "tls", {"valid": False, "error": "expired"})
        store.observe(c, a, "web", "http_80", {"status": 200, "location": "", "sec": {}})
        self.assertEqual({e["kind"] for e in diff.static_checks(c, 1)}, {"TLS_INVALID", "NO_HTTPS_REDIRECT"})
    def test_https_probe_records_certificate_fingerprints(self):
        import datetime
        import hashlib

        certificate_der = b"fake-certificate-der-for-fingerprint-test"
        certificate = {
            "issuer": ((("commonName", "Test CA"),),),
            "subject": ((("commonName", "example.test"),),),
            "serialNumber": "01",
            "notAfter": "Jan  1 00:00:00 2030 GMT",
            "subjectAltName": (("DNS", "example.test"),),
        }

        class FakeSocket:
            def getpeercert(self, binary_form=False):
                return certificate_der if binary_form else certificate
            def version(self):
                return "TLSv1.3"

        class FakeResponse:
            status = 200
            def read(self, _size):
                raise AssertionError("HTTP probe must not read the response body")
            def getheaders(self):
                return [("Server", "test")]

        class FakeConnection:
            def __init__(self, *args, **kwargs):
                self.sock = FakeSocket()
            def request(self, *args, **kwargs):
                return None
            def getresponse(self):
                return FakeResponse()
            def close(self):
                return None

        with patch("aegis.tentacles.web.http.client.HTTPSConnection", FakeConnection):
            result = web.probe_https("example.test")

        self.assertEqual(result["tls"]["sha1_fingerprint"], hashlib.sha1(certificate_der).hexdigest())
        self.assertEqual(result["tls"]["sha256_fingerprint"], hashlib.sha256(certificate_der).hexdigest())
        self.assertTrue(result["tls"]["valid"])

    def test_header_removed(self):
        r = diff.classify({"value": "a"}, "http_443", {"sec": {"hsts": True}, "status": 200}, {"sec": {"hsts": False}, "status": 200})
        self.assertEqual(r[0], "HEADER_REMOVED")

    def test_active_default_path_persists_http_tls_metadata(self):
        c = db.connect(":memory:")
        c.execute("INSERT INTO organization(name) VALUES('active')")
        asset_id, _ = store.upsert_asset(c, 1, "domain", "localhost.test")
        scope.set_scope(c, asset_id, scope.VERIFIED, ai_decision='test_ai', method='web')
        c.commit()
        with patch(
            "aegis.tentacles.web.probe_https",
            return_value={
                "http": {"status": 200, "method": "HEAD", "body_downloaded": False},
                "tls": {"valid": True, "not_after": "2030-01-01T00:00:00+00:00"},
            },
        ), __import__("unittest").mock.patch(
            "aegis.tentacles.web.probe_http",
            return_value={"status": 301, "location": "https://localhost.test"},
        ):
            result = runner.probe_org(c, "active", real_sources=False, enabled_sources={"http_tls"})
        self.assertEqual(result["source_errors"], [])
        keys = {
            row["key"] for row in c.execute(
                "SELECT key FROM observation WHERE source='web'"
            )
        }
        self.assertEqual(keys, {"http_443", "tls", "http_80"})
        c.close()

if __name__ == "__main__": unittest.main()
