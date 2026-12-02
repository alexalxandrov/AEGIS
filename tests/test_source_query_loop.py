import unittest
from unittest.mock import patch

from aegis import db, runner, sources


class TestSourceQueryLoop(unittest.TestCase):
    def setUp(self):
        self.c = db.connect(":memory:")
        self.c.execute("INSERT INTO organization(name) VALUES('org1')")
        self.c.execute(
            "INSERT INTO seed(org_id,kind,value,verified) VALUES(1,'domain','x.test',1)"
        )

    def tearDown(self):
        self.c.close()

    def test_basic_source_invocation(self):
        runner._dns_cache.clear()
        counters = {"dns": 0, "email": 0, "archive": 0, "probe": 0, "http": 0, "binary": 0}

        def dns_resolve(domain, record_type, *args, **kwargs):
            counters["dns"] += 1
            return {"values": ["192.0.2.10"], "agree": True}

        def email_check(domain):
            counters["email"] += 1
            return {"spf": None, "dmarc": None, "dkim": []}

        def wayback_hosts(domain):
            counters["archive"] += 1
            return {"old.x.test"}

        def web_probe(connection, asset):
            counters["probe"] += 1
            return {"status": 200, "target": asset["value"]}

        class DummyResponse:
            status = 200

        def urlopen(url, timeout=None):
            counters["http"] += 1
            return DummyResponse()

        def which(name):
            counters["binary"] += 1
            return "/usr/bin/true"

        with patch("aegis.tentacles.dns.resolve", side_effect=dns_resolve), \
             patch("aegis.tentacles.email.check", side_effect=email_check), \
             patch("aegis.tentacles.wayback.hosts", side_effect=wayback_hosts), \
             patch("urllib.request.urlopen", side_effect=urlopen), \
             patch("shutil.which", side_effect=which):
            # Normal run is passive, even when the seed is verified.
            runner.run_org(
                self.c, "org1", log=lambda *_, **__: None,
                ct_fn=lambda c, a: [],
                dns_fn=lambda c, a: [],
                ip_fn=lambda ip: [],
                dom_fn=lambda domain: [],
                email_fn=email_check,
                brute=False, wb=True,
            )
            self.assertGreater(counters["dns"], 0, "DNS query not called")
            self.assertGreater(counters["email"], 0, "Email DNS checks not called")
            self.assertGreater(counters["archive"], 0, "Wayback not called")
            self.assertEqual(counters["probe"], 0, "active probe ran during passive collection")
            self.assertEqual(counters["http"], 0, "unexpected HTTP probe during passive collection")
            self.assertEqual(counters["binary"], 0, "unexpected external binary during passive collection")

            # Explicit probe path may call the injected HTTP/TLS collector on a
            # verified seed; no other active fallback is needed for this test.
            runner.probe_org(
                self.c, "org1", log=lambda *_, **__: None,
                dns_fn=lambda c, a: [{"key": "dns_A", "value": ["192.0.2.10"]}],
                web_fn=web_probe,
            )
            self.assertGreater(counters["probe"], 0, "explicit active probe not called")

    def test_requires_key_source_skipped(self):
        fake_source = {
            "name": "keyed_source", "category": "custom", "mode": "passive",
            "requires_key": 1, "check": "http", "url": "https://example.com/api",
        }
        original_registry = list(sources.REGISTRY)
        sources.REGISTRY.append(fake_source)
        try:
            with patch("urllib.request.urlopen", side_effect=Exception("should not be called")):
                runner.run_org(
                    self.c, "org1", log=lambda *_, **__: None,
                    ct_fn=lambda c, a: [], dns_fn=lambda c, a: [],
                    ip_fn=lambda ip: [], dom_fn=lambda domain: [],
                    brute=False, wb=False,
                )
        finally:
            sources.REGISTRY[:] = original_registry


if __name__ == "__main__":
    unittest.main()
