import unittest
from aegis import db, store, digest
class T(unittest.TestCase):
    def setUp(self):
        self.c = db.connect(":memory:"); a, _ = store.upsert_asset(self.c, 1, "ip", "45.33.32.156")
        store.observe(self.c, a, "intel", "internetdb", {"ports": [22, 80]})
    def test_validate(self):
        f = {"F1": "[info] PORTS_SEEN: 45.33.32.156: порты [22, 80]"}
        d = {"items": [{"text": "Открыты порты 22 и 80 на 45.33.32.156", "severity": "info", "cites": ["F1"]},
                       {"text": "Открыт порт 3389 на 45.33.32.156", "severity": "high", "cites": ["F1"]},
                       {"text": "Без ссылки", "severity": "low", "cites": []},
                       {"text": "Левый факт", "severity": "low", "cites": ["F9"]}], "next_steps": []}
        items, steps, dropped = digest.validate(d, f); self.assertEqual(len(items), 1); self.assertEqual(dropped, 3)
    def test_make_llm_and_fallback(self):
        good = lambda s, u: {"summary": "Один IP.", "items": [{"text": "Порты 22 и 80 открыты", "severity": "info", "cites": ["F1"]}], "next_steps": []}
        self.assertIn("Проверка", digest.make(self.c, 1, 48, llm_fn=good))
        def bad(s, u): raise OSError()
        self.assertIn("LLM недоступна", digest.make(self.c, 1, 48, llm_fn=bad))
        self.assertIn("без LLM", digest.make(self.c, 1, 48, use_llm=False))

class T2(unittest.TestCase):
    def test_severity_cap(self):
        f = {"F1": "[info] PORTS_SEEN: 1.2.3.4: порты [31337]"}
        items, _, _ = digest.validate({"items": [{"text": "Порт 31337 на 1.2.3.4", "severity": "critical", "cites": ["F1"]}]}, f)
        self.assertEqual(items[0]["severity"], "info")
if __name__ == "__main__": unittest.main()


class T3(unittest.TestCase):
    def test_severity_cannot_be_amplified_by_a_more_severe_second_citation(self):
        facts = {
            "F1": "[critical] CERT_EXPIRED: certificate expired",
            "F2": "[info] DNS_NOTE: ordinary DNS observation",
        }
        data = {
            "items": [{
                "text": "Certificate expired",
                "severity": "critical",
                "cites": ["F1", "F2"],
            }],
            "next_steps": [],
        }
        items, _, dropped = digest.validate(data, facts)
        self.assertEqual(dropped, 0)
        self.assertEqual(items[0]["severity"], "info")

    def test_unsupported_entities_and_malformed_items_are_dropped(self):
        facts = {"F1": "[info] DNS_NEW: example.test points to 192.0.2.1"}
        data = {
            "items": [
                {"text": "The host example.test is observed", "severity": "info", "cites": ["F1"]},
                {"text": "The host admin.example.test is observed", "severity": "high", "cites": ["F1"]},
                None,
            ],
            "next_steps": [],
        }
        items, _, dropped = digest.validate(data, facts)
        self.assertEqual(len(items), 1)
        self.assertEqual(dropped, 2)

    def test_summary_with_unobserved_host_is_rejected(self):
        facts = {"F1": "[info] DNS_NEW: example.test points to 192.0.2.1"}
        self.assertEqual(
            digest._safe_summary("admin.example.test is exposed", facts),
            "",
        )
