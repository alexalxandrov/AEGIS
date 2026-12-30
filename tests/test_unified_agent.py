import json
import sqlite3
from types import SimpleNamespace

import pytest

from aegis.agent import (
    SYSTEM_PROMPT,
    UnifiedOllamaAgent,
    validate_target,
)


class PassiveCollector:
    name = "passive_test"
    mode = "passive"
    requires_scope = False


class ActiveCollector:
    name = "active_test"
    mode = "active"
    requires_scope = True


class FakeEngine:
    org_id = 1
    registered = {
        "passive_test": PassiveCollector,
        "active_test": ActiveCollector,
    }

    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.execute(
            "CREATE TABLE asset(id INTEGER PRIMARY KEY, org_id INTEGER, kind TEXT, value TEXT, scope TEXT)"
        )
        self.db.execute(
            """CREATE TABLE ai_analysis(
               id INTEGER PRIMARY KEY, org_id INTEGER, kind TEXT, question TEXT,
               answer TEXT, cites_json TEXT, model TEXT, created REAL
            )"""
        )
        self.db.execute(
            """CREATE TABLE finding(
               id INTEGER PRIMARY KEY, asset_id INTEGER, kind TEXT, severity TEXT,
               state TEXT, text TEXT
            )"""
        )
        self.calls = []

    @staticmethod
    def _kind(value):
        return "ip" if value.count(".") == 3 and value[0].isdigit() else "domain"

    def run_step(self, step):
        self.calls.append(dict(step))
        return True


def test_system_prompt_requires_russian_and_untrusted_evidence():
    assert "только на русском языке" in SYSTEM_PROMPT
    assert "недоверенные доказательства" in SYSTEM_PROMPT
    assert "пассивный сбор" in SYSTEM_PROMPT


def test_validate_target_accepts_ip_and_domain():
    assert validate_target("Example.COM.") == "example.com"
    assert validate_target("192.0.2.10") == "192.0.2.10"
    assert validate_target("2001:db8::1") == "2001:db8::1"


@pytest.mark.parametrize("value", [
    "https://example.com",
    "example.com/path",
    "example.com/../other",
    "*.example.com",
    "",
])
def test_validate_target_rejects_urls_paths_wildcards_and_empty(value):
    with pytest.raises(ValueError):
        validate_target(value)


def test_passive_collection_only_runs_for_operator_supplied_targets():
    engine = FakeEngine()
    agent = UnifiedOllamaAgent(engine, ["example.com"])
    result = agent.collect_passive("example.com")
    assert result["ok"] is True
    assert engine.calls == [{"tentacle": "passive_test", "target": "example.com"}]
    with pytest.raises(ValueError):
        agent.collect_passive("other.example")


def test_active_collection_requires_explicit_flag_and_verified_scope():
    engine = FakeEngine()
    engine.db.execute(
        "INSERT INTO asset(id,org_id,kind,value,scope) VALUES(1,1,'domain','example.com','CANDIDATE')"
    )
    engine.db.commit()

    blocked = UnifiedOllamaAgent(engine, ["example.com"], allow_active=False)
    assert blocked.run_active_collector("example.com", "active_test")["ok"] is False
    assert engine.calls == []

    enabled = UnifiedOllamaAgent(engine, ["example.com"], allow_active=True)
    candidate = enabled.run_active_collector("example.com", "active_test")
    assert candidate["ok"] is False
    assert engine.calls == []

    engine.db.execute("UPDATE asset SET scope='VERIFIED' WHERE id=1")
    engine.db.commit()
    verified = enabled.run_active_collector("example.com", "active_test")
    assert verified["ok"] is True
    assert engine.calls == [{"tentacle": "active_test", "target": "example.com"}]


def test_unified_agent_final_report_keeps_only_claims_with_org_scoped_citations():
    engine = FakeEngine()
    engine.db.executemany(
        "INSERT INTO asset(id,org_id,kind,value,scope) VALUES(?,?,?,?,?)",
        [
            (1, 1, "domain", "example.com", "CANDIDATE"),
            (2, 2, "domain", "foreign.example", "CANDIDATE"),
        ],
    )
    engine.db.commit()
    agent = UnifiedOllamaAgent(engine, ["example.com"])
    raw = json.dumps({
        "claims": [
            {
                "text": "example.com is present in the inventory.",
                "kind": "fact",
                "cites": ["asset:1"],
            },
            {
                "text": "A foreign asset belongs to this organization.",
                "kind": "fact",
                "cites": ["asset:2"],
            },
            {
                "text": "The service is vulnerable.",
                "kind": "fact",
                "cites": [],
            },
            {
                "text": "An unrelated hypothesis.",
                "kind": "unsupported-kind",
                "cites": ["asset:1"],
            },
        ],
        "insufficient": False,
    })

    answer = agent._validated_final_report("Summarize assets", raw)

    assert "example.com is present in the inventory." in answer
    assert "foreign asset" not in answer
    assert "service is vulnerable" not in answer
    assert "unrelated hypothesis" not in answer
    assert "Неподтверждённые утверждения/ссылки исключены" in answer
    saved = engine.db.execute("SELECT * FROM ai_analysis").fetchone()
    assert saved is not None
    assert json.loads(saved["cites_json"]) == ["asset:1"]
    assert "example.com is present" in saved["answer"]


def test_unified_agent_fails_closed_for_free_form_final_text():
    engine = FakeEngine()
    engine.db.execute(
        "INSERT INTO asset(id,org_id,kind,value,scope) VALUES(1,1,'domain','example.com','CANDIDATE')"
    )
    engine.db.commit()
    agent = UnifiedOllamaAgent(engine, ["example.com"])

    answer = agent._validated_final_report(
        "Summarize assets", "The organization has no vulnerabilities."
    )

    assert "не прошёл проверку формата доказательств" in answer
    saved = engine.db.execute("SELECT * FROM ai_analysis").fetchone()
    assert saved is not None
    assert json.loads(saved["cites_json"]) == []


def test_unified_agent_think_and_act_uses_claim_validator():
    engine = FakeEngine()
    engine.db.execute(
        "INSERT INTO asset(id,org_id,kind,value,scope) VALUES(1,1,'domain','example.com','CANDIDATE')"
    )
    engine.db.commit()
    agent = UnifiedOllamaAgent(engine, ["example.com"])
    agent._chat = lambda _messages: {
        "message": {
            "content": json.dumps({
                "claims": [{
                    "text": "example.com is an inventoried domain.",
                    "kind": "fact",
                    "cites": ["asset:1"],
                }],
                "insufficient": False,
            })
        }
    }

    answer = agent.think_and_act("Summarize the organization")

    assert "example.com is an inventoried domain." in answer
    assert "asset:1" in answer


def test_tool_call_arguments_are_normalised():
    name, args = UnifiedOllamaAgent._normalise_call({
        "function": {"name": "list_assets", "arguments": '{"limit": 10}'}
    })
    assert name == "list_assets"
    assert args == {"limit": 10}
