from __future__ import annotations

import ipaddress

from aegis import db, scope
from aegis.agent import UnifiedOllamaAgent, _ensure_monitoring_schedules


class _Engine:
    def __init__(self, connection):
        self.db = connection
        self.org_id = 1
        self.registered = {}

    @staticmethod
    def _kind(value):
        try:
            ipaddress.ip_address(value)
            return "ip"
        except ValueError:
            return "domain"

    def get_or_create_asset_id(self, value):
        kind = self._kind(value)
        row = self.db.execute(
            "SELECT id FROM asset WHERE org_id=? AND kind=? AND value=?",
            (self.org_id, kind, value),
        ).fetchone()
        if row:
            return int(row["id"])
        asset_id, _ = db.insert_asset(
            self.db, self.org_id, kind, value, scope.CANDIDATE
        )
        return int(asset_id)


def _engine():
    connection = db.connect(":memory:")
    connection.execute(
        "INSERT INTO organization(id,name,created) VALUES(1,'Agent scheduler test',1)"
    )
    connection.commit()
    return _Engine(connection)


def test_agent_creates_one_durable_domain_schedule_and_preserves_operator_settings():
    engine = _engine()
    try:
        first = _ensure_monitoring_schedules(
            engine, ["example.com"], cadence_tier="high"
        )
        assert len(first["created"]) == 1
        assert first["created"][0]["cadence_tier"] == "high"
        assert first["created"][0]["mode"] == "passive"

        second = _ensure_monitoring_schedules(
            engine, ["example.com"], cadence_tier="critical"
        )
        assert second["created"] == []
        assert len(second["existing"]) == 1
        assert second["existing"][0]["cadence_tier"] == "high"

        schedule = engine.db.execute(
            "SELECT cadence_tier,mode,enabled FROM monitoring_schedule"
        ).fetchone()
        assert tuple(schedule) == ("high", "passive", 1)
    finally:
        engine.db.close()


def test_agent_preserves_disabled_and_out_of_scope_state_while_scheduling_ip_assets():
    engine = _engine()
    try:
        disabled_id, _ = db.insert_asset(
            engine.db, 1, "domain", "disabled.example", scope.CANDIDATE
        )
        excluded_id, _ = db.insert_asset(
            engine.db, 1, "domain", "excluded.example", scope.OUT_OF_SCOPE
        )
        engine.db.commit()

        from aegis import jobs
        jobs.create_monitoring_schedule(
            engine.db, 1, disabled_id, cadence_tier="standard", mode="passive"
        )
        engine.db.execute(
            "UPDATE monitoring_schedule SET enabled=0 WHERE asset_id=?",
            (disabled_id,),
        )
        engine.db.commit()

        result = _ensure_monitoring_schedules(
            engine,
            ["disabled.example", "excluded.example", "192.0.2.10"],
        )
        assert len(result["created"]) == 1
        assert result["created"][0]["mode"] == "passive"
        assert len(result["existing"]) == 1
        assert result["disabled"] == ["disabled.example"]
        assert result["out_of_scope"] == ["excluded.example"]
        assert result["unsupported"] == []
        ip_schedule = engine.db.execute(
            """SELECT s.sources_json FROM monitoring_schedule s
               JOIN asset a ON a.id=s.asset_id WHERE a.kind='ip'"""
        ).fetchone()
        import json
        assert json.loads(ip_schedule["sources_json"]) == [
            "dns", "local_ip2asn", "local_rir_stats", "local_geoip", "public_feeds"
        ]
        assert engine.db.execute(
            "SELECT COUNT(*) FROM monitoring_schedule"
        ).fetchone()[0] == 2
    finally:
        engine.db.close()


def test_scheduler_mode_removes_direct_passive_collection_tool():
    engine = _engine()
    try:
        agent = UnifiedOllamaAgent(
            engine, ["example.com"], allow_passive_collection=False
        )
        tool_names = {
            item["function"]["name"] for item in agent.tools
        }
        assert "collect_passive" not in tool_names
        assert agent.execute_tool(
            "collect_passive", {"target": "example.com"}
        )["ok"] is False
    finally:
        engine.db.close()
