"""Execution engine for operator-selected passive and active AEGIS collectors."""
from __future__ import annotations

import importlib
import ipaddress
import json
import logging
import pkgutil
import time
from pathlib import Path
from typing import Any

from . import scope
from .db import connect, init_schema, insert_asset, insert_observation
from .tentacles import BaseTentacle

log = logging.getLogger("aegis.engine")


class AEGISEngine:
    """Run registered collectors against persisted assets.

    Passive collectors can inspect candidate inventory. Active collectors require
    a VERIFIED asset and are checked again immediately before execution.
    """

    def __init__(
        self, db_path: Path | str | None = None, org_name: str = "Local"
    ) -> None:
        self.db = connect(db_path)
        init_schema(self.db)
        self.config: dict[str, Any] = {}
        self.registered: dict[str, type[BaseTentacle]] = {}
        now = time.time()
        if not org_name or not org_name.strip():
            raise ValueError("Organization name cannot be empty")
        self.db.execute(
            "INSERT OR IGNORE INTO organization(name,created) VALUES(?,?)",
            (org_name.strip(), now),
        )
        row = self.db.execute(
            "SELECT id FROM organization WHERE name=?", (org_name.strip(),)
        ).fetchone()
        self.org_id = int(row["id"])
        package = importlib.import_module("aegis.tentacles")
        for _, module_name, _ in pkgutil.iter_modules(package.__path__):
            module = importlib.import_module(f"aegis.tentacles.{module_name}")
            for attr in vars(module).values():
                if (
                    isinstance(attr, type)
                    and issubclass(attr, BaseTentacle)
                    and attr is not BaseTentacle
                    and getattr(attr, "name", "base") != "base"
                ):
                    if attr.name not in self.registered:
                        self.register_tentacle(attr.name, attr)
                    elif self.registered[attr.name] is not attr:
                        raise ValueError(f"Conflicting tentacle name: {attr.name}")

    def register_tentacle(self, name: str, cls: type[BaseTentacle]) -> None:
        if not name or name in self.registered:
            raise ValueError(f"Tentacle {name!r} is already registered or invalid")
        self.registered[name] = cls

    def _get_tentacle(self, name: str) -> type[BaseTentacle]:
        try:
            return self.registered[name]
        except KeyError as exc:
            raise KeyError(f"Unknown tentacle {name!r}") from exc

    def load_plan(self, plan_path: Path | str) -> dict[str, Any]:
        with Path(plan_path).open("r", encoding="utf-8") as handle:
            plan = json.load(handle)
        if not isinstance(plan, dict) or not isinstance(plan.get("steps", []), list):
            raise ValueError("A plan must be a JSON object containing a steps array")
        return plan

    @staticmethod
    def _kind(value: str) -> str:
        try:
            ipaddress.ip_address(value)
            return "ip"
        except ValueError:
            return "domain"

    def _ensure_asset(
        self, org_id: int, kind: str, value: str, scope_state: str | None = None
    ) -> tuple[int, bool]:
        return insert_asset(self.db, org_id, kind, value, scope_state)

    def get_or_create_asset_id(
        self, value: str, scope_state: str = scope.CANDIDATE,
        org_id: int | None = None,
    ) -> int:
        asset_id, _ = self._ensure_asset(
            org_id or self.org_id, self._kind(value), value, scope_state
        )
        return asset_id

    def add_finding(
        self, asset_id: int, type_: str, description: str,
        evidence: str = "[]", confidence: float = 0.0,
    ) -> int:
        try:
            cites = json.loads(evidence) if isinstance(evidence, str) else evidence
        except (TypeError, json.JSONDecodeError):
            cites = []
        if not isinstance(cites, list):
            cites = []
        # Evidence must exist and belong to the finding's own asset. A caller
        # cannot attach unrelated observation IDs or arbitrary references.
        valid_cites = []
        for candidate in cites:
            if isinstance(candidate, bool):
                continue
            if isinstance(candidate, bool):
                continue
            if isinstance(candidate, int):
                observation_id = candidate
            elif isinstance(candidate, str) and candidate.isdecimal():
                observation_id = int(candidate)
            else:
                continue
            if self.db.execute(
                "SELECT 1 FROM observation WHERE id=? AND asset_id=?",
                (observation_id, asset_id),
            ).fetchone() and observation_id not in valid_cites:
                valid_cites.append(observation_id)
        cursor = self.db.execute(
            """INSERT INTO finding
               (asset_id,kind,type,severity,state,text,description,obs_ids,confidence,created)
               VALUES(?,?,?,'info','open',?,?,?,?,?)""",
            (
                asset_id, type_, type_, description, description,
                json.dumps(valid_cites, ensure_ascii=False), confidence, time.time(),
            ),
        )
        self.db.commit()
        return int(cursor.lastrowid)

    def run_step(self, step: dict[str, Any]) -> bool:
        import sqlite3

        name = step["tentacle"]
        target = str(step["target"]).strip()
        if not target:
            raise ValueError("Tentacle target cannot be empty")

        tentacle_cls = self._get_tentacle(name)
        is_active = (
            getattr(tentacle_cls, "mode", "passive") == "active"
            or bool(getattr(tentacle_cls, "requires_scope", False))
            or bool(getattr(tentacle_cls, "active", False))
        )
        kind = self._kind(target)
        existing_asset = self.db.execute(
            """SELECT id,scope FROM asset
               WHERE org_id=? AND kind=?
                 AND lower(rtrim(value,'.'))=lower(rtrim(? ,'.'))
               LIMIT 1""",
            (self.org_id, kind, target),
        ).fetchone()
        if existing_asset and str(existing_asset["scope"] or "").upper() == scope.OUT_OF_SCOPE:
            try:
                if is_active:
                    scope.require_active(
                        self.db, int(existing_asset["id"]),
                        ai_decision="neural_engine", action=f"tentacle:{name}",
                    )
                else:
                    scope.require_not_out_of_scope(
                        self.db, int(existing_asset["id"]),
                        ai_decision="neural_engine", action=f"tentacle:{name}",
                    )
            except scope.ScopeDenied as exc:
                self.db.commit()
                log.warning("Blocked %s collector %s: %s", "active" if is_active else "passive", name, exc)
                return False

        asset_id = self.get_or_create_asset_id(target)
        # Keep the operator-supplied seed in inventory even if collection fails.
        self.db.commit()

        if not is_active:
            try:
                target = scope.require_not_out_of_scope(
                    self.db,
                    asset_id,
                    ai_decision="neural_engine",
                    action=f"tentacle:{name}",
                )
            except scope.ScopeDenied as exc:
                self.db.commit()
                log.warning("Blocked passive collector %s: %s", name, exc)
                return False

        if is_active:
            try:
                target = scope.require_active(
                    self.db,
                    asset_id,
                    ai_decision="neural_engine",
                    action=f"tentacle:{name}",
                )
                # Persist the authorization decision before performing network I/O.
                self.db.commit()
            except scope.ScopeDenied as exc:
                self.db.commit()
                log.warning("Blocked active collector %s: %s", name, exc)
                return False

        tentacle = tentacle_cls(self)
        source_class = "active" if is_active else "passive"
        log.info("Running %s (%s) on %s", name, source_class, target)

        try:
            observations = tentacle.run(target)
        except Exception:
            log.exception("Tentacle %s failed on %s", name, target)
            self.db.rollback()
            return False

        if not isinstance(observations, dict):
            log.error(
                "Tentacle %s returned %s; expected a mapping of observations",
                name,
                type(observations).__name__,
            )
            return False

        def reports_failure(value: Any) -> bool:
            if isinstance(value, dict):
                if value.get("error"):
                    return True
                for key, item in value.items():
                    if str(key).endswith("_error") and item:
                        return True
                    if key == "scan_status" and str(item).lower() not in {
                        "completed", "ok", "success"
                    }:
                        return True
                    if reports_failure(item):
                        return True
                return False
            if isinstance(value, (list, tuple)):
                return any(reports_failure(item) for item in value)
            if isinstance(value, str):
                candidate = value.strip()
                if candidate.startswith(("{", "[")):
                    try:
                        return reports_failure(json.loads(candidate))
                    except (TypeError, ValueError, json.JSONDecodeError):
                        return False
            return False

        collector_failed = reports_failure(observations)
        savepoint = "aegis_engine_run_step"
        try:
            self.db.execute(f"SAVEPOINT {savepoint}")
            for key, value in observations.items():
                insert_observation(
                    self.db,
                    asset_id,
                    name,
                    str(key),
                    value,
                    source_class=source_class,
                    evidence_class=getattr(tentacle_cls, "evidence_class", None),
                    confidence=getattr(tentacle_cls, "evidence_confidence", 0.5),
                    attribution_confidence=getattr(tentacle_cls, "attribution_confidence", 0.0),
                )
            self.db.execute(
                """UPDATE asset
                   SET last_seen=?, is_alive=CASE WHEN ? THEN 1 ELSE is_alive END
                   WHERE id=?""",
                (time.time(), int(not collector_failed), asset_id),
            )
            self.db.execute(f"RELEASE SAVEPOINT {savepoint}")
            self.db.commit()
        except Exception:
            try:
                self.db.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                self.db.execute(f"RELEASE SAVEPOINT {savepoint}")
            except sqlite3.Error:
                pass
            self.db.rollback()
            log.exception("Could not persist observations for tentacle %s on %s", name, target)
            return False

        if collector_failed:
            log.warning("Tentacle %s reported an incomplete/failed result for %s", name, target)
            return False
        log.info("Tentacle %s persisted %d observation(s) for %s", name, len(observations), target)
        return True

    def run_plan(self, plan_path: Path | str) -> dict[str, int]:
        plan = self.load_plan(plan_path)
        succeeded = blocked_or_failed = 0
        for step in plan.get("steps", []):
            if self.run_step(step):
                succeeded += 1
            else:
                blocked_or_failed += 1
        return {"succeeded": succeeded, "blocked_or_failed": blocked_or_failed}


__all__ = ["AEGISEngine"]
