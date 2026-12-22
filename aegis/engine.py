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
        asset_id = self.get_or_create_asset_id(target)
        is_active = (
            getattr(tentacle_cls, "mode", "passive") == "active"
            or bool(getattr(tentacle_cls, "requires_scope", False))
        )
        if is_active:
            try:
                # Enforce scope at the execution boundary, not only in CLI/UI
                # callers. This also protects jobs and future integrations.
                target = scope.require_active(
                    self.db,
                    asset_id,
                    ai_decision="neural_engine",
                    action=f"tentacle:{name}",
                )
            except scope.ScopeDenied as exc:
                self.db.commit()  # persist the denied action-log entry
                log.warning("Blocked active collector %s: %s", name, exc)
                return False

        tentacle = tentacle_cls(self)
        log.info("Running %s (%s) on %s", name, "active" if is_active else "passive", target)
        
        # Retry-механика для блокировок БД - пробуем несколько раз
        max_retries = 3
        retry_delay = 0.5
        
        success = False
        for attempt in range(max_retries):
            try:
                observations = tentacle.run(target)
                source_class = "active" if is_active else "passive"
                break  # Успешное выполнение
            
            except sqlite3.OperationalError as e:
                error_msg = str(e).lower()
                if "database is locked" in error_msg and attempt < max_retries - 1:
                    log.warning("Database locked, retrying (%d/%d): %s", 
                                attempt + 1, max_retries, str(e)[:200])
                    time.sleep(retry_delay)
                else:
                    log.error("Database error after %d retries: %s", 
                              max_retries, str(e)[:200])
                raise
        
        # Используем отдельное подключение для изоляции операций записи
        commit_conn = sqlite3.connect(
            str(self.db), timeout=60.0, check_same_thread=False,
            detect_types=sqlite3.PARSE_DECLTYPES, isolation_level="DEFERRED"
        )
        commit_conn.row_factory = sqlite3.Row
        
        # Инициализировать схему для нового подключения
        from .db import init_schema
        try:
            commit_conn.execute("PRAGMA foreign_keys=OFF")
            init_schema(commit_conn)
            commit_conn.execute("PRAGMA foreign_keys=ON")
        except Exception as e:
            log.debug("Schema initialization skipped (may already exist): %s", e)
        
        try:
            for key, value in observations.items():
                insert_observation(
                    commit_conn, asset_id, name, str(key), value,
                    source_class=source_class,
                )
            
            # Обновляем активный статус в основном подключении с retry
            update_success = False
            for _ in range(max_retries):
                try:
                    self.db.execute(
                        "UPDATE asset SET last_seen=?,is_alive=1 WHERE id=?",
                        (time.time(), asset_id),
                    )
                    self.db.commit()
                    update_success = True
                    break
                except sqlite3.OperationalError as e:
                    if "database is locked" in str(e).lower():
                        log.debug("Update skipped (db locked): %s", e)
                        continue
                    raise
            
            return True
            
        finally:
            commit_conn.close()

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
