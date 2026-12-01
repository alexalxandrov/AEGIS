# aegis/engine.py
"""Central orchestration engine.

The engine loads a *plan* – a JSON description of the sequence of
steps to execute.  Each step specifies the tentacle name, the target
(value) and optional arguments.

During execution the engine resolves the tentacle class, creates an
instance and calls :meth:`BaseTentacle.run`.  The returned mapping of
``key → value`` is persisted as observations.

The engine is deliberately lightweight – it keeps a single database
connection open, performs minimal logging and exposes a small public API
that is used by the CLI.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Tuple

import sqlite3

from .config import MAX_WORKERS
from .db import connect, init_schema, insert_asset, insert_observation
from .tentacles import BaseTentacle
import importlib
import pkgutil

log = logging.getLogger("aegis.engine")

# ---------------------------------------------------------------------------
# Engine implementation
# ---------------------------------------------------------------------------
class AEGISEngine:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db = connect(db_path)
        init_schema(self.db)
        self.registered: Dict[str, type[BaseTentacle]] = {}
        package = importlib.import_module("aegis.tentacles")
        for _, modname, _ in pkgutil.iter_modules(package.__path__):
            module = importlib.import_module(f"aegis.tentacles.{modname}")
            for attr in dir(module):
                cls = getattr(module, attr)
                if isinstance(cls, type) and issubclass(cls, BaseTentacle) and cls is not BaseTentacle:
                    self.register_tentacle(cls.name, cls)
        self.config = {}

    # ------------------------------------------------------------------
    # Tentacle registry
    # ------------------------------------------------------------------
    def register_tentacle(self, name: str, cls: type[BaseTentacle]) -> None:
        if name in self.registered:
            raise ValueError(f"Tentacle {name} already registered")
        self.registered[name] = cls

    def _get_tentacle(self, name: str) -> type[BaseTentacle]:
        if name not in self.registered:
            raise KeyError(f"Unknown tentacle {name}")
        return self.registered[name]

    # ------------------------------------------------------------------
    # Plan handling
    # ------------------------------------------------------------------
    def load_plan(self, plan_path: Path | str) -> Dict[str, Any]:
        plan_path = Path(plan_path)
        with plan_path.open("r", encoding="utf-8") as fh:
            plan = json.load(fh)
        return plan

    # ------------------------------------------------------------------
    # Asset helpers
    # ------------------------------------------------------------------
    def _ensure_asset(self, org_id: int, kind: str, value: str, scope: str | None = None) -> Tuple[int, bool]:
        return insert_asset(self.db, org_id, kind, value, scope)

    def get_or_create_asset_id(self, value: str, scope: str = "VERIFIED") -> int:
        """Return the ID of an asset, inserting it if it does not exist."""
        asset_id, _ = self._ensure_asset(1, "asset", value, scope)
        return asset_id

    def add_finding(self, asset_id: int, type_: str, description: str, evidence: str, confidence: float = 0.0) -> None:
        """Insert a finding into the database."""
        self.db.execute(
            "INSERT INTO finding (asset_id, kind, text) VALUES (?, ?, ?)",
            (asset_id, type_, description),
        )
        self.db.commit()

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------
    def run_step(self, step: Dict[str, Any]) -> None:
        name = step["tentacle"]
        target = step["target"]
        args = step.get("args", {})
        kwargs = step.get("kwargs", {})

        tentacle_cls = self._get_tentacle(name)
        tentacle = tentacle_cls(self)
        log.info("Running %s on %s", name, target)
        try:
            obs = tentacle.run(target)
        except Exception as e:
            log.exception("Tentacle %s failed on %s", name, target)
            return
        # Store observations
        asset_id, _ = self._ensure_asset(org_id=1, kind="asset", value=target, scope="VERIFIED")
        for key, value in obs.items():
            insert_observation(self.db, asset_id, name, key, value)

    def run_plan(self, plan_path: Path | str) -> None:
        plan = self.load_plan(plan_path)
        steps = plan.get("steps", [])
        for step in steps:
            self.run_step(step)

# End of file
