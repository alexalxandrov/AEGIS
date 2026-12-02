#!/usr/bin/env python3
"""Safe local entry point for AEGIS.

By default only passive collectors are executed. Active collectors are added
with --active, but the engine still refuses every asset not marked VERIFIED.
Loopback addresses are explicitly recorded as operator self-assets.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import time
from pathlib import Path
from tempfile import mkstemp
from typing import Any

from aegis import config, db, scope
from aegis.engine import AEGISEngine
from aegis.tentacles import (
    ActiveDNSBruteTentacle,
    BGP,
    CrawlerTentacle,
    CTLogsTentacle,
    DNSTentacle,
    HTTPTentacle,
    PortScanTentacle,
    RDAPTentacle,
    TLSTentacle,
    WHOISTentacle,
)

PASSIVE_TENTACLES = (
    DNSTentacle,
    WHOISTentacle,
    RDAPTentacle,
    CTLogsTentacle,
    BGP,
)
ACTIVE_TENTACLES = (
    ActiveDNSBruteTentacle,
    PortScanTentacle,
    TLSTentacle,
    HTTPTentacle,
    CrawlerTentacle,
)


def _data_path() -> Path:
    directory = Path(os.environ.get("AEGIS_DATA", str(config.DATA_DIR))).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    # Keep db.connect() without an explicit path aligned with runtime overrides.
    config.DATA_DIR = directory
    config.DB_PATH = directory / "aegis.db"
    return config.DB_PATH


def _ensure_database() -> None:
    connection = db.connect(_data_path())
    connection.close()


def _ensure_organization(conn, name: str = "Local") -> int:
    if not name or not name.strip():
        raise ValueError("Organization name cannot be empty")
    conn.execute(
        "INSERT OR IGNORE INTO organization(name,created) VALUES(?,?)",
        (name.strip(), time.time()),
    )
    row = conn.execute(
        "SELECT id FROM organization WHERE name=?", (name.strip(),)
    ).fetchone()
    conn.commit()
    if row is None:
        raise RuntimeError("Could not create or load organization")
    return int(row["id"])


def _is_loopback(target: str) -> bool:
    try:
        return ipaddress.ip_address(target).is_loopback
    except ValueError:
        return False


def generate_default_plan(target: str, include_active: bool = False) -> Path:
    """Create a temporary, passive-by-default plan for compatibility."""
    classes = PASSIVE_TENTACLES + (ACTIVE_TENTACLES if include_active else ())
    plan = {
        "name": "starter",
        "steps": [{"tentacle": cls.name, "target": target} for cls in classes],
    }
    fd, filename = mkstemp(prefix="aegis-plan-", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(plan, handle, ensure_ascii=False, indent=2)
    return Path(filename)


def main(
    targets: str | list[str] | tuple[str, ...],
    *,
    active: bool = False,
    no_llm: bool = False,
    organization: str = "Local",
) -> dict[str, Any]:
    """Run passive discovery for targets; active work remains scope-gated."""
    target_list = [targets] if isinstance(targets, str) else list(targets)
    target_list = [str(value).strip() for value in target_list if str(value).strip()]
    if not target_list:
        raise ValueError("At least one target is required")

    db_path = _data_path()
    engine = AEGISEngine(db_path=db_path, org_name=organization)
    stats: dict[str, Any] = {
        "organization": organization,
        "targets": {},
        "passive_succeeded": 0,
        "active_succeeded": 0,
        "active_denied_or_failed": 0,
    }
    try:
        for target in target_list:
            asset_id = engine.get_or_create_asset_id(target, scope_state=scope.CANDIDATE)
            if _is_loopback(target):
                scope.set_scope(
                    engine.db, asset_id, scope.VERIFIED,
                    actor="operator", method="self",
                    note="Loopback target on the operator's own machine",
                )
            current = engine.db.execute(
                "SELECT kind,scope FROM asset WHERE id=?", (asset_id,)
            ).fetchone()
            engine.db.execute(
                """INSERT INTO seed(org_id,kind,value,verified,created)
                   VALUES(?,?,?,?,?) ON CONFLICT(org_id,kind,value)
                   DO UPDATE SET verified=MAX(seed.verified,excluded.verified)""",
                (
                    engine.org_id, current["kind"], target,
                    int(current["scope"] == scope.VERIFIED), time.time(),
                ),
            )
            engine.db.commit()
            target_stats = {"asset_id": asset_id, "scope": current["scope"], "passive": [], "active": []}
            for tentacle_cls in PASSIVE_TENTACLES:
                ok = engine.run_step({"tentacle": tentacle_cls.name, "target": target})
                target_stats["passive"].append({"name": tentacle_cls.name, "ok": ok})
                stats["passive_succeeded"] += int(ok)
            if active:
                for tentacle_cls in ACTIVE_TENTACLES:
                    ok = engine.run_step({"tentacle": tentacle_cls.name, "target": target})
                    target_stats["active"].append({"name": tentacle_cls.name, "ok": ok})
                    if ok:
                        stats["active_succeeded"] += 1
                    else:
                        stats["active_denied_or_failed"] += 1
            stats["targets"][target] = target_stats

        print(json.dumps(stats, ensure_ascii=False, indent=2))
        if not no_llm:
            from aegis.ai_analyst import ask
            print("\nAI Analyst:")
            analysis = ask(
                engine.db, engine.org_id,
                "Суммируй подтверждённые изменения и наблюдения. Каждое утверждение должно иметь ссылки на реальные ID.",
            )
            print(analysis.get("answer", "Анализ не получен."))
            print("Citations:", json.dumps(analysis.get("cites", []), ensure_ascii=False))
        return stats
    finally:
        engine.db.close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run safe passive AEGIS discovery; active collectors require VERIFIED scope."
    )
    parser.add_argument("targets", nargs="+", help="IP addresses or domain names")
    parser.add_argument("--org", default="Local", help="Organization profile name")
    parser.add_argument(
        "--active", action="store_true",
        help="Include active collectors; targets still must already be VERIFIED",
    )
    parser.add_argument("--no-llm", action="store_true", help="Do not contact local Ollama")
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    try:
        main(args.targets, active=args.active, no_llm=args.no_llm, organization=args.org)
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        raise SystemExit(130)
    except Exception as exc:
        print(f"AEGIS failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
