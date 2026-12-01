# starter.py
#!/usr/bin/env python3
"""Entry point for running AEGIS locally.

The script accepts a target (IP or domain) as a positional argument and
executes a pre‑defined *default* plan that runs all built‑in tentacles.
The plan is generated on the fly – no separate JSON file is required.

Usage:
    python3 starter.py <target>

The script prints a concise live log to the console and stores all data in
the local SQLite database.
"""

import json
import logging
import sys
from pathlib import Path
from tempfile import mkstemp
import os
from typing import Dict, Any

from aegis.engine import AEGISEngine
from aegis.ai_analyst import ask
from aegis.tentacles import DNSTentacle, WHOISTentacle, RDAPTentacle, PortScanTentacle, TLSTentacle, HTTPTentacle, CrawlerTentacle, CTLogsTentacle, BGP, ActiveDNSBruteTentacle

log = logging.getLogger("starter")
logging.basicConfig(level=logging.DEBUG, format="[%(asctime)s] %(levelname)s %(message)s")

# ---------------------------------------------------------------------------
# Helper: create a temporary plan file that runs all tentacles
# ---------------------------------------------------------------------------

def generate_default_plan(target: str) -> Path:
    steps: list[Dict[str, Any]] = []
    for tentacle_cls in [DNSTentacle, WHOISTentacle, RDAPTentacle, PortScanTentacle, TLSTentacle, HTTPTentacle, CrawlerTentacle, CTLogsTentacle, BGP, ActiveDNSBruteTentacle]:
        steps.append({"tentacle": tentacle_cls.name, "target": target})
    plan = {"name": "default", "steps": steps}
    fd, path = mkstemp(suffix=".json", prefix="aegis_plan_")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(plan, fh, indent=2)
    os.close(fd)
    return Path(path)

# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 starter.py <target>")
        sys.exit(1)
    target = sys.argv[1]
    engine = AEGISEngine()
    log.debug("Created AEGISEngine instance")
    plan_path = generate_default_plan(target)
    log.debug("Generated plan file %s", plan_path)
    try:
        log.debug("Executing plan %s for target %s", plan_path.name, target)
        engine.run_plan(plan_path)
        print("\nAI Analysis:")
        asset_id = engine.get_or_create_asset_id(target)
        res = ask(engine.db, 1, "Сначала проанализируй результат порт‑сканирования. Затем, если есть изменения, опиши их.")
        # Insert a finding into the database
        engine.add_finding(asset_id, "analysis", res.get("answer"), json.dumps(res.get("cites", [])), 0.0)
        print(res.get("answer"))
        print("Cites:", res.get("cites"))


    finally:
        plan_path.unlink(missing_ok=True)
        log.debug("Deleted temporary plan file %s", plan_path)

from aegis.ai_analyst import ask

