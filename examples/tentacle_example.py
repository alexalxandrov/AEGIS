"""Safe, no-op example for implementing a new AEGIS tentacle.

This file is intentionally outside aegis/tentacles so the engine does not
auto-register it in production. Import and register it explicitly in a local
test when experimenting with the contract.
"""
from typing import Any

from aegis.tentacles.base import BaseTentacle


class ExampleTentacle(BaseTentacle):
    name = "example_template"
    mode = "passive"

    def run(self, target: Any) -> dict[str, Any]:
        """Return observation fields; this example deliberately does no I/O."""
        return {}
