"""Compatibility exports for the canonical AEGIS tentacle contract.

The supported interface lives in aegis.tentacles.base: subclasses implement
run(target) and return a mapping of observation key/value pairs. The former
run(conn, asset) -> list shape is obsolete and is not consumed by the Engine.
"""
from .tentacles.base import BaseTentacle, SourceHealth

# Keep the historical import path while ensuring there is only one interface.
Tentacle = BaseTentacle


class Example(Tentacle):
    """No-op passive tentacle demonstrating the current contract."""

    name = "example"
    mode = "passive"

    def run(self, target):
        """Return no observations and perform no network or database I/O."""
        return {}


__all__ = ["BaseTentacle", "SourceHealth", "Tentacle", "Example"]
