# aegis/tentacles/base.py
"""Base class and common utilities for all tentacles.

The :class:`BaseTentacle` defines the minimal API required by the engine:

* ``name`` – unique string identifier (used by the engine registry)
* ``mode`` – ``passive`` or ``active`` – classifies the collector.
* ``requires_scope`` – legacy compatibility metadata; it never authorizes
  or blocks execution.
* ``run`` – the method that performs the work. It receives the target (e.g.
  domain or IP) and returns a mapping of observation key/value pairs.

The base class also implements helper methods for database interaction and
logging.  Concrete tentacles should subclass it and only override ``run``.
"""

from __future__ import annotations

import abc
import logging
from typing import Any, Dict

from ..db import insert_observation

log = logging.getLogger("aegis.tentacles.base")

class BaseTentacle(abc.ABC):
    """Abstract tentacle interface.

    Parameters
    ----------
    engine
        Reference to the :class:`aegis.engine.AEGISEngine` instance.
    """

    #: Human‑readable name – used by the engine registry.
    name: str = "base"
    #: ``passive`` or ``active`` – classifies the collector for reporting.
    mode: str = "passive"
    #: Legacy classification flag; it does not gate or authorize execution.
    requires_scope: bool = False

    def __init__(self, engine: "aegis.engine.AEGISEngine") -> None:
        self.engine = engine
        self.db = engine.db if engine is not None else None
        self.config = engine.config if engine is not None else {}
        self.log = log.getChild(self.name)

    @abc.abstractmethod
    def run(self, target: Any) -> Dict[str, Any]:
        """Execute the tentacle against *target*.

        The return value is a mapping that will be persisted as observations.
        Keys are arbitrary strings describing the observation, e.g.
        ``"dns_a"`` or ``"tls_subject"``.
        """

    def record(self, asset_id: int, source: str, observations: Dict[str, Any]) -> None:
        """Persist changed observations and refresh confirmation timestamps."""
        for key, value in observations.items():
            insert_observation(
                self.db, asset_id, source, key, value,
                source_class=self.mode,
            )
        self.db.commit()

# End of file
