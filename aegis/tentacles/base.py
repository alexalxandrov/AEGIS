# aegis/tentacles/base.py
"""Base class and common utilities for all tentacles.

The :class:`BaseTentacle` defines the minimal API required by the engine:

* ``name`` – unique string identifier (used by the engine registry)
* ``mode`` – ``passive`` or ``active`` – classifies the collector.
* ``requires_scope`` / legacy ``active`` – classify operations that must pass
  the engine VERIFIED-scope authorization check.
* ``run`` – the method that performs the work. It receives the target (e.g.
  domain or IP) and returns a mapping of observation key/value pairs.

The base class also implements helper methods for database interaction and
logging.  Concrete tentacles should subclass it and only override ``run``.
"""

from __future__ import annotations

import abc
import logging
from enum import Enum
from typing import Any, Dict

from ..db import insert_observation

log = logging.getLogger("aegis.tentacles.base")


class SourceHealth(Enum):
    """Health status of a tentacle source."""
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"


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
    #: Marks a collector that requires the engine VERIFIED-scope gate.
    requires_scope: bool = False
    #: Compatibility flag for older tentacles that used active = True.
    active: bool = False
    #: Reviewed evidence provenance group; None means it cannot raise confidence.
    evidence_class: str | None = None
    #: Evidence strength for asset existence (0..1); not a calibrated probability.
    evidence_confidence: float = 0.5
    #: Direct evidence strength that the asset belongs to this organization (0..1).
    attribution_confidence: float = 0.0

    def __init__(self, engine: "aegis.engine.AEGISEngine" = None) -> None:
        self.engine = engine
        self.db = engine.db if engine is not None else None
        self.config = engine.config if engine is not None else {}
        self.log = log.getChild(self.name)

    def run(self, target: Any) -> Dict[str, Any]:
        """Execute the tentacle against *target*.

        The base implementation returns an empty observation mapping; subclasses
        must override this method to perform actual work.
        """
        return {}

    def record(self, asset_id: int, source: str, observations: Dict[str, Any]) -> None:
        """Persist changed observations and refresh confirmation timestamps."""
        for key, value in observations.items():
            insert_observation(
                self.db, asset_id, source, key, value,
                source_class=self.mode,
                evidence_class=self.evidence_class,
                confidence=self.evidence_confidence,
                attribution_confidence=self.attribution_confidence,
            )
        self.db.commit()

    def health(self) -> SourceHealth:
        """Return the health status of this tentacle source.

        Returns ``SourceHealth.HEALTHY`` for a functioning source, ``DEGRADED``
        when limits have been exhausted or the source is unstable, and
        ``UNKNOWN`` otherwise.
        """
        return SourceHealth.HEALTHY

# End of file
