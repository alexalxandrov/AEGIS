# aegis/tentacles/base.py
"""Base class and common utilities for all tentacles.

The :class:`BaseTentacle` defines the minimal API required by the engine:

* ``name`` – unique string identifier (used by the engine registry)
* ``mode`` – ``passive`` or ``active`` – determines if the tentacle may be
  executed against assets that are not ``VERIFIED``.
* ``requires_scope`` – if ``True`` the engine will skip the tentacle for
  assets that are not in scope.
* ``run`` – the method that performs the work. It receives the target (e.g.
  domain or IP) and returns a mapping of observation key/value pairs.

The base class also implements helper methods for database interaction and
logging.  Concrete tentacles should subclass it and only override ``run``.
"""

from __future__ import annotations

import abc
import logging
from typing import Any, Dict

from ..db import connect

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
    #: ``passive`` or ``active`` – determines if the tentacle is allowed to
    #: run on non‑VERIFIED assets.
    mode: str = "passive"
    #: If ``True`` the tentacle is executed only for assets that are in
    #: scope (``VERIFIED``).  Default is ``False`` to preserve backwards
    #: compatibility.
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
        """Persist observations in the database.

        Parameters
        ----------
        asset_id
            Primary key of the asset.
        source
            The tentacle name – used for filtering in later stages.
        observations
            Mapping of key → value to be inserted.
        """
        for key, value in observations.items():
            self.db.execute(
                "INSERT OR REPLACE INTO observation (asset_id, source, key, value) VALUES (?, ?, ?, ?)",
                (asset_id, source, key, str(value)),
            )
        self.db.commit()

# End of file
