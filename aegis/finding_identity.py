"""Stable finding identity helpers shared by persistence and change rules."""
from __future__ import annotations

import hashlib
import json
from typing import Any


DEFAULT_RULE_VERSION = "1"


def finding_identity_key(asset_id: int, kind: str, identity: Any = None) -> str:
    """Return a stable opaque key for one rule condition on one asset.

    The optional identity value distinguishes multiple instances of one rule on
    the same asset (for example, individual ports). It must be deterministic and
    contains no evidence IDs or timestamps.
    """
    normalized_kind = str(kind or "legacy").strip().upper()
    if identity is None:
        normalized_identity = ""
    elif isinstance(identity, str):
        normalized_identity = identity.strip()
    else:
        normalized_identity = json.dumps(
            identity,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
    payload = json.dumps(
        [int(asset_id), normalized_kind, normalized_identity],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
