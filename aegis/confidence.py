"""Conservative, evidence-class-based asset confidence aggregation.

Scores are operational confidence indices, not calibrated probabilities.
Only explicitly classified evidence contributes. Independent classes combine
with a noisy-OR rule; observations from the same class contribute only their
maximum score so repeated polling cannot manufacture confidence.
"""
from __future__ import annotations

import math
import time
from collections.abc import Iterable, Mapping
from typing import Any


def normalize_score(value: Any, *, default: float = 0.0) -> float:
    """Return a finite score bounded to [0, 1]."""
    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(score):
        return default
    return max(0.0, min(1.0, score))


def _combine_classes(values: Mapping[str, float]) -> float:
    remainder = 1.0
    for score in values.values():
        remainder *= 1.0 - normalize_score(score)
    return round(1.0 - remainder, 6)


def aggregate_asset_confidence(
    observations: Iterable[Mapping[str, Any]], *, now: float | None = None
) -> tuple[float, float]:
    """Return (existence, attribution) indices from fresh, classified evidence.

    `evidence_class` is a reviewed provenance/independence group, not the
    collector's passive/active execution mode. Repeated observations within a
    group are not independent. Attribution is aggregated separately and only
    when a collector explicitly supplies a positive attribution score.
    """
    current = time.time() if now is None else float(now)
    existence_by_class: dict[str, float] = {}
    attribution_by_class: dict[str, float] = {}

    for row in observations:
        evidence_class = str(row.get("evidence_class") or "").strip().casefold()
        if not evidence_class:
            continue

        try:
            last_confirmed = row.get("last_confirmed")
            ttl = row.get("ttl")
            if ttl is not None:
                if last_confirmed is None or current - float(last_confirmed) > float(ttl):
                    continue
        except (TypeError, ValueError, OverflowError):
            continue

        existence = normalize_score(row.get("confidence"), default=0.0)
        attribution = normalize_score(
            row.get("attribution_confidence"), default=0.0
        )
        existence_by_class[evidence_class] = max(
            existence_by_class.get(evidence_class, 0.0), existence
        )
        if attribution > 0.0:
            attribution_by_class[evidence_class] = max(
                attribution_by_class.get(evidence_class, 0.0), attribution
            )

    return (
        _combine_classes(existence_by_class),
        _combine_classes(attribution_by_class),
    )


def refresh_asset_confidence(
    conn: Any, asset_id: int, *, now: float | None = None
) -> tuple[float, float]:
    """Recompute and persist confidence indices for one asset."""
    rows = conn.execute(
        """SELECT evidence_class,confidence,attribution_confidence,
                  last_confirmed,ttl
           FROM observation WHERE asset_id=? AND evidence_class IS NOT NULL""",
        (asset_id,),
    ).fetchall()
    existence, attribution = aggregate_asset_confidence(
        (dict(row) for row in rows), now=now
    )
    conn.execute(
        "UPDATE asset SET existence_conf=?,attribution_conf=? WHERE id=?",
        (existence, attribution, asset_id),
    )
    return existence, attribution
