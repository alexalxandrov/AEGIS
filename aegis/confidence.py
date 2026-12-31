"""Conservative evidence-class-based asset confidence aggregation.

Scores are operational confidence indices, not calibrated probabilities. Only
explicitly classified evidence contributes. Repeated observations in one
independence class contribute their maximum score; distinct reviewed classes
combine with a deterministic noisy-OR rule. Attribution is independent from
existence and remains zero unless a collector provides direct ownership evidence.
"""
from __future__ import annotations

import math
import time
from collections.abc import Iterable, Mapping
from typing import Any


def normalize_score(value: Any, *, default: float = 0.0) -> float:
    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(score):
        return default
    return max(0.0, min(1.0, score))


def normalize_evidence_class(value: Any) -> str | None:
    if value is None:
        return None
    normalized = str(value).strip().casefold()
    if not normalized or len(normalized) > 80:
        return None
    if any(ord(char) < 33 for char in normalized):
        return None
    return normalized


def classify_runner_observation(source: str, key: str) -> tuple[str, float, float] | None:
    """Return reviewed (class, existence score, attribution score) for known paths.

    All current mappings have zero attribution: DNS resolution, CT issuance,
    TCP reachability and HTTP metadata prove existence/reachability, not legal
    or operational ownership of the asset by the organisation.
    """
    name = str(source or "").strip().casefold()
    record_key = str(key or "").strip().casefold()
    if name in {"dns", "dns_a", "dns_aaaa", "dns_passive", "dns_history"}:
        return ("dns_resolver_observation", 0.80, 0.0)
    if name in {"ct", "crt.sh", "ct_mirror"}:
        return ("certificate_transparency", 0.85, 0.0)
    if name in {"service_monitor", "network_scan"}:
        return ("active_network_probe", 0.95, 0.0)
    if name in {"web", "crawler"}:
        return ("http_head_metadata", 0.75, 0.0)
    return None


def aggregate_asset_confidence(
    observations: Iterable[Mapping[str, Any]], *, now: float | None = None
) -> tuple[float, float]:
    current = time.time() if now is None else float(now)
    if not math.isfinite(current):
        current = time.time()
    existence_by_class: dict[str, float] = {}
    attribution_by_class: dict[str, float] = {}

    for row in observations:
        evidence_class = normalize_evidence_class(row.get("evidence_class"))
        if evidence_class is None:
            continue
        try:
            last_confirmed = row.get("last_confirmed")
            ttl = row.get("ttl")
            if ttl is not None:
                ttl_value = float(ttl)
                if not math.isfinite(ttl_value) or ttl_value < 0:
                    continue
                if last_confirmed is None or current - float(last_confirmed) > ttl_value:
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

    def combine(classes: Mapping[str, float]) -> float:
        remainder = 1.0
        for score in classes.values():
            remainder *= 1.0 - normalize_score(score)
        return round(1.0 - remainder, 6)

    return combine(existence_by_class), combine(attribution_by_class)


def refresh_asset_confidence(
    conn: Any, asset_id: int, *, now: float | None = None
) -> tuple[float, float]:
    rows = conn.execute(
        """SELECT evidence_class,confidence,attribution_confidence,
                  last_confirmed,ttl
           FROM observation WHERE asset_id=? AND evidence_class IS NOT NULL""",
        (int(asset_id),),
    ).fetchall()
    existence, attribution = aggregate_asset_confidence(
        (dict(row) for row in rows), now=now
    )
    conn.execute(
        "UPDATE asset SET existence_conf=?,attribution_conf=? WHERE id=?",
        (existence, attribution, int(asset_id)),
    )
    return existence, attribution


def refresh_assets_confidence(
    conn: Any, asset_ids: Iterable[int], *, now: float | None = None
) -> int:
    unique = sorted({int(value) for value in asset_ids if int(value) > 0})
    for asset_id in unique:
        refresh_asset_confidence(conn, asset_id, now=now)
    return len(unique)
