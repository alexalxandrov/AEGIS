"""Объяснимый risk engine поверх findings и контекста актива.

Per-finding scoring is the canonical source for both individual assessments and
the organization-level score. Organization aggregation is read-only and does not
create historical assessment rows.
"""
from __future__ import annotations

import json
import time


LEVELS = [
    (80, "critical"),
    (55, "high"),
    (30, "medium"),
    (10, "low"),
    (0, "info"),
]

SEV_BASE = {"critical": 70, "high": 50, "medium": 30, "low": 15, "info": 5}

RECOMMENDATIONS = {
    "critical": "Немедленно проверить актив и связанные наблюдения; подтвердить или закрыть finding.",
    "high": "Приоритетно разобрать доказательства и ограничить экспозицию при необходимости.",
    "medium": "Запланировать проверку в ближайшем цикле мониторинга.",
    "low": "Учесть в backlog; мониторить повторные изменения.",
    "info": "Информационное событие; действий может не требоваться.",
}


def _level(score: float) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "info"


def evaluate_finding(c, finding_id: int):
    """Compute a current finding score without mutating data or history."""
    finding = c.execute(
        """SELECT f.*, a.value, a.existence_conf, a.attribution_conf,
                  a.kind AS asset_kind, a.org_id, a.id AS asset_id
           FROM finding f JOIN asset a ON a.id=f.asset_id WHERE f.id=?""",
        (finding_id,),
    ).fetchone()
    if finding is None:
        return None

    factors = []
    score = float(SEV_BASE.get(finding["severity"], 10))
    factors.append({
        "name": "severity_base",
        "value": finding["severity"],
        "delta": score,
    })

    try:
        raw_obs_ids = json.loads(finding["obs_ids"] or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        raw_obs_ids = []

    # Evidence is accepted only when it belongs to this exact finding asset.
    observation_ids = []
    if isinstance(raw_obs_ids, list):
        for candidate in raw_obs_ids:
            if isinstance(candidate, bool):
                continue
            if isinstance(candidate, int):
                observation_id = candidate
            elif isinstance(candidate, str) and candidate.isdecimal():
                observation_id = int(candidate)
            else:
                continue
            exists = c.execute(
                "SELECT 1 FROM observation WHERE id=? AND asset_id=?",
                (observation_id, finding["asset_id"]),
            ).fetchone()
            if exists and observation_id not in observation_ids:
                observation_ids.append(observation_id)

    if observation_ids:
        score += 8
        factors.append({
            "name": "has_observations",
            "value": observation_ids,
            "delta": 8,
        })
    else:
        score -= 10
        factors.append({
            "name": "no_direct_observations",
            "value": [],
            "delta": -10,
        })

    existence = max(0.0, min(1.0, float(finding["existence_conf"] or 0)))
    existence_delta = round(existence * 5, 2)
    score += existence_delta
    factors.append({
        "name": "existence_confidence",
        "value": existence,
        "delta": existence_delta,
    })

    attribution = max(0.0, min(1.0, float(finding["attribution_conf"] or 0)))
    attribution_delta = round(attribution * 10, 2)
    score += attribution_delta
    factors.append({
        "name": "attribution_confidence",
        "value": attribution,
        "delta": attribution_delta,
    })

    # Never invent CVSS/EPSS/KEV; only consume hints in linked observations.
    for observation_id in observation_ids[:10]:
        observation = c.execute(
            "SELECT key,value FROM observation WHERE id=?",
            (observation_id,),
        ).fetchone()
        if not observation or observation["key"] != "internetdb":
            continue
        try:
            value = json.loads(observation["value"] or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            value = {}
        vulnerabilities = value.get("vulns") or []
        if vulnerabilities:
            delta = min(20, 5 * len(vulnerabilities))
            score += delta
            factors.append({
                "name": "internetdb_vulns_hint",
                "value": vulnerabilities[:10],
                "delta": delta,
                "note": "Hint from InternetDB only; not confirmed CVSS/EPSS/KEV",
            })

    score = max(0.0, min(100.0, score))
    level = _level(score)
    rationale = (
        f"Score {score:.0f}/100 → {level}. "
        + "; ".join(f"{item['name']}={item.get('delta')}" for item in factors)
    )
    return {
        "finding_id": int(finding_id),
        "org_id": int(finding["org_id"]),
        "asset_id": int(finding["asset_id"]),
        "asset": finding["value"],
        "score": score,
        "level": level,
        "rationale": rationale,
        "recommendation": RECOMMENDATIONS[level],
        "factors": factors,
        "is_hypothesis": bool(finding["is_hypothesis"]) if "is_hypothesis" in finding.keys() else False,
        "obs_ids": observation_ids,
        "cvss": None,
        "epss": None,
        "kev": None,
        "note": "CVSS/EPSS/KEV not invented when absent from sources",
    }


def assess_finding(c, finding_id: int):
    """Persist a historical assessment snapshot using the canonical scorer."""
    result = evaluate_finding(c, finding_id)
    if result is None:
        return None
    c.execute(
        """INSERT INTO risk_assessment(
               org_id,asset_id,finding_id,score,level,rationale,factors_json,created
           ) VALUES(?,?,?,?,?,?,?,?)""",
        (
            result["org_id"],
            result["asset_id"],
            finding_id,
            result["score"],
            result["level"],
            result["rationale"],
            json.dumps(result["factors"]),
            time.time(),
        ),
    )
    c.execute(
        "UPDATE finding SET rationale=?,recommendation=? WHERE id=?",
        (result["rationale"], result["recommendation"], finding_id),
    )
    return result


def org_overview(c, org_id: int):
    """Aggregate open findings using the same live per-finding scoring model.

    Each asset's score is the capped sum of its open-finding scores. The
    organization score is the capped sum of its five highest-risk asset scores.
    This read-only view does not append risk_assessment history rows.
    """
    rows = c.execute(
        """SELECT f.id,f.severity,a.id asset_id,a.value asset_value
           FROM finding f JOIN asset a ON a.id=f.asset_id
           WHERE a.org_id=? AND f.state='open'
           ORDER BY f.id""",
        (int(org_id),),
    ).fetchall()

    by_severity = {}
    per_asset = {}
    for row in rows:
        severity = row["severity"] or "info"
        by_severity[severity] = by_severity.get(severity, 0) + 1
        assessment = evaluate_finding(c, int(row["id"]))
        if assessment is None:
            continue
        asset_id = int(row["asset_id"])
        slot = per_asset.setdefault(asset_id, {
            "asset": row["asset_value"],
            "score": 0.0,
            "finding_count": 0,
        })
        slot["score"] = min(100.0, slot["score"] + assessment["score"])
        slot["finding_count"] += 1

    top = sorted(
        per_asset.values(),
        key=lambda item: (-item["score"], item["asset"]),
    )
    organization_score = min(
        100.0, sum(item["score"] for item in top[:5])
    )
    return {
        "score": organization_score,
        "level": _level(organization_score),
        "top_assets": [(item["asset"], item["score"]) for item in top[:10]],
        "open_by_severity": by_severity,
        "open_findings": len(rows),
        "scoring_model": "canonical_per_finding_sum_capped_per_asset_top_5",
    }
