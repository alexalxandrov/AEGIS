"""Объяснимый risk engine поверх findings и контекста актива."""
from __future__ import annotations
import json, time
from . import diff

LEVELS = [
    (80, "critical"),
    (55, "high"),
    (30, "medium"),
    (10, "low"),
    (0, "info"),
]

SEV_BASE = {"critical": 70, "high": 50, "medium": 30, "low": 15, "info": 5}


def _level(score: float) -> str:
    for thr, name in LEVELS:
        if score >= thr:
            return name
    return "info"


def assess_finding(c, finding_id: int):
    f = c.execute(
        """SELECT f.*, a.value, a.existence_conf, a.attribution_conf, a.kind akind, a.org_id
           FROM finding f JOIN asset a ON a.id=f.asset_id WHERE f.id=?""",
        (finding_id,),
    ).fetchone()
    if not f:
        return None
    factors = []
    score = float(SEV_BASE.get(f["severity"], 10))
    factors.append({"name": "severity_base", "value": f["severity"], "delta": score})

    # evidence
    try:
        raw_obs_ids = json.loads(f["obs_ids"] or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        raw_obs_ids = []
    # Only observations belonging to this finding's asset count as evidence.
    obs_ids = []
    if isinstance(raw_obs_ids, list):
        for candidate in raw_obs_ids:
            try:
                observation_id = int(candidate)
            except (TypeError, ValueError):
                continue
            exists = c.execute(
                "SELECT 1 FROM observation WHERE id=? AND asset_id=?",
                (observation_id, f["asset_id"]),
            ).fetchone()
            if exists and observation_id not in obs_ids:
                obs_ids.append(observation_id)
    if obs_ids:
        score += 8
        factors.append({"name": "has_observations", "value": obs_ids, "delta": 8})
    else:
        score -= 10
        factors.append({"name": "no_direct_observations", "value": [], "delta": -10})

    existence = max(0.0, min(1.0, float(f["existence_conf"] or 0)))
    existence_delta = round(existence * 5, 2)
    score += existence_delta
    factors.append({
        "name": "existence_confidence",
        "value": existence,
        "delta": existence_delta,
    })

    attr = max(0.0, min(1.0, float(f["attribution_conf"] or 0)))
    attr_delta = round(attr * 10, 2)
    score += attr_delta
    factors.append({
        "name": "attribution_confidence",
        "value": attr,
        "delta": attr_delta,
    })

    # never invent CVSS/EPSS/KEV — only if present in linked observations
    for oid in obs_ids[:10]:
        o = c.execute("SELECT key,value FROM observation WHERE id=?", (oid,)).fetchone()
        if not o:
            continue
        if o["key"] == "internetdb":
            try:
                v = json.loads(o["value"] or "{}")
            except Exception:
                v = {}
            vulns = v.get("vulns") or []
            if vulns:
                score += min(20, 5 * len(vulns))
                factors.append(
                    {
                        "name": "internetdb_vulns_hint",
                        "value": vulns[:10],
                        "delta": min(20, 5 * len(vulns)),
                        "note": "Hint from InternetDB only; not confirmed CVSS/EPSS/KEV",
                    }
                )

    score = max(0, min(100, score))
    level = _level(score)
    rationale = (
        f"Score {score:.0f}/100 → {level}. "
        + "; ".join(f"{x['name']}={x.get('delta')}" for x in factors)
    )
    rec = {
        "critical": "Немедленно проверить актив и связанные наблюдения; подтвердить или закрыть finding.",
        "high": "Приоритетно разобрать доказательства и ограничить экспозицию при необходимости.",
        "medium": "Запланировать проверку в ближайшем цикле мониторинга.",
        "low": "Учесть в backlog; мониторить повторные изменения.",
        "info": "Информационное событие; действий может не требоваться.",
    }[level]

    assessment_values = (
        f["org_id"], f["asset_id"], finding_id, score, level,
        rationale, json.dumps(factors), time.time(),
    )
    existing_assessment = c.execute(
        "SELECT id FROM risk_assessment WHERE finding_id=? ORDER BY id DESC LIMIT 1",
        (finding_id,),
    ).fetchone()
    if existing_assessment:
        c.execute(
            """UPDATE risk_assessment SET org_id=?,asset_id=?,finding_id=?,score=?,
               level=?,rationale=?,factors_json=?,created=? WHERE id=?""",
            (*assessment_values, existing_assessment["id"]),
        )
    else:
        c.execute(
            """INSERT INTO risk_assessment(org_id,asset_id,finding_id,score,level,rationale,factors_json,created)
               VALUES(?,?,?,?,?,?,?,?)""",
            assessment_values,
        )
    c.execute(
        "UPDATE finding SET rationale=?, recommendation=? WHERE id=?",
        (rationale, rec, finding_id),
    )
    return {
        "finding_id": finding_id,
        "score": score,
        "level": level,
        "rationale": rationale,
        "recommendation": rec,
        "factors": factors,
        "is_hypothesis": bool(f["is_hypothesis"]) if "is_hypothesis" in f.keys() else False,
        "obs_ids": obs_ids,
        "cvss": None,
        "epss": None,
        "kev": None,
        "note": "CVSS/EPSS/KEV not invented when absent from sources",
    }


def org_overview(c, org_id):
    total, top = diff.risk(c, org_id)
    by_sev = {}
    for r in c.execute(
        """SELECT f.severity, count(*) n FROM finding f JOIN asset a ON a.id=f.asset_id
           WHERE a.org_id=? AND f.state='open' GROUP BY f.severity""",
        (org_id,),
    ):
        by_sev[r["severity"]] = r["n"]
    return {"score": total, "top_assets": top[:10], "open_by_severity": by_sev}
