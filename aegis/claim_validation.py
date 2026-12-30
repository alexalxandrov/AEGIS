"""Shared fail-closed validation for AI factual claims and evidence IDs."""
from __future__ import annotations

import re
from typing import Any

_CLAIM_KINDS = {"fact", "hypothesis"}
_CLAIM_CITE_LIMIT = 100
_CLAIM_TEXT_LIMIT = 2000
_CLAIM_LIMIT = 100


def validate_claims(
    connection,
    org_id: int,
    payload: Any,
    *,
    citation_validator,
) -> dict[str, Any]:
    """Validate each claim independently against organisation-scoped evidence.

    Legacy answer-level citation lists are intentionally not upgraded to
    claim-level trust: a free-form answer with a global cite list fails closed.
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("claims"), list):
        return {
            "claims": [],
            "cites": [],
            "accepted_count": 0,
            "rejected_claims": 1,
            "rejected_citations": 0,
            "insufficient": True,
            "format_valid": False,
        }

    accepted: list[dict[str, Any]] = []
    all_cites: list[str] = []
    seen_cites: set[str] = set()
    rejected_claims = 0
    rejected_citations = 0
    raw_claims = payload["claims"]

    for claim in raw_claims[:_CLAIM_LIMIT]:
        if not isinstance(claim, dict):
            rejected_claims += 1
            continue
        statement = str(claim.get("text") or "").strip()[:_CLAIM_TEXT_LIMIT]
        kind = claim.get("kind")
        if not statement or kind not in _CLAIM_KINDS:
            rejected_claims += 1
            continue

        raw_cites = claim.get("cites")
        if not isinstance(raw_cites, (list, tuple)):
            raw_cites = []
        bounded_cites = raw_cites[:_CLAIM_CITE_LIMIT]
        valid_cites = citation_validator(connection, int(org_id), bounded_cites)
        rejected_citations += max(0, len(bounded_cites) - len(valid_cites))
        if not valid_cites:
            rejected_claims += 1
            continue

        accepted.append({
            "text": statement,
            "kind": kind,
            "cites": valid_cites,
        })
        for cite in valid_cites:
            if cite not in seen_cites:
                seen_cites.add(cite)
                all_cites.append(cite)

    if len(raw_claims) > _CLAIM_LIMIT:
        rejected_claims += len(raw_claims) - _CLAIM_LIMIT

    insufficient = bool(payload.get("insufficient")) or not accepted or rejected_claims > 0
    return {
        "claims": accepted,
        "cites": all_cites,
        "accepted_count": len(accepted),
        "rejected_claims": rejected_claims,
        "rejected_citations": rejected_citations,
        "insufficient": insufficient,
        "format_valid": True,
    }


def render_claims(validation: dict[str, Any]) -> str:
    """Render accepted claims with their own citations, never a global cite list."""
    claims = validation.get("claims") or []
    if not claims:
        return (
            "Недостаточно подтверждённых данных: ни одно утверждение не прошло "
            "проверку citation IDs внутри текущей организации."
        )
    lines = ["Тезисы с валидными ссылками на записи текущей организации:"]
    for claim in claims:
        label = "Факт" if claim["kind"] == "fact" else "Гипотеза"
        lines.append(
            f"- [классификация модели: {label}] {claim['text']} "
            f"(валидные ссылки: {', '.join(claim['cites'])})"
        )
    if validation.get("insufficient"):
        lines.append("Дополнительно: имеющихся данных недостаточно для полного вывода.")
    if validation.get("rejected_claims") or validation.get("rejected_citations"):
        lines.append(
            "Неподтверждённые утверждения/ссылки исключены: "
            f"утверждений={validation.get('rejected_claims', 0)}, "
            f"ссылок={validation.get('rejected_citations', 0)}."
        )
    return "\n".join(lines)[:12000]
