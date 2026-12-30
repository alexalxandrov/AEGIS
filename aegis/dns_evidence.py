"""Per-asset DNS RRset result classification for source-evaluation proofs."""
from __future__ import annotations

from typing import Any


def classify_dns_rrset_result(
    result: Any,
    *,
    cache_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a resolver result without treating empty/partial data as absence.

    A negative result is complete only when every resolver has an explicit,
    identical NXDOMAIN or NoAnswer outcome, resolver consensus is true, and the
    result was fetched live rather than served from the in-process cache.
    """
    cache_info = cache_info if isinstance(cache_info, dict) else {}
    cache_hit = cache_info.get("cache_hit") is True
    base = {
        "coverage_complete": False,
        "outcome": "unknown",
        "negative_proof": None,
        "resolver_count": 0,
        "cache_hit": cache_hit,
    }
    if not isinstance(result, dict):
        return {**base, "reason": "resolver result is not an object"}
    per_resolver = result.get("per_resolver")
    errors = result.get("errors")
    if not isinstance(per_resolver, dict) or not per_resolver:
        return {**base, "reason": "resolver responses are missing"}
    if not isinstance(errors, dict):
        errors = {}
    names = set(per_resolver)
    if any(not isinstance(name, str) or not name for name in names):
        return {**base, "reason": "resolver identity is invalid"}
    normalized: dict[str, tuple[str, ...]] = {}
    for name, values in per_resolver.items():
        if not isinstance(values, (list, tuple)):
            return {**base, "resolver_count": len(names), "reason": "resolver answer is malformed"}
        normalized[name] = tuple(str(value).strip() for value in values if str(value).strip())
    if result.get("agree") is not True:
        return {**base, "resolver_count": len(names), "reason": "resolvers did not agree"}

    answers = list(normalized.values())
    if all(answers) and len(set(answers)) == 1 and not errors:
        return {
            **base,
            "coverage_complete": True,
            "outcome": "positive",
            "positive_proof": "resolver_consensus",
            "resolver_count": len(names),
            "cache_hit": cache_hit,
            "reason": "all resolvers returned the same positive RRset",
        }

    if any(answers):
        return {
            **base,
            "resolver_count": len(names),
            "reason": "mixed positive and empty resolver answers",
        }
    if set(errors) != names:
        return {
            **base,
            "resolver_count": len(names),
            "reason": "empty answer lacks an explicit response from every resolver",
        }
    error_values = {str(value).strip().lower() for value in errors.values()}
    if len(error_values) != 1:
        return {
            **base,
            "resolver_count": len(names),
            "reason": "negative resolver responses do not agree",
        }
    error = next(iter(error_values))
    proof_by_error = {
        "nxdomain": "nxdomain_consensus",
        "no_answer": "nodata_consensus",
    }
    proof = proof_by_error.get(error)
    if proof is None:
        return {
            **base,
            "resolver_count": len(names),
            "reason": "one or more resolvers returned a timeout or error",
        }
    if cache_hit:
        return {
            **base,
            "resolver_count": len(names),
            "reason": "cached negative DNS data is not a fresh absence proof",
        }
    return {
        **base,
        "coverage_complete": True,
        "outcome": "negative",
        "negative_proof": proof,
        "resolver_count": len(names),
        "reason": "all live resolvers returned the same explicit negative answer",
    }


__all__ = ["classify_dns_rrset_result"]
