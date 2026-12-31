"""Direct domain-control attribution through a short-lived DNS TXT challenge.

This is a technical control assertion for an exact VERIFIED domain asset. It
does not establish legal ownership, company identity or control over unrelated
subdomains/IPs. The raw nonce is returned once and only its hash is stored.
"""
from __future__ import annotations

import hashlib
import ipaddress
import hmac
import json
import re
import secrets
import time
from typing import Any

from . import db, exclusions, scope
from .tentacles import dns as dns_tentacle

CHALLENGE_TTL_SECONDS = 3600
VERIFICATION_COOLDOWN_SECONDS = 15
DEFAULT_CONFIDENCE_TTL_SECONDS = 3600
MAX_CONFIDENCE_TTL_SECONDS = 3600
TXT_PREFIX = "aegis-verification="


class AttributionChallengeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = str(code)


def _normalise_domain(value: str) -> str:
    raw = str(value or "").strip().rstrip(".")
    if not raw or len(raw) > 253 or any(ch in raw for ch in ("/", "\\", ":", "@", "*")):
        raise AttributionChallengeError("invalid_domain", "A bare domain asset is required.")
    try:
        domain = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise AttributionChallengeError("invalid_domain", "Domain IDNA normalization failed.") from exc
    labels = domain.split(".")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise AttributionChallengeError("domain_required", "IP literals are not domain-control challenges.")
    if len(labels) < 2 or any(
        not label or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise AttributionChallengeError("invalid_domain", "The asset is not a valid public-style domain name.")
    return domain


def _append_event(
    connection,
    *,
    challenge_id: int,
    org_id: int,
    asset_id: int,
    observed_at: float,
    event_type: str,
    outcome: str,
    resolver_count: int = 0,
    evidence_observation_id: int | None = None,
    details: dict[str, Any] | None = None,
) -> int:
    cursor = connection.execute(
        """INSERT INTO asset_attribution_event(
               challenge_id,org_id,asset_id,observed_at,event_type,outcome,
               resolver_count,evidence_observation_id,details_json
           ) VALUES(?,?,?,?,?,?,?,?,?)""",
        (
            int(challenge_id), int(org_id), int(asset_id), float(observed_at),
            str(event_type), str(outcome), max(0, int(resolver_count)),
            int(evidence_observation_id) if evidence_observation_id is not None else None,
            json.dumps(details or {}, ensure_ascii=False, sort_keys=True),
        ),
    )
    return int(cursor.lastrowid)


def create_dns_control_challenge(
    connection,
    asset_id: int,
    *,
    now: float | None = None,
    ttl_seconds: int = CHALLENGE_TTL_SECONDS,
) -> dict[str, Any]:
    current = time.time() if now is None else float(now)
    ttl = max(60, min(int(ttl_seconds), 24 * 3600))
    asset = connection.execute(
        "SELECT id,org_id,kind,value,scope FROM asset WHERE id=?",
        (int(asset_id),),
    ).fetchone()
    if asset is None:
        raise AttributionChallengeError("asset_not_found", "Asset not found.")
    if str(asset["kind"]).casefold() != "domain":
        raise AttributionChallengeError("domain_required", "DNS control challenges are available only for domain assets.")
    if str(asset["scope"] or "").upper() != scope.VERIFIED:
        raise AttributionChallengeError("verified_scope_required", "The domain must be VERIFIED before issuing an attribution challenge.")
    if exclusions.is_excluded(
        connection, int(asset["org_id"]), str(asset["kind"]), str(asset["value"])
    ):
        raise AttributionChallengeError("asset_excluded", "Excluded assets cannot receive attribution challenges.")

    domain = _normalise_domain(str(asset["value"]))
    txt_name = f"_aegis-verification.{domain}"

    pending = connection.execute(
        """SELECT id,expires_at FROM asset_attribution_challenge
           WHERE asset_id=? AND status='pending'
           ORDER BY id DESC LIMIT 1""",
        (int(asset_id),),
    ).fetchone()
    if pending is not None:
        if float(pending["expires_at"]) > current:
            raise AttributionChallengeError(
                "challenge_already_pending",
                "An unexpired DNS control challenge already exists for this asset.",
            )
        connection.execute(
            "UPDATE asset_attribution_challenge SET status='expired' WHERE id=? AND status='pending'",
            (int(pending["id"]),),
        )
        _append_event(
            connection,
            challenge_id=int(pending["id"]),
            org_id=int(asset["org_id"]),
            asset_id=int(asset_id),
            observed_at=current,
            event_type="expired",
            outcome="expired",
            details={"reason": "challenge_expired_before_replacement"},
        )

    token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    expires_at = current + ttl
    cursor = connection.execute(
        """INSERT INTO asset_attribution_challenge(
               org_id,asset_id,txt_name,token_sha256,status,created,expires_at
           ) VALUES(?,?,?,?,'pending',?,?)""",
        (int(asset["org_id"]), int(asset_id), txt_name, token_hash, current, expires_at),
    )
    challenge_id = int(cursor.lastrowid)
    _append_event(
        connection,
        challenge_id=challenge_id,
        org_id=int(asset["org_id"]),
        asset_id=int(asset_id),
        observed_at=current,
        event_type="created",
        outcome="pending",
        details={
            "txt_name": txt_name,
            "expires_at": expires_at,
            "scope_required": scope.VERIFIED,
        },
    )
    return {
        "id": challenge_id,
        "asset_id": int(asset_id),
        "domain": domain,
        "txt_name": txt_name,
        "txt_value": f"{TXT_PREFIX}{token}",
        "status": "pending",
        "created": current,
        "expires_at": expires_at,
        "token_returned_once": True,
        "warning": "This proves technical DNS control at verification time, not legal ownership or corporate identity.",
    }


def _extract_token_hash(value: Any) -> str | None:
    text = str(value or "").strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    if not text.startswith(TXT_PREFIX):
        return None
    token = text[len(TXT_PREFIX):].strip()
    if not token or any(char.isspace() for char in token):
        return None
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_dns_control_challenge(
    connection,
    challenge_id: int,
    *,
    resolvers: list[str] | tuple[str, ...] | None = None,
    query_fn=None,
    now: float | None = None,
) -> dict[str, Any]:
    current = time.time() if now is None else float(now)
    row = connection.execute(
        """SELECT c.*,a.kind asset_kind,a.value asset_value,a.scope asset_scope
           FROM asset_attribution_challenge c
           JOIN asset a ON a.id=c.asset_id
           WHERE c.id=?""",
        (int(challenge_id),),
    ).fetchone()
    if row is None:
        raise AttributionChallengeError("challenge_not_found", "Attribution challenge not found.")
    if row["status"] != "pending":
        return {
            "challenge_id": int(challenge_id),
            "status": str(row["status"]),
            "verified": row["status"] == "verified",
            "message": "The challenge is no longer pending.",
        }
    if current >= float(row["expires_at"]):
        connection.execute(
            "UPDATE asset_attribution_challenge SET status='expired',last_checked=? WHERE id=? AND status='pending'",
            (current, int(challenge_id)),
        )
        _append_event(
            connection,
            challenge_id=int(challenge_id), org_id=int(row["org_id"]),
            asset_id=int(row["asset_id"]), observed_at=current,
            event_type="expired", outcome="expired",
            details={"reason": "challenge_ttl_elapsed"},
        )
        return {"challenge_id": int(challenge_id), "status": "expired", "verified": False}

    if (
        str(row["asset_scope"] or "").upper() != scope.VERIFIED
        or exclusions.is_excluded(
            connection, int(row["org_id"]), str(row["asset_kind"]), str(row["asset_value"])
        )
    ):
        _append_event(
            connection,
            challenge_id=int(challenge_id), org_id=int(row["org_id"]),
            asset_id=int(row["asset_id"]), observed_at=current,
            event_type="verification_blocked", outcome="scope_denied",
            details={"reason": "asset_no_longer_verified_or_is_excluded"},
        )
        return {
            "challenge_id": int(challenge_id),
            "status": "pending",
            "verified": False,
            "reason": "verified_scope_required",
        }

    last_checked = row["last_checked"]
    if last_checked is not None and current - float(last_checked) < VERIFICATION_COOLDOWN_SECONDS:
        raise AttributionChallengeError(
            "verification_rate_limited",
            f"Wait at least {VERIFICATION_COOLDOWN_SECONDS} seconds between verification attempts.",
        )

    configured = list(dict.fromkeys(
        str(value).strip() for value in (resolvers or db.config.DNS_RESOLVERS)
        if str(value).strip()
    ))
    if len(configured) < 2:
        _append_event(
            connection,
            challenge_id=int(challenge_id), org_id=int(row["org_id"]),
            asset_id=int(row["asset_id"]), observed_at=current,
            event_type="verification_inconclusive", outcome="insufficient_resolvers",
            details={"configured_resolver_count": len(configured)},
        )
        connection.execute(
            "UPDATE asset_attribution_challenge SET last_checked=? WHERE id=?",
            (current, int(challenge_id)),
        )
        return {
            "challenge_id": int(challenge_id),
            "status": "pending",
            "verified": False,
            "reason": "at_least_two_resolvers_required",
        }

    try:
        result = dns_tentacle.resolve(
            str(row["txt_name"]), "TXT", configured, query_fn=query_fn
        )
    except Exception as exc:
        _append_event(
            connection,
            challenge_id=int(challenge_id), org_id=int(row["org_id"]),
            asset_id=int(row["asset_id"]), observed_at=current,
            event_type="verification_inconclusive", outcome="resolver_error",
            details={"error_class": type(exc).__name__},
        )
        connection.execute(
            "UPDATE asset_attribution_challenge SET last_checked=? WHERE id=?",
            (current, int(challenge_id)),
        )
        return {
            "challenge_id": int(challenge_id), "status": "pending",
            "verified": False, "reason": "resolver_error",
        }

    per_resolver = result.get("per_resolver") if isinstance(result.get("per_resolver"), dict) else {}
    retry_attempts = result.get("retry_attempts") if isinstance(result.get("retry_attempts"), dict) else {}
    expected_hash = str(row["token_sha256"])
    matched_resolvers = []
    for resolver_name in configured:
        values = per_resolver.get(resolver_name)
        if not isinstance(values, (list, tuple)):
            continue
        if any(
            (candidate_hash := _extract_token_hash(value)) is not None
            and hmac.compare_digest(candidate_hash, expected_hash)
            for value in values
        ):
            matched_resolvers.append(resolver_name)

    valid_consensus = (
        bool(result.get("agree"))
        and not (result.get("errors") or {})
        and len(per_resolver) >= 2
        and len(matched_resolvers) == len(configured)
    )
    if not valid_consensus:
        outcome = "mismatch" if matched_resolvers else "not_found_or_incomplete"
        _append_event(
            connection,
            challenge_id=int(challenge_id), org_id=int(row["org_id"]),
            asset_id=int(row["asset_id"]), observed_at=current,
            event_type="verification_inconclusive", outcome=outcome,
            resolver_count=len(per_resolver),
            details={
                "matched_resolver_count": len(matched_resolvers),
                "configured_resolver_count": len(configured),
                "resolver_error_count": len(result.get("errors") or {}),
                "resolver_retry_attempts": retry_attempts,
            },
        )
        connection.execute(
            "UPDATE asset_attribution_challenge SET last_checked=? WHERE id=?",
            (current, int(challenge_id)),
        )
        return {
            "challenge_id": int(challenge_id), "status": "pending",
            "verified": False, "reason": outcome,
            "matched_resolver_count": len(matched_resolvers),
            "resolver_count": len(per_resolver),
        }

    resolver_ttl = result.get("ttl")
    confidence_ttl = (
        DEFAULT_CONFIDENCE_TTL_SECONDS
        if resolver_ttl is None
        else max(0, min(int(resolver_ttl), MAX_CONFIDENCE_TTL_SECONDS))
    )
    proof_value = {
        "txt_name": str(row["txt_name"]),
        "challenge_id": int(challenge_id),
        "proof": "two_resolver_nonce_consensus",
        "resolver_count": len(per_resolver),
    }
    observation_changed = db.insert_observation(
        connection,
        int(row["asset_id"]),
        "dns_control_challenge",
        "control_proof",
        proof_value,
        source_class="passive",
        confidence=0.95,
        evidence_class="dns_control_challenge",
        attribution_confidence=0.90,
        evidence_ref=f"attribution-challenge:{int(challenge_id)}",
        ttl=confidence_ttl,
    )
    observation = connection.execute(
        """SELECT id FROM observation
           WHERE asset_id=? AND source='dns_control_challenge' AND key='control_proof'
           ORDER BY id DESC LIMIT 1""",
        (int(row["asset_id"]),),
    ).fetchone()
    observation_id = int(observation["id"]) if observation else None
    connection.execute(
        """UPDATE asset_attribution_challenge
           SET status='verified',last_checked=?,verified_at=?,evidence_observation_id=?
           WHERE id=? AND status='pending'""",
        (current, current, observation_id, int(challenge_id)),
    )
    _append_event(
        connection,
        challenge_id=int(challenge_id), org_id=int(row["org_id"]),
        asset_id=int(row["asset_id"]), observed_at=current,
        event_type="verified", outcome="nonce_consensus",
        resolver_count=len(per_resolver), evidence_observation_id=observation_id,
        details={
            "matched_resolver_count": len(matched_resolvers),
            "resolver_retry_attempts": retry_attempts,
            "resolver_ttl_seconds": resolver_ttl,
            "confidence_ttl_seconds": confidence_ttl,
            "observation_changed": bool(observation_changed),
        },
    )
    scores = connection.execute(
        "SELECT existence_conf,attribution_conf FROM asset WHERE id=?",
        (int(row["asset_id"]),),
    ).fetchone()
    return {
        "challenge_id": int(challenge_id),
        "asset_id": int(row["asset_id"]),
        "status": "verified",
        "verified": True,
        "evidence_observation_id": observation_id,
        "existence_confidence": float(scores["existence_conf"] or 0.0),
        "attribution_confidence": float(scores["attribution_conf"] or 0.0),
        "confidence_ttl_seconds": confidence_ttl,
        "message": "DNS control was confirmed by matching records from at least two configured resolvers. This is technical control evidence, not legal ownership verification.",
    }


def challenge_history(connection, challenge_id: int) -> list[dict[str, Any]]:
    rows = connection.execute(
        """SELECT id,challenge_id,org_id,asset_id,observed_at,event_type,outcome,
                  resolver_count,evidence_observation_id,details_json
           FROM asset_attribution_event WHERE challenge_id=?
           ORDER BY id ASC""",
        (int(challenge_id),),
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item.pop("details_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            item["details"] = {}
        result.append(item)
    return result
