from __future__ import annotations

import hashlib
import ipaddress
import hmac
import json
import re
import secrets
import time

from . import config, db, exclusions, scope
from .tentacles import dns as dns_tentacle

PREFIX = "aegis-verification="
CHALLENGE_TTL = 3600
CONFIDENCE_TTL = 3600
MAX_CONFIDENCE_TTL_SECONDS = 3600
VERIFY_COOLDOWN = 15


class AttributionChallengeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _domain(value: str) -> str:
    raw = str(value or "").strip().rstrip(".")
    try:
        name = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise AttributionChallengeError("invalid_domain", "Domain IDNA normalization failed.") from exc
    labels = name.split(".")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise AttributionChallengeError("domain_required", "IP literals are not domain-control challenges.")
    if len(name) > 253 or len(labels) < 2 or any(
        not label or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise AttributionChallengeError("invalid_domain", "A valid bare domain asset is required.")
    return name


def _event(c, row, now, event, outcome, *, resolvers=0, observation_id=None, details=None):
    cur = c.execute(
        """INSERT INTO asset_attribution_event(
               challenge_id,org_id,asset_id,observed_at,event_type,outcome,
               resolver_count,evidence_observation_id,details_json
           ) VALUES(?,?,?,?,?,?,?,?,?)""",
        (
            int(row["id"]), int(row["org_id"]), int(row["asset_id"]), float(now),
            event, outcome, int(resolvers), observation_id,
            json.dumps(details or {}, sort_keys=True),
        ),
    )
    return int(cur.lastrowid)


def create_dns_control_challenge(c, asset_id, *, now=None, ttl_seconds=CHALLENGE_TTL):
    now = time.time() if now is None else float(now)
    asset = c.execute(
        "SELECT id,org_id,kind,value,scope FROM asset WHERE id=?", (int(asset_id),)
    ).fetchone()
    if asset is None:
        raise AttributionChallengeError("asset_not_found", "Asset not found.")
    if str(asset["kind"]).lower() != "domain":
        raise AttributionChallengeError("domain_required", "Only domain assets can use DNS control challenges.")
    if str(asset["scope"] or "").upper() != scope.VERIFIED:
        raise AttributionChallengeError("verified_scope_required", "Asset must be VERIFIED.")
    if exclusions.is_excluded(c, asset["org_id"], asset["kind"], asset["value"]):
        raise AttributionChallengeError("asset_excluded", "Excluded assets cannot be verified.")

    domain = _domain(asset["value"])
    txt_name = f"_aegis-verification.{domain}"
    pending = c.execute(
        """SELECT * FROM asset_attribution_challenge
           WHERE asset_id=? AND status='pending' ORDER BY id DESC LIMIT 1""",
        (int(asset_id),),
    ).fetchone()
    if pending is not None and float(pending["expires_at"]) > now:
        raise AttributionChallengeError("challenge_already_pending", "An unexpired challenge already exists.")
    if pending is not None:
        c.execute("UPDATE asset_attribution_challenge SET status='expired' WHERE id=?", (pending["id"],))
        _event(c, pending, now, "expired", "expired", details={"reason": "replaced_after_expiry"})

    token = secrets.token_urlsafe(24)
    expires = now + max(60, min(int(ttl_seconds), 86400))
    cur = c.execute(
        """INSERT INTO asset_attribution_challenge(
               org_id,asset_id,txt_name,token_sha256,status,created,expires_at
           ) VALUES(?,?,?,?,'pending',?,?)""",
        (
            int(asset["org_id"]), int(asset_id), txt_name,
            hashlib.sha256(token.encode("ascii")).hexdigest(), now, expires,
        ),
    )
    challenge_id = int(cur.lastrowid)
    row = c.execute("SELECT * FROM asset_attribution_challenge WHERE id=?", (challenge_id,)).fetchone()
    _event(c, row, now, "created", "pending", details={"txt_name": txt_name, "expires_at": expires})
    return {
        "id": challenge_id, "asset_id": int(asset_id), "domain": domain,
        "txt_name": txt_name, "txt_value": PREFIX + token,
        "status": "pending", "created": now, "expires_at": expires,
        "token_returned_once": True,
        "warning": "Confirms technical DNS control at verification time, not legal ownership or corporate identity.",
    }


def _hash_from_txt(value):
    text = str(value or "").strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    if not text.startswith(PREFIX):
        return None
    token = text[len(PREFIX):].strip()
    if not token or any(ch.isspace() for ch in token):
        return None
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_dns_control_challenge(c, challenge_id, *, resolvers=None, query_fn=None, now=None):
    now = time.time() if now is None else float(now)
    row = c.execute(
        """SELECT ch.*,a.kind asset_kind,a.value asset_value,a.scope asset_scope
           FROM asset_attribution_challenge ch JOIN asset a ON a.id=ch.asset_id
           WHERE ch.id=?""",
        (int(challenge_id),),
    ).fetchone()
    if row is None:
        raise AttributionChallengeError("challenge_not_found", "Challenge not found.")
    if row["status"] != "pending":
        return {"challenge_id": int(challenge_id), "status": row["status"], "verified": row["status"] == "verified"}
    if now >= float(row["expires_at"]):
        c.execute("UPDATE asset_attribution_challenge SET status='expired',last_checked=? WHERE id=?", (now, int(challenge_id)))
        _event(c, row, now, "expired", "expired", details={"reason": "challenge_ttl_elapsed"})
        return {"challenge_id": int(challenge_id), "status": "expired", "verified": False}
    if (
        str(row["asset_scope"] or "").upper() != scope.VERIFIED
        or exclusions.is_excluded(c, row["org_id"], row["asset_kind"], row["asset_value"])
    ):
        _event(c, row, now, "verification_blocked", "scope_denied")
        return {"challenge_id": int(challenge_id), "status": "pending", "verified": False, "reason": "verified_scope_required"}
    if row["last_checked"] is not None and now - float(row["last_checked"]) < VERIFY_COOLDOWN:
        raise AttributionChallengeError("verification_rate_limited", f"Wait {VERIFY_COOLDOWN} seconds between attempts.")

    resolver_names = list(dict.fromkeys(str(x).strip() for x in (resolvers or config.DNS_RESOLVERS) if str(x).strip()))
    if len(resolver_names) < 2:
        c.execute("UPDATE asset_attribution_challenge SET last_checked=? WHERE id=?", (now, int(challenge_id)))
        _event(c, row, now, "verification_inconclusive", "insufficient_resolvers")
        return {"challenge_id": int(challenge_id), "status": "pending", "verified": False, "reason": "at_least_two_resolvers_required"}

    try:
        result = dns_tentacle.resolve(row["txt_name"], "TXT", resolver_names, query_fn=query_fn)
    except Exception as exc:
        c.execute("UPDATE asset_attribution_challenge SET last_checked=? WHERE id=?", (now, int(challenge_id)))
        _event(c, row, now, "verification_inconclusive", "resolver_error", details={"error_class": type(exc).__name__})
        return {"challenge_id": int(challenge_id), "status": "pending", "verified": False, "reason": "resolver_error"}

    per = result.get("per_resolver") if isinstance(result.get("per_resolver"), dict) else {}
    matched = []
    expected = str(row["token_sha256"])
    for resolver_name in resolver_names:
        values = per.get(resolver_name, [])
        if any((got := _hash_from_txt(v)) is not None and hmac.compare_digest(got, expected) for v in values):
            matched.append(resolver_name)
    retries = result.get("retry_attempts") if isinstance(result.get("retry_attempts"), dict) else {}
    valid = bool(result.get("agree")) and not (result.get("errors") or {}) and len(per) >= 2 and len(matched) == len(resolver_names)
    if not valid:
        c.execute("UPDATE asset_attribution_challenge SET last_checked=? WHERE id=?", (now, int(challenge_id)))
        _event(
            c, row, now, "verification_inconclusive", "mismatch" if matched else "not_found_or_incomplete",
            resolvers=len(per),
            details={"matched_resolver_count": len(matched), "configured_resolver_count": len(resolver_names), "retry_attempts": retries},
        )
        return {
            "challenge_id": int(challenge_id), "status": "pending", "verified": False,
            "reason": "mismatch" if matched else "not_found_or_incomplete",
            "matched_resolver_count": len(matched), "resolver_count": len(per),
        }

    resolver_ttl = result.get("ttl")
    confidence_ttl = CONFIDENCE_TTL if resolver_ttl is None else max(0, min(int(resolver_ttl), MAX_CONFIDENCE_TTL_SECONDS))
    proof = {"txt_name": row["txt_name"], "challenge_id": int(challenge_id), "proof": "two_resolver_nonce_consensus", "resolver_count": len(per)}
    db.insert_observation(
        c, int(row["asset_id"]), "dns_control_challenge", "control_proof", proof,
        source_class="passive", confidence=0.95,
        evidence_class="dns_control_challenge", attribution_confidence=0.90,
        evidence_ref=f"attribution-challenge:{int(challenge_id)}", ttl=confidence_ttl,
    )
    observation = c.execute(
        """SELECT id FROM observation
           WHERE asset_id=? AND source='dns_control_challenge' AND key='control_proof'
           ORDER BY id DESC LIMIT 1""",
        (int(row["asset_id"]),),
    ).fetchone()
    observation_id = int(observation["id"]) if observation else None
    c.execute(
        """UPDATE asset_attribution_challenge
           SET status='verified',last_checked=?,verified_at=?,evidence_observation_id=?
           WHERE id=? AND status='pending'""",
        (now, now, observation_id, int(challenge_id)),
    )
    _event(
        c, row, now, "verified", "nonce_consensus", resolvers=len(per),
        observation_id=observation_id,
        details={"matched_resolver_count": len(matched), "retry_attempts": retries, "resolver_ttl_seconds": resolver_ttl, "confidence_ttl_seconds": confidence_ttl},
    )
    scores = c.execute("SELECT existence_conf,attribution_conf FROM asset WHERE id=?", (int(row["asset_id"]),)).fetchone()
    return {
        "challenge_id": int(challenge_id), "asset_id": int(row["asset_id"]),
        "status": "verified", "verified": True, "evidence_observation_id": observation_id,
        "existence_confidence": float(scores["existence_conf"] or 0),
        "attribution_confidence": float(scores["attribution_conf"] or 0),
        "confidence_ttl_seconds": confidence_ttl,
        "message": "DNS control was confirmed by matching TXT records from at least two configured resolvers. This is technical control evidence, not legal ownership verification.",
    }


def challenge_history(c, challenge_id: int):
    rows = c.execute(
        """SELECT id,challenge_id,org_id,asset_id,observed_at,event_type,outcome,
                  resolver_count,evidence_observation_id,details_json
           FROM asset_attribution_event WHERE challenge_id=? ORDER BY id""",
        (int(challenge_id),),
    ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item.pop("details_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            item["details"] = {}
        items.append(item)
    return items
