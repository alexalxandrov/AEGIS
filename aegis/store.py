"""Запись в граф: наблюдение пишется только при изменении, иначе обновляется last_confirmed."""
import time, json, hashlib, math

def now(): return time.time()

def _normalise_ttl(ttl):
    if ttl is None:
        return None
    if isinstance(ttl, bool):
        raise ValueError("observation TTL must be a finite number of seconds")
    try:
        value = float(ttl)
    except (TypeError, ValueError) as exc:
        raise ValueError("observation TTL must be a finite number of seconds") from exc
    if not math.isfinite(value) or value < 0:
        raise ValueError("observation TTL must be finite and non-negative")
    return value


def freshness_status(last_confirmed, ttl, *, as_of=None):
    """Return fresh/expired/unknown for an observation; TTL units are seconds."""
    if last_confirmed is None or ttl is None:
        return {"status": "unknown", "ttl": None, "expires_at": None}
    try:
        confirmed_at = float(last_confirmed)
        ttl_seconds = float(ttl)
        checked_at = now() if as_of is None else float(as_of)
    except (TypeError, ValueError):
        return {"status": "unknown", "ttl": None, "expires_at": None}
    if (
        not math.isfinite(confirmed_at)
        or not math.isfinite(ttl_seconds)
        or not math.isfinite(checked_at)
        or ttl_seconds < 0
    ):
        return {"status": "unknown", "ttl": None, "expires_at": None}
    expires_at = confirmed_at + ttl_seconds
    return {
        "status": "expired" if checked_at >= expires_at else "fresh",
        "ttl": ttl_seconds,
        "expires_at": expires_at,
    }

def upsert_asset(
    c, org_id, kind, value, existence=0.0, attribution=0.0,
    scope="CANDIDATE", *, observed_at=None,
):
    """Create/update an asset and append lifecycle events only on real transitions."""
    value = value.strip().lower().rstrip(".")
    t = now() if observed_at is None else float(observed_at)
    r = c.execute(
        """SELECT id,existence_conf,attribution_conf,is_alive
           FROM asset WHERE org_id=? AND kind=? AND value=?""",
        (org_id, kind, value),
    ).fetchone()
    from .graph import Graph
    history = Graph(c)
    if r:
        was_alive = bool(r["is_alive"])
        if not was_alive:
            recorded = history.record_asset_event(
                r["id"], "reappeared", observed_at=t,
                reason="Asset observed again after a recorded disappearance",
            )
            if not recorded:
                return r["id"], False
        else:
            history.record_asset_event(
                r["id"], "observed", observed_at=t,
                reason="Asset positively observed by a collector",
            )
        c.execute(
            """UPDATE asset SET last_seen=MAX(COALESCE(last_seen,0),?),is_alive=1,
               existence_conf=MAX(existence_conf,?),
               attribution_conf=MAX(attribution_conf,?) WHERE id=?""",
            (t, existence, attribution, r["id"]),
        )
        return r["id"], False
    cur = c.execute(
        """INSERT INTO asset(
               org_id,kind,value,scope,existence_conf,attribution_conf,first_seen,last_seen
           ) VALUES(?,?,?,?,?,?,?,?)""",
        (org_id, kind, value, scope, existence, attribution, t, t),
    )
    asset_id = int(cur.lastrowid)
    history.record_asset_event(
        asset_id, "created", observed_at=t,
        reason="First recorded observation of this asset",
    )
    return asset_id, True


def _mark_asset_inactive(
    c, asset_id: int, event_type: str, *, reason: str, observed_at=None,
) -> bool:
    row = c.execute(
        "SELECT id,is_alive FROM asset WHERE id=?",
        (int(asset_id),),
    ).fetchone()
    if row is None or not bool(row["is_alive"]):
        return False
    timestamp = now() if observed_at is None else float(observed_at)
    from .graph import Graph
    history = Graph(c)
    if not history.record_asset_event(
        int(asset_id), event_type, observed_at=timestamp,
        reason=reason or "Asset marked inactive by an authoritative decision",
    ):
        return False
    related_edges = c.execute(
        "SELECT src,dst,rel FROM edge WHERE src=? OR dst=?",
        (int(asset_id), int(asset_id)),
    ).fetchall()
    for edge_row in related_edges:
        history.remove_edge(
            int(edge_row["src"]), int(edge_row["dst"]), edge_row["rel"],
            observed_at=timestamp, commit=False,
        )
    c.execute("UPDATE asset SET is_alive=0 WHERE id=?", (int(asset_id),))
    return True


def mark_asset_disappeared(c, asset_id: int, *, reason: str, observed_at=None) -> bool:
    """Mark an asset absent only after an authoritative caller decision.

    A missing/failed source response must never call this function. Related
    current edges are closed in the same caller-owned SQLite transaction.
    """
    return _mark_asset_inactive(
        c, asset_id, "disappeared", reason=reason, observed_at=observed_at
    )


def retire_asset(c, asset_id: int, *, reason: str, observed_at=None) -> bool:
    """Record an explicit operator/owner retirement, distinct from disappearance."""
    return _mark_asset_inactive(
        c, asset_id, "retired", reason=reason, observed_at=observed_at
    )

def observe_with_id(
    c, asset_id, source, key, value, allow_empty=False, *,
    ttl=None, evidence_class=None, confidence=None, attribution_confidence=None,
):
    """Persist an observation and return (changed, stable observation ID).

    Only reviewed source families receive an evidence class by default. Unknown
    sources remain unclassified and cannot increase asset confidence.
    """
    from .confidence import (
        classify_runner_observation, normalize_evidence_class, normalize_score,
        refresh_asset_confidence,
    )

    classification = classify_runner_observation(source, key)
    if evidence_class is None and classification is not None:
        evidence_class, inferred_confidence, inferred_attribution = classification
        if confidence is None:
            confidence = inferred_confidence
        if attribution_confidence is None:
            attribution_confidence = inferred_attribution
    evidence_group = normalize_evidence_class(evidence_class)
    confidence_value = normalize_score(
        0.5 if confidence is None else confidence, default=0.0
    )
    attribution_value = normalize_score(
        0.0 if attribution_confidence is None else attribution_confidence,
        default=0.0,
    )
    ttl_value = _normalise_ttl(ttl)
    v = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    prior = c.execute(
        "SELECT 1 FROM observation WHERE asset_id=? AND source=? AND key=? LIMIT 1",
        (asset_id, source, key),
    ).fetchone()
    if not allow_empty and not prior and value in ([], {}, None, ""):
        return False, None
    h = hashlib.sha256(v.encode()).hexdigest()[:16]
    t = now()
    last = c.execute(
        """SELECT id,evidence_hash FROM observation
           WHERE asset_id=? AND source=? AND key=? ORDER BY id DESC LIMIT 1""",
        (asset_id, source, key),
    ).fetchone()
    if last and last["evidence_hash"] == h:
        c.execute(
            """UPDATE observation
               SET last_confirmed=?,ttl=COALESCE(?,ttl),evidence_class=?,confidence=?,
                   attribution_confidence=?
               WHERE id=?""",
            (
                t, ttl_value, evidence_group, confidence_value,
                attribution_value, last["id"],
            ),
        )
        refresh_asset_confidence(c, int(asset_id), now=t)
        return False, int(last["id"])
    cursor = c.execute(
        """INSERT INTO observation(
               asset_id,source,key,value,evidence_hash,first_seen,last_confirmed,ttl,
               evidence_class,confidence,attribution_confidence
           ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (
            asset_id, source, key, v, h, t, t, ttl_value,
            evidence_group, confidence_value, attribution_value,
        ),
    )
    refresh_asset_confidence(c, int(asset_id), now=t)
    return True, int(cursor.lastrowid)


def observe(c, asset_id, source, key, value, allow_empty=False, *, ttl=None):
    """Backward-compatible boolean API with optional source-provided TTL."""
    changed, _observation_id = observe_with_id(
        c, asset_id, source, key, value, allow_empty=allow_empty, ttl=ttl
    )
    return changed

def edge(
    c, src, dst, rel, confidence=0.5, obs_ids=None, *,
    observed_at=None, commit=True,
):
    """Upsert the current edge and append a temporal graph sighting."""
    t = now() if observed_at is None else float(observed_at)
    from .graph import Graph
    history = Graph(c)
    c.execute(
        """INSERT INTO edge(src,dst,rel,first_seen,last_seen,confidence,obs_ids)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(src,dst,rel) DO UPDATE SET
             last_seen=excluded.last_seen,
             confidence=MAX(edge.confidence,excluded.confidence),
             obs_ids=CASE WHEN excluded.obs_ids='[]' THEN edge.obs_ids ELSE excluded.obs_ids END""",
        (src, dst, rel, t, t, confidence, json.dumps(sorted(set(obs_ids or [])))),
    )
    history.add_edge(
        src, dst, rel, confidence=confidence, obs_ids=obs_ids,
        observed_at=t, commit=False,
    )
    if commit:
        c.commit()


def reconcile_edges(
    c, src, rel, desired_dst_ids, *, obs_ids=None, observed_at=None,
):
    """Reconcile one source-authoritative relation using a completed snapshot.

    The observation that defines desired_dst_ids must already be persisted and
    passed in obs_ids. This function never infers completion or TTL by itself.
    """
    source = c.execute(
        "SELECT id,org_id FROM asset WHERE id=?",
        (int(src),),
    ).fetchone()
    if source is None:
        raise ValueError("Unknown source asset")
    desired = sorted({int(value) for value in (desired_dst_ids or [])})
    if desired:
        placeholders = ",".join("?" for _ in desired)
        targets = c.execute(
            f"SELECT id,org_id FROM asset WHERE id IN ({placeholders})",
            desired,
        ).fetchall()
        if len(targets) != len(desired) or any(
            row["org_id"] != source["org_id"] for row in targets
        ):
            raise ValueError("Reconciled edge targets must belong to the source organization")
    current = {
        int(row["dst"]) for row in c.execute(
            "SELECT dst FROM edge WHERE src=? AND rel=?",
            (int(src), str(rel)),
        ).fetchall()
    }
    desired_set = set(desired)
    evidence_ids = sorted({int(value) for value in (obs_ids or [])})
    timestamp = now() if observed_at is None else float(observed_at)
    from .graph import Graph
    history = Graph(c)
    added = sorted(desired_set - current)
    retained = sorted(desired_set & current)
    removed = sorted(current - desired_set)
    try:
        c.execute("SAVEPOINT reconcile_edges")
        for dst in desired:
            edge(
                c, int(src), dst, str(rel), obs_ids=evidence_ids,
                observed_at=timestamp, commit=False,
            )
        for dst in removed:
            history.remove_edge(
                int(src), dst, str(rel), observed_at=timestamp,
                obs_ids=evidence_ids, commit=False,
            )
        c.execute("RELEASE SAVEPOINT reconcile_edges")
    except Exception:
        c.execute("ROLLBACK TO SAVEPOINT reconcile_edges")
        c.execute("RELEASE SAVEPOINT reconcile_edges")
        raise
    c.commit()
    return {"added": added, "retained": retained, "removed": removed}
