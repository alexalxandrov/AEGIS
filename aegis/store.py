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


def upsert_asset(c, org_id, kind, value, existence=0.0, attribution=0.0, scope="CANDIDATE"):
    value = value.strip().lower().rstrip(".")
    t = now()
    r = c.execute("SELECT id,existence_conf,attribution_conf FROM asset WHERE org_id=? AND kind=? AND value=?", (org_id, kind, value)).fetchone()
    if r:
        c.execute("UPDATE asset SET last_seen=?,is_alive=1,existence_conf=MAX(existence_conf,?),attribution_conf=MAX(attribution_conf,?) WHERE id=?",
                  (t, existence, attribution, r["id"]))
        return r["id"], False
    cur = c.execute("INSERT INTO asset(org_id,kind,value,scope,existence_conf,attribution_conf,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?)",
                    (org_id, kind, value, scope, existence, attribution, t, t))
    return cur.lastrowid, True

def observe_with_id(
    c, asset_id, source, key, value, allow_empty=False, *, ttl=None,
):
    """Persist an observation and return (changed, stable observation ID).

    TTL is optional and measured in seconds. None means the source did
    not provide a trustworthy expiry; zero means the evidence expires at the
    observation timestamp.
    """
    ttl_value = _normalise_ttl(ttl)
    v = json.dumps(value, sort_keys=True, ensure_ascii=False)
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
        if ttl_value is None:
            c.execute(
                "UPDATE observation SET last_confirmed=? WHERE id=?",
                (t, last["id"]),
            )
        else:
            c.execute(
                "UPDATE observation SET last_confirmed=?,ttl=? WHERE id=?",
                (t, ttl_value, last["id"]),
            )
        return False, int(last["id"])
    cursor = c.execute(
        """INSERT INTO observation(
               asset_id,source,key,value,evidence_hash,first_seen,last_confirmed,ttl
           ) VALUES(?,?,?,?,?,?,?,?)""",
        (asset_id, source, key, v, h, t, t, ttl_value),
    )
    return True, int(cursor.lastrowid)


def observe(c, asset_id, source, key, value, allow_empty=False, *, ttl=None):
    """Backward-compatible boolean API with optional source-provided TTL."""
    changed, _observation_id = observe_with_id(
        c, asset_id, source, key, value, allow_empty=allow_empty, ttl=ttl
    )
    return changed

def edge(c, src, dst, rel, confidence=0.5, obs_ids=None):
    """Upsert the current edge and append a temporal graph sighting."""
    t = now()
    from .graph import Graph
    history = Graph(c)  # create/backfill history before inserting a new edge
    c.execute(
        """INSERT INTO edge(src,dst,rel,first_seen,last_seen,confidence,obs_ids)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(src,dst,rel) DO UPDATE SET
             last_seen=excluded.last_seen,
             confidence=MAX(edge.confidence,excluded.confidence),
             obs_ids=CASE WHEN excluded.obs_ids='[]' THEN edge.obs_ids ELSE excluded.obs_ids END""",
        (src, dst, rel, t, t, confidence, json.dumps(sorted(set(obs_ids or [])))),
    )
    history.add_edge(src, dst, rel, confidence=confidence, obs_ids=obs_ids, observed_at=t)
