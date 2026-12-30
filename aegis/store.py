"""Запись в граф: наблюдение пишется только при изменении, иначе обновляется last_confirmed."""
import time, json, hashlib

def now(): return time.time()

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

def observe(c, asset_id, source, key, value, allow_empty=False):
    """Возвращает True, если значение изменилось/новое (создана новая запись)."""
    v = json.dumps(value, sort_keys=True, ensure_ascii=False)
    prior = c.execute("SELECT 1 FROM observation WHERE asset_id=? AND source=? AND key=? LIMIT 1", (asset_id, source, key)).fetchone()
    if not allow_empty and not prior and value in ([], {}, None, ""): return False  # пустое без истории — не пишем
    h = hashlib.sha256(v.encode()).hexdigest()[:16]
    t = now()
    last = c.execute("SELECT id,evidence_hash FROM observation WHERE asset_id=? AND source=? AND key=? ORDER BY id DESC LIMIT 1",
                     (asset_id, source, key)).fetchone()
    if last and last["evidence_hash"] == h:
        c.execute("UPDATE observation SET last_confirmed=? WHERE id=?", (t, last["id"])); return False
    c.execute("INSERT INTO observation(asset_id,source,key,value,evidence_hash,first_seen,last_confirmed) VALUES(?,?,?,?,?,?,?)",
              (asset_id, source, key, v, h, t, t))
    return True

def edge(c, src, dst, rel, confidence=0.5, obs_ids=None, *, observed_at=None):
    """Upsert the current edge and append a temporal graph sighting."""
    t = now() if observed_at is None else float(observed_at)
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
