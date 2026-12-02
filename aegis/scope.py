"""Scope labels are retained as inventory metadata; they do not authorize or block work."""
import time
from . import exclusions

VERIFIED, CANDIDATE, THIRD_PARTY, OUT_OF_SCOPE = "VERIFIED", "CANDIDATE", "THIRD_PARTY", "OUT_OF_SCOPE"
STATES = {VERIFIED, CANDIDATE, THIRD_PARTY, OUT_OF_SCOPE}

class ScopeDenied(Exception):
    pass


def set_scope(c, asset_id, state, actor="operator", method="manual", note=""):
    if state not in STATES:
        raise ValueError(state)
    r = c.execute("SELECT scope, org_id, kind, value FROM asset WHERE id=?", (asset_id,)).fetchone()
    if not r:
        raise ValueError("unknown asset")
    old = r["scope"]
    c.execute("UPDATE asset SET scope=? WHERE id=?", (state, asset_id))
    if state == VERIFIED:
        c.execute(
            "UPDATE asset SET verified_by=?, verified_at=?, verified_method=? WHERE id=?",
            (actor, time.time(), method, asset_id),
        )
    else:
        c.execute(
            "UPDATE asset SET verified_by=NULL, verified_at=NULL, verified_method=NULL WHERE id=?",
            (asset_id,),
        )
    c.execute(
        "INSERT INTO scope_decision(asset_id,old_scope,new_scope,actor,method,note,created) VALUES(?,?,?,?,?,?,?)",
        (asset_id, old, state, actor, method, note, time.time()),
    )
    c.commit()
    return True


def _log(c, actor, action, target, allowed, reason):
    c.execute(
        "INSERT INTO action_log(ts,actor,action,target,allowed,reason) VALUES(?,?,?,?,?,?)",
        (time.time(), actor, action, target, int(allowed), reason),
    )


def require_active(c, asset_id, actor="operator", action="active_probe"):
    """Compatibility shim: scope metadata never blocks active operations."""
    r = c.execute(
        "SELECT id,value,scope,kind,org_id FROM asset WHERE id=?", (asset_id,)
    ).fetchone()
    if r is None:
        raise ValueError(f"unknown asset: {asset_id}")
    _log(c, actor, action, r["value"], True, "scope enforcement disabled")
    c.commit()
    return r["value"]
