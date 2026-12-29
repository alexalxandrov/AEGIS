"""Scope-ядро: активные пробы разрешены только по VERIFIED. Каждое решение — в журнал."""
import time
from . import exclusions

VERIFIED, CANDIDATE, THIRD_PARTY, OUT_OF_SCOPE = "VERIFIED", "CANDIDATE", "THIRD_PARTY", "OUT_OF_SCOPE"
STATES = {VERIFIED, CANDIDATE, THIRD_PARTY, OUT_OF_SCOPE}

class ScopeDenied(Exception):
    pass


def set_scope(c, asset_id, state, ai_decision=None, method="neural", note=""):
    if state not in STATES:
        raise ValueError(state)
    r = c.execute("SELECT scope, org_id, kind, value FROM asset WHERE id=?", (asset_id,)).fetchone()
    if not r:
        _log(c, "ai_neural", "set_scope", f"asset#{asset_id}", False, "unknown asset")
        raise ScopeDenied("unknown asset")
    old = r["scope"]
    if exclusions.is_excluded(c, r["org_id"], r["kind"], r["value"]):
        _log(c, "ai_neural", "set_scope", r["value"], False, "excluded")
        raise ScopeDenied(f"{r['value']}: excluded from scope")
    c.execute("UPDATE asset SET scope=? WHERE id=?", (state, asset_id))
    if state == VERIFIED:
        c.execute(
            "UPDATE asset SET verified_at=?, verified_method=? WHERE id=?",
            (time.time(), method, asset_id),
        )
    c.execute(
        "INSERT INTO scope_decision(asset_id,old_scope,new_scope,ai_decision,method,note,created) VALUES(?,?,?,?,?,?,?)",
        (asset_id, old, state, ai_decision, method, note, time.time()),
    )
    _log(
        c,
        ai_decision or "operator",
        "set_scope",
        r["value"],
        True,
        f"scope={old} -> {state}; method={method}",
    )
    return True


def _log(c, actor, action, target, allowed, reason):
    """Write the audit event to the same transaction as the scope decision."""
    c.execute(
        "INSERT INTO action_log(ts,actor,action,target,allowed,reason) VALUES(?,?,?,?,?,?)",
        (time.time(), actor, action, target, int(allowed), reason),
    )


def require_not_out_of_scope(
    c, asset_id, ai_decision=None, action="passive_collection"
):
    """Block passive collection for explicitly OUT_OF_SCOPE inventory assets."""
    r = c.execute(
        "SELECT value,scope FROM asset WHERE id=?", (asset_id,)
    ).fetchone()
    if r is None:
        _log(c, ai_decision or action, action, f"asset#{asset_id}", False, "unknown asset")
        raise ScopeDenied("unknown asset")
    if str(r["scope"] or "").upper() == OUT_OF_SCOPE:
        _log(
            c, ai_decision or action, action, r["value"], False,
            f"scope={OUT_OF_SCOPE}; passive collection denied",
        )
        raise ScopeDenied(
            f"{r['value']}: scope={OUT_OF_SCOPE}, passive collection denied"
        )
    return r["value"]


def require_active(c, asset_id, ai_decision=None, action="neural_decision"):
    """Вызывать перед ЛЮБОЙ активной пробой. Бросает ScopeDenied для OUT_OF_SCOPE и CANDIDATE/THIRD_PARTY (без VERIFIED)."""
    r = c.execute("SELECT id,value,scope,kind,org_id FROM asset WHERE id=?", (asset_id,)).fetchone()
    if r is None:
        _log(c, ai_decision or action, action, f"asset#{asset_id}", False, "unknown asset")
        raise ScopeDenied("unknown asset")
    
    # Если актив исключён — запрещаем любую активную работу
    if exclusions.is_excluded(c, r["org_id"], r["kind"], r["value"]):
        _log(c, ai_decision or action, action, r["value"], False, "excluded")
        raise ScopeDenied(f"{r['value']}: excluded")
    
    # OUT_OF_SCOPE — всегда запрещаем активную работу
    if r["scope"] == OUT_OF_SCOPE:
        _log(c, ai_decision or action, action, r["value"], False, f"scope={r['scope']}")
        raise ScopeDenied(f"{r['value']}: scope={r['scope']}, active запрещён для OUT_OF_SCOPE")
    
    # Только VERIFIED — разрешаем активную работу (CANDIDATE и THIRD_PARTY не имеют operator attestation)
    if r["scope"] != VERIFIED:
        _log(c, ai_decision or action, action, r["value"], False, f"scope={r['scope']}, нужен VERIFIED")
        raise ScopeDenied(f"{r['value']}: scope={r['scope']}, нужен VERIFIED для active probe")
    
    # VERIFIED — разрешаем активную работу
    _log(c, ai_decision or action, action, r["value"], True, "ok")
    return r["value"]
