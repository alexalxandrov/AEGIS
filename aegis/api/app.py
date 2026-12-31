"""Local FastAPI backend for the AEGIS operator service.

Routes operate on the local SQLite store. Passive collection excludes assets
marked OUT_OF_SCOPE. Active collection is explicitly selected and requires
VERIFIED scope plus exclusion checks at execution time in the Engine/Runner.
"""
from __future__ import annotations

import csv
import io
import json
import math
import sqlite3
import time
from collections import Counter
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from .. import ai_advanced, ai_analyst, attribution, baseline, config, db, diff, exclusions, graph, jobs, risk_engine, scope, sources, store


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class SeedCreate(BaseModel):
    kind: str = Field(min_length=1, max_length=24)
    value: str = Field(min_length=1, max_length=2048)
    verified: bool = False


class ScopeUpdate(BaseModel):
    scope: str
    note: str = Field(default="", max_length=500)
    method: str = Field(default="ui", max_length=80)


class FindingStateUpdate(BaseModel):
    state: str
    note: str = Field(default="", max_length=500)


class RemediationCreate(BaseModel):
    owner: str = Field(default="", max_length=120)
    proposed_action: str = Field(min_length=1, max_length=4000)


class RemediationStatusUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=32)
    note: str = Field(default="", max_length=1000)


class ScanCreate(BaseModel):
    org_id: int
    mode: str = "passive"
    sources: list[str] | None = None
    limit: int = Field(default=300, ge=1, le=5000)
    brute: bool = False
    wayback: bool = True
    hours: float = Field(default=48, ge=1, le=8760)


class MonitoringScheduleCreate(BaseModel):
    cadence_tier: str = "standard"
    mode: str = "passive"


class BaselineModelCreate(BaseModel):
    window_days: int = Field(default=14, ge=7, le=14)


class ExclusionCreate(BaseModel):
    kind: str = Field(default="domain", min_length=1, max_length=16)
    pattern: str = Field(min_length=1, max_length=255)
    note: str = Field(default="", max_length=500)


class SettingUpdate(BaseModel):
    value: Any


class AIQuestion(BaseModel):
    org_id: int
    question: str = Field(min_length=1, max_length=4000)


def get_db():
    connection = db.connect()
    try:
        yield connection
    finally:
        connection.close()


def _org_or_404(connection, org_id: int):
    row = connection.execute(
        "SELECT * FROM organization WHERE id=?", (org_id,)
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Organization not found")
    return row


def _asset_or_404(connection, asset_id: int):
    row = connection.execute("SELECT * FROM asset WHERE id=?", (asset_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return row


def _finding_or_404(connection, finding_id: int):
    row = connection.execute(
        """SELECT f.*,a.org_id,a.kind asset_kind,a.value asset_value,a.scope asset_scope
           FROM finding f JOIN asset a ON a.id=f.asset_id WHERE f.id=?""",
        (finding_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return row


def _row(row):
    return dict(row) if row is not None else None


def _finding_dict(connection, row, include_observations=False):
    result = dict(row)
    try:
        raw_ids = json.loads(result.get("obs_ids") or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        raw_ids = []
    requested_ids = []
    invalid_evidence_ids = 0
    raw_evidence_ids = raw_ids if isinstance(raw_ids, list) else []
    for candidate in raw_evidence_ids:
        if (
            isinstance(candidate, int)
            and not isinstance(candidate, bool)
            and candidate > 0
        ):
            if candidate not in requested_ids:
                requested_ids.append(candidate)
        else:
            invalid_evidence_ids += 1
    evidence_ids_total = len(requested_ids)
    evidence_refs_truncated = evidence_ids_total > 250
    requested_ids = requested_ids[:250]
    observations = []
    if requested_ids and result.get("asset_id") is not None:
        placeholders = ",".join("?" for _ in requested_ids)
        rows = connection.execute(
            f"""SELECT id,asset_id,source,key,value,evidence_hash,
                       first_seen,last_confirmed,ttl
                FROM observation
                WHERE asset_id=? AND id IN ({placeholders})
                ORDER BY id""",
            [result["asset_id"], *requested_ids],
        ).fetchall()
        observations = [dict(item) for item in rows]

    # Always expose a compact, verified evidence map, even in paginated finding
    # lists. Full payload values are reserved for the detail endpoint.
    result["evidence_obs_ids"] = [int(item["id"]) for item in observations]
    result["evidence_ids_total"] = evidence_ids_total
    result["evidence_refs_truncated"] = evidence_refs_truncated
    result["evidence_ids_invalid"] = invalid_evidence_ids
    result["evidence_count"] = len(observations)
    evidence_refs_complete = (
        not evidence_refs_truncated
        and invalid_evidence_ids == 0
        and len(observations) == len(requested_ids)
    )
    result["evidence_refs_complete"] = evidence_refs_complete
    result["evidence_sources"] = sorted({
        str(item["source"]) for item in observations if item.get("source")
    })
    evidence_refs = []
    evidence_statuses = []
    freshness_checked_at = time.time()
    for item in observations:
        freshness = store.freshness_status(
            item.get("last_confirmed"), item.get("ttl"),
            as_of=freshness_checked_at,
        )
        evidence_statuses.append(freshness["status"])
        evidence_refs.append({
            "id": int(item["id"]),
            "source": item["source"],
            "key": item["key"],
            "first_seen": item["first_seen"],
            "last_confirmed": item["last_confirmed"],
            "ttl": freshness["ttl"],
            "expires_at": freshness["expires_at"],
            "freshness": freshness["status"],
        })
    result["evidence_refs"] = evidence_refs
    result["evidence_freshness_checked_at"] = freshness_checked_at
    if (
        not evidence_refs_complete
        or not evidence_statuses
        or "unknown" in evidence_statuses
    ):
        result["evidence_freshness"] = "unknown"
        result["revalidation_status"] = "unknown"
    elif all(status == "expired" for status in evidence_statuses):
        result["evidence_freshness"] = "expired"
        result["revalidation_status"] = "required"
    elif "expired" in evidence_statuses:
        result["evidence_freshness"] = "mixed"
        result["revalidation_status"] = "partial"
    elif all(status == "fresh" for status in evidence_statuses):
        result["evidence_freshness"] = "fresh"
        result["revalidation_status"] = "current"
    else:
        result["evidence_freshness"] = "unknown"
        result["revalidation_status"] = "unknown"
    result["needs_revalidation"] = result["revalidation_status"] in {
        "required", "partial"
    }
    if include_observations:
        detail_items = []
        for observation in observations:
            item = dict(observation)
            item["payload_json"] = item.pop("value")
            item["created"] = item.get("first_seen") or item.get("last_confirmed")
            detail_items.append(item)
        result["observations"] = detail_items
    return result


def _append_remediation_event(
    connection, remediation_id: int, event_type: str,
    previous_status: str | None, new_status: str, *,
    actor: str = "operator", note: str = "", run_id: int | None = None,
    details: dict | None = None,
):
    cursor = connection.execute(
        """INSERT INTO remediation_event(
               remediation_id,observed_at,event_type,previous_status,new_status,
               actor,note,run_id,details_json
           ) VALUES(?,?,?,?,?,?,?,?,?)""",
        (
            int(remediation_id), time.time(), str(event_type),
            previous_status, str(new_status), str(actor or "operator")[:80],
            str(note or "")[:1000],
            int(run_id) if run_id is not None else None,
            json.dumps(details or {}, ensure_ascii=False, sort_keys=True),
        ),
    )
    return int(cursor.lastrowid)


def _run_level(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    if score >= 10:
        return "low"
    return "info"


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        connection = db.connect()
        try:
            jobs.mark_stale_on_boot(connection)
            sources.ensure_registry(connection)
            connection.commit()
            # Re-open worker dispatch before resuming durable queued scans.
            # Shutdown closes dispatch before draining in-process workers.
            jobs.start_scheduler()
            jobs.kick_queued(connection)
        finally:
            connection.close()
        try:
            yield
        finally:
            jobs.stop_scheduler()

    app = FastAPI(
        title="AEGIS",
        version="0.2.0",
        description="Local-first, evidence-first external attack surface management",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    @app.get("/api/health")
    def health(connection=Depends(get_db)):
        connection.execute("SELECT 1")
        return {"ok": True, "version": "0.2.0"}

    @app.get("/api/worker-health")
    def worker_health(connection=Depends(get_db)):
        """Read-only scheduler, in-process worker and durable scan-queue metrics."""
        return jobs.get_worker_health(connection)

    @app.get("/api/system")
    def system(connection=Depends(get_db)):
        return {
            "version": "0.2.0",
            "data_dir": str(config.DATA_DIR),
            "db_path": str(config.DB_PATH),
            "model": config.MODEL,
            "ollama": ai_analyst.ollama_status(),
            "settings": {
                "host": config.BIND_HOST,
                "port": config.BIND_PORT,
                "workers": config.MAX_WORKERS,
            },
        }

    # Organizations and seed inventory -------------------------------------
    @app.get("/api/orgs")
    def list_orgs(connection=Depends(get_db)):
        result = []
        rows = connection.execute("SELECT * FROM organization ORDER BY name").fetchall()
        for row in rows:
            item = dict(row)
            item["assets"] = connection.execute(
                "SELECT COUNT(*) FROM asset WHERE org_id=?", (row["id"],)
            ).fetchone()[0]
            item["findings_open"] = connection.execute(
                """SELECT COUNT(*) FROM finding f JOIN asset a ON a.id=f.asset_id
                   WHERE a.org_id=? AND f.state='open'""",
                (row["id"],),
            ).fetchone()[0]
            result.append(item)
        return result

    @app.post("/api/orgs", status_code=201)
    def create_org(payload: OrganizationCreate, connection=Depends(get_db)):
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=422, detail="Organization name cannot be blank")
        try:
            cursor = connection.execute(
                "INSERT INTO organization(name,created) VALUES(?,?)",
                (name, time.time()),
            )
            connection.commit()
        except Exception as exc:
            if "UNIQUE" in str(exc).upper():
                raise HTTPException(status_code=409, detail="Organization already exists")
            raise
        return dict(connection.execute(
            "SELECT * FROM organization WHERE id=?", (cursor.lastrowid,)
        ).fetchone())

    @app.get("/api/orgs/{org_id}")
    def get_org(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        return _row(connection.execute(
            "SELECT * FROM organization WHERE id=?", (org_id,)
        ).fetchone())

    @app.get("/api/orgs/{org_id}/seeds")
    def list_seeds(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        return [
            dict(row) for row in connection.execute(
                "SELECT * FROM seed WHERE org_id=? ORDER BY id", (org_id,)
            )
        ]

    @app.post("/api/orgs/{org_id}/seeds", status_code=201)
    def add_seed(org_id: int, payload: SeedCreate, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        kind = payload.kind.strip().lower()
        if kind == "package":
            value = payload.value.strip()
            try:
                from ..tentacles.osv import parse_purl
                parse_purl(value)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=f"Invalid package PURL: {exc}")
        else:
            value = payload.value.strip().lower().rstrip(".")
        if kind not in {"domain", "ip", "cidr", "asn", "package"}:
            raise HTTPException(status_code=422, detail="Unsupported seed kind")
        if not value:
            raise HTTPException(status_code=422, detail="Seed value cannot be blank")
        asset_id, _ = db.insert_asset(
            connection, org_id, kind, value, scope.CANDIDATE
        )
        current = connection.execute(
            "SELECT scope FROM asset WHERE id=?", (asset_id,)
        ).fetchone()
        current_scope = current["scope"] if current else scope.CANDIDATE
        if payload.verified:
            scope.set_scope(connection, asset_id, scope.VERIFIED, method="neural", ai_decision="ai_verified")
            current_scope = scope.VERIFIED
        connection.execute(
            """INSERT INTO seed(org_id,kind,value,verified,created) VALUES(?,?,?,?,?)
               ON CONFLICT(org_id,kind,value) DO UPDATE SET
               verified=excluded.verified""",
            (org_id, kind, value, int(payload.verified), time.time()),
        )
        connection.commit()
        return {"seed_ok": True, "asset_id": asset_id, "scope": current_scope}

    @app.post("/api/orgs/{org_id}/sbom", status_code=201)
    async def import_org_sbom(
        org_id: int,
        request: Request,
        connection=Depends(get_db),
    ):
        """Import CycloneDX/SPDX/Syft JSON without multipart or external upload services."""
        _org_or_404(connection, org_id)
        from .. import sbom
        body = await request.body()
        if not body or len(body) > sbom.MAX_SBOM_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"SBOM body must be between 1 byte and {sbom.MAX_SBOM_BYTES} bytes",
            )
        try:
            payload = json.loads(body.decode("utf-8-sig"))
            result = sbom.import_payload(
                connection, org_id, payload, source="api_sbom_import"
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            connection.rollback()
            raise HTTPException(status_code=422, detail=f"Invalid SBOM: {exc}")
        return result

    @app.get("/api/orgs/{org_id}/overview")
    def overview(
        org_id: int,
        hours: float = Query(default=168, ge=1, le=8760),
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        scopes = {name: 0 for name in sorted(scope.STATES)}
        for row in connection.execute(
            "SELECT scope,COUNT(*) n FROM asset WHERE org_id=? GROUP BY scope", (org_id,)
        ):
            scopes[row["scope"]] = row["n"]
        kinds = {
            row["kind"]: row["n"] for row in connection.execute(
                "SELECT kind,COUNT(*) n FROM asset WHERE org_id=? GROUP BY kind", (org_id,)
            )
        }
        score, top = diff.risk(connection, org_id)
        by_severity = {
            row["severity"]: row["n"] for row in connection.execute(
                """SELECT f.severity,COUNT(*) n FROM finding f JOIN asset a ON a.id=f.asset_id
                   WHERE a.org_id=? AND f.state='open' GROUP BY f.severity""",
                (org_id,),
            )
        }
        last_scan = jobs.list_runs(connection, org_id=org_id, limit=1)
        sources.ensure_registry(connection)
        source_rows = sources.list_sources(connection)
        since = time.time() - hours * 3600
        events_count = connection.execute(
            "SELECT COUNT(*) FROM change_event WHERE org_id=? AND created>=?",
            (org_id, since),
        ).fetchone()[0]
        top_findings = [
            _finding_dict(connection, row)
            for row in connection.execute(
                """SELECT f.*,a.value asset_value,a.kind asset_kind,a.scope asset_scope,a.org_id
                   FROM finding f JOIN asset a ON a.id=f.asset_id
                   WHERE a.org_id=? AND f.state='open'
                   ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                       WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,f.id DESC LIMIT 8""",
                (org_id,),
            )
        ]
        events = [
            dict(row) for row in connection.execute(
                """SELECT e.*,a.value asset_value FROM change_event e
                   LEFT JOIN asset a ON a.id=e.asset_id
                   WHERE e.org_id=? ORDER BY e.created DESC LIMIT 12""",
                (org_id,),
            )
        ]
        today = int(time.time() // 86400 * 86400)
        growth = []
        for offset in range(13, -1, -1):
            day_start = today - offset * 86400
            count = connection.execute(
                "SELECT COUNT(*) FROM asset WHERE org_id=? AND first_seen>=? AND first_seen<?",
                (org_id, day_start, day_start + 86400),
            ).fetchone()[0]
            growth.append({"t": day_start, "new_assets": count})
        ollama = ai_analyst.ollama_status()
        return {
            "org_id": org_id,
            "assets_total": sum(scopes.values()),
            "scopes": scopes,
            "kinds": kinds,
            "risk": {
                "score": score, "level": _run_level(score),
                "open_findings": sum(by_severity.values()),
                "by_severity": by_severity,
                "factors": [{"asset": value, "score": value_score} for value, value_score in top[:10]],
            },
            "changes_period": events_count,
            "last_scan": last_scan[0] if last_scan else None,
            "top_findings": top_findings,
            "events": events,
            "sources": {
                "available": sum(int(row.get("available") or 0) for row in source_rows),
                "total": len(source_rows),
            },
            "growth": growth,
            "ollama": ollama,
        }

    # Assets, temporal observations and relationship graph ----------------
    @app.get("/api/orgs/{org_id}/assets")
    def list_assets(
        org_id: int,
        q: str = "",
        kind: str = "",
        scope_filter: str | None = Query(default=None, alias="scope"),
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=250),
        sort: str = "last_seen",
        order: str = "desc",
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        allowed_sort = {"id", "kind", "value", "first_seen", "last_seen", "scope"}
        if sort not in allowed_sort:
            raise HTTPException(status_code=422, detail="Unsupported sort field")
        order_sql = "ASC" if order.lower() == "asc" else "DESC"
        clauses = ["org_id=?"]
        args: list[Any] = [org_id]
        if q.strip():
            clauses.append("value LIKE ?")
            args.append("%" + q.strip()[:200] + "%")
        if kind:
            clauses.append("kind=?")
            args.append(kind.lower())
        if scope_filter:
            clauses.append("scope=?")
            args.append(scope_filter.upper())
        where = " AND ".join(clauses)
        total = connection.execute(
            f"SELECT COUNT(*) FROM asset WHERE {where}", args
        ).fetchone()[0]
        rows = connection.execute(
            f"""SELECT * FROM asset WHERE {where}
                ORDER BY {sort} {order_sql}, id DESC LIMIT ? OFFSET ?""",
            [*args, page_size, (page - 1) * page_size],
        ).fetchall()
        return {
            "total": total, "page": page, "page_size": page_size,
            "items": [dict(row) for row in rows],
        }

    @app.post("/api/assets/{asset_id}/attribution-challenges", status_code=201)
    def create_asset_attribution_challenge(
        asset_id: int, connection=Depends(get_db)
    ):
        _asset_or_404(connection, asset_id)
        try:
            result = attribution.create_dns_control_challenge(connection, asset_id)
            connection.commit()
            return result
        except attribution.AttributionChallengeError as exc:
            connection.rollback()
            status = 404 if exc.code == "asset_not_found" else 409 if exc.code in {
                "challenge_already_pending", "asset_excluded", "verified_scope_required"
            } else 422
            raise HTTPException(
                status_code=status, detail={"code": exc.code, "message": str(exc)}
            ) from exc

    @app.post("/api/attribution-challenges/{challenge_id}/verify")
    def verify_asset_attribution_challenge(
        challenge_id: int, connection=Depends(get_db)
    ):
        try:
            result = attribution.verify_dns_control_challenge(
                connection, challenge_id, resolvers=list(config.DNS_RESOLVERS)
            )
            connection.commit()
            return result
        except attribution.AttributionChallengeError as exc:
            connection.rollback()
            status = 404 if exc.code == "challenge_not_found" else 429 if exc.code == "verification_rate_limited" else 409
            raise HTTPException(
                status_code=status, detail={"code": exc.code, "message": str(exc)}
            ) from exc

    @app.get("/api/assets/{asset_id}/attribution-challenges")
    def list_asset_attribution_challenges(
        asset_id: int, connection=Depends(get_db)
    ):
        _asset_or_404(connection, asset_id)
        rows = connection.execute(
            """SELECT id,org_id,asset_id,txt_name,status,created,expires_at,
                      last_checked,verified_at,evidence_observation_id
               FROM asset_attribution_challenge
               WHERE asset_id=? ORDER BY id DESC LIMIT 50""",
            (int(asset_id),),
        ).fetchall()
        return {"items": [dict(row) for row in rows]}

    @app.get("/api/attribution-challenges/{challenge_id}/history")
    def get_attribution_challenge_history(
        challenge_id: int, connection=Depends(get_db)
    ):
        exists = connection.execute(
            "SELECT 1 FROM asset_attribution_challenge WHERE id=?",
            (int(challenge_id),),
        ).fetchone()
        if exists is None:
            raise HTTPException(status_code=404, detail="Attribution challenge not found")
        return {
            "challenge_id": int(challenge_id),
            "items": attribution.challenge_history(connection, challenge_id),
        }

    @app.get("/api/assets/{asset_id}")
    def get_asset(asset_id: int, connection=Depends(get_db)):
        asset = dict(_asset_or_404(connection, asset_id))
        observations = []
        for row in connection.execute(
            """SELECT * FROM observation WHERE asset_id=?
               ORDER BY COALESCE(first_seen,last_confirmed),id DESC LIMIT 500""",
            (asset_id,),
        ):
            item = dict(row)
            item["payload_json"] = item.pop("value")
            item["created"] = item.get("first_seen") or item.get("last_confirmed")
            observations.append(item)
        findings = [
            _finding_dict(connection, row)
            for row in connection.execute(
                "SELECT * FROM finding WHERE asset_id=? ORDER BY id DESC LIMIT 100",
                (asset_id,),
            )
        ]
        edges = []
        for row in connection.execute(
            """SELECT e.id,e.src,e.dst,e.rel kind,e.first_seen,e.last_seen,e.confidence,
                      s.value src_value,s.kind src_kind,d.value dst_value,d.kind dst_kind
               FROM edge e JOIN asset s ON s.id=e.src JOIN asset d ON d.id=e.dst
               WHERE e.src=? OR e.dst=? ORDER BY e.id DESC LIMIT 500""",
            (asset_id, asset_id),
        ):
            edges.append(dict(row))
        history = [
            dict(row) for row in connection.execute(
                "SELECT * FROM scope_decision WHERE asset_id=? ORDER BY id DESC",
                (asset_id,),
            )
        ]
        asset.update({
            "observations": observations, "findings": findings,
            "edges": edges, "scope_history": history,
        })
        return asset

    @app.get("/api/orgs/{org_id}/graph/at")
    def get_graph_at(
        org_id: int,
        at: float = Query(..., gt=0),
        limit: int = Query(default=500, ge=1, le=5000),
        connection=Depends(get_db),
    ):
        """Return the temporal graph as it was observed at a Unix timestamp."""
        _org_or_404(connection, org_id)
        history = graph.Graph(connection)
        asset_rows = history.assets_at(at, org_id=org_id, limit=limit + 1)
        nodes_truncated = len(asset_rows) > limit
        nodes = asset_rows[:limit]
        node_ids = {row["id"] for row in nodes}
        all_edges = [
            edge for edge in history.edges_at(at)
            if edge["src"] in node_ids and edge["dst"] in node_ids
        ]
        edges_truncated = len(all_edges) > limit
        legacy_history = any(
            node["history_precision"] != "observed" for node in nodes
        )
        return {
            "org_id": org_id,
            "at": at,
            "nodes": nodes,
            "edges": all_edges[:limit],
            "truncated": nodes_truncated or edges_truncated,
            "nodes_truncated": nodes_truncated,
            "edges_truncated": edges_truncated,
            "history_precision": (
                "contains_legacy_backfill" if legacy_history else "event_timestamps"
            ),
        }

    @app.get("/api/orgs/{org_id}/graph/diff")
    def get_graph_diff(
        org_id: int,
        from_at: float = Query(..., gt=0),
        to_at: float = Query(..., gt=0),
        limit: int = Query(default=200, ge=1, le=1000),
        cursor: str | None = Query(default=None, max_length=2048),
        connection=Depends(get_db),
    ):
        """Return ordered asset/edge events in (from_at, to_at] with keyset pagination."""
        _org_or_404(connection, org_id)
        try:
            return graph.Graph(connection).events_between(
                org_id, from_at, to_at, limit=limit, cursor=cursor
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/assets/{asset_id}/scope")
    def update_asset_scope(
        asset_id: int, payload: ScopeUpdate, connection=Depends(get_db)
    ):
        asset = _asset_or_404(connection, asset_id)
        new_scope = payload.scope.upper()
        if new_scope not in scope.STATES:
            raise HTTPException(status_code=422, detail="Invalid scope state")
        try:
            scope.set_scope(
                connection, asset_id, new_scope, ai_decision="operator_api",
                method=payload.method or "ui", note=payload.note.strip(),
            )
            connection.commit()
        except scope.ScopeDenied as exc:
            # Preserve the denied scope-change audit event in this connection.
            connection.commit()
            raise HTTPException(status_code=422, detail=str(exc))
        return _row(connection.execute(
            "SELECT * FROM asset WHERE id=?", (asset["id"],)
        ).fetchone())

    @app.get("/api/orgs/{org_id}/graph")
    def get_graph(
        org_id: int,
        limit: int = Query(default=200, ge=10, le=800),
        kinds: str | None = None,
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        clauses = ["org_id=?"]
        args: list[Any] = [org_id]
        if kinds:
            values = [value.strip() for value in kinds.split(",") if value.strip()]
            if values:
                clauses.append("kind IN (" + ",".join("?" for _ in values) + ")")
                args.extend(values)
        rows = connection.execute(
            "SELECT * FROM asset WHERE " + " AND ".join(clauses) +
            " ORDER BY CASE scope WHEN 'VERIFIED' THEN 0 ELSE 1 END,last_seen DESC,id LIMIT ?",
            [*args, limit + 1],
        ).fetchall()
        truncated = len(rows) > limit
        nodes = rows[:limit]
        ids = [row["id"] for row in nodes]
        edges = []
        if ids:
            placeholders = ",".join("?" for _ in ids)
            edges = [
                dict(row) for row in connection.execute(
                    f"""SELECT id,src,dst,rel kind,first_seen,last_seen,confidence
                        FROM edge WHERE src IN ({placeholders}) AND dst IN ({placeholders})
                        ORDER BY id DESC LIMIT 5000""",
                    [*ids, *ids],
                )
            ]
        return {"nodes": [dict(row) for row in nodes], "edges": edges,
                "truncated": truncated, "depth": config.GRAPH_DEPTH_DEFAULT}

    @app.get("/api/orgs/{org_id}/certificates")
    def list_certificates(
        org_id: int,
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=500),
        verified: bool | None = None,
        connection=Depends(get_db),
    ):
        """Paginated current TLS certificate observations for an organization."""
        _org_or_404(connection, org_id)
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='certificate_current'"
        ).fetchone()
        if not exists:
            return {"total": 0, "page": page, "page_size": page_size, "items": []}
        clauses = ["org_id=?"]
        params: list[Any] = [org_id]
        if verified is not None:
            clauses.append("verified=?")
            params.append(int(verified))
        where = " AND ".join(clauses)
        total = int(connection.execute(
            "SELECT COUNT(*) FROM certificate_current WHERE " + where, params
        ).fetchone()[0])
        rows = connection.execute(
            "SELECT * FROM certificate_current WHERE " + where +
            " ORDER BY last_seen DESC,domain,endpoint_ip LIMIT ? OFFSET ?",
            [*params, page_size, (page - 1) * page_size],
        ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item.pop("details_json") or "{}")
            except (TypeError, ValueError):
                item["details"] = {}
            items.append(item)
        return {"total": total, "page": page, "page_size": page_size, "items": items}

    @app.get("/api/orgs/{org_id}/certificates/ct")
    def list_ct_certificates(
        org_id: int,
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=100, ge=1, le=500),
        fingerprint_sha256: str = "",
        connection=Depends(get_db),
    ):
        """Paginated public CT certificate inventory for an organization."""
        _org_or_404(connection, org_id)
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='certificate_ct_inventory'"
        ).fetchone()
        if not exists:
            return {"total": 0, "page": page, "page_size": page_size, "items": []}
        clauses = ["org_id=?"]
        params: list[Any] = [org_id]
        if fingerprint_sha256.strip():
            fingerprint = fingerprint_sha256.strip().lower().replace(":", "")
            if len(fingerprint) != 64 or any(
                char not in "0123456789abcdef" for char in fingerprint
            ):
                raise HTTPException(
                    status_code=422,
                    detail="fingerprint_sha256 must be a 64-character hex digest",
                )
            clauses.append("fingerprint_sha256=?")
            params.append(fingerprint)
        where = " AND ".join(clauses)
        total = int(connection.execute(
            "SELECT COUNT(*) FROM certificate_ct_inventory WHERE " + where, params
        ).fetchone()[0])
        rows = connection.execute(
            "SELECT * FROM certificate_ct_inventory WHERE " + where +
            " ORDER BY last_seen DESC,not_after DESC,log_name,leaf_index LIMIT ? OFFSET ?",
            [*params, page_size, (page - 1) * page_size],
        ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            try:
                item["certificate"] = json.loads(item.pop("names_json") or "{}")
            except (TypeError, ValueError):
                item["certificate"] = {}
            items.append(item)
        return {"total": total, "page": page, "page_size": page_size, "items": items}

    @app.get("/api/orgs/{org_id}/certificates/events")
    def list_certificate_events(
        org_id: int,
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=100, ge=1, le=1000),
        domain: str = "",
        connection=Depends(get_db),
    ):
        """Paginated certificate change and trust-validation history."""
        _org_or_404(connection, org_id)
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='certificate_event'"
        ).fetchone()
        if not exists:
            return {"total": 0, "page": page, "page_size": page_size, "items": []}
        clauses = ["org_id=?"]
        params: list[Any] = [org_id]
        if domain.strip():
            clauses.append("domain=?")
            params.append(domain.strip().lower().rstrip("."))
        where = " AND ".join(clauses)
        total = int(connection.execute(
            "SELECT COUNT(*) FROM certificate_event WHERE " + where, params
        ).fetchone()[0])
        rows = connection.execute(
            "SELECT * FROM certificate_event WHERE " + where +
            " ORDER BY observed_at DESC,id DESC LIMIT ? OFFSET ?",
            [*params, page_size, (page - 1) * page_size],
        ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item.pop("details_json") or "{}")
            except (TypeError, ValueError):
                item["details"] = {}
            items.append(item)
        return {"total": total, "page": page, "page_size": page_size, "items": items}

    # Findings, risk and change history ------------------------------------
    @app.get("/api/orgs/{org_id}/findings")
    def list_findings(
        org_id: int,
        state_filter: str = Query(default="open", alias="state"),
        severity: str = "",
        q: str = "",
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=250),
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        clauses = ["a.org_id=?"]
        args: list[Any] = [org_id]
        if state_filter and state_filter != "all":
            clauses.append("f.state=?")
            args.append(state_filter)
        if severity:
            clauses.append("f.severity=?")
            args.append(severity.lower())
        if q.strip():
            clauses.append("(f.text LIKE ? OR a.value LIKE ?)")
            term = "%" + q.strip()[:200] + "%"
            args.extend([term, term])
        where = " AND ".join(clauses)
        total = connection.execute(
            f"SELECT COUNT(*) FROM finding f JOIN asset a ON a.id=f.asset_id WHERE {where}",
            args,
        ).fetchone()[0]
        rows = connection.execute(
            f"""SELECT f.*,a.value asset_value,a.kind asset_kind,a.scope asset_scope,a.org_id
                FROM finding f JOIN asset a ON a.id=f.asset_id WHERE {where}
                ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id DESC
                LIMIT ? OFFSET ?""",
            [*args, page_size, (page - 1) * page_size],
        ).fetchall()
        return {
            "total": total, "page": page, "page_size": page_size,
            "items": [_finding_dict(connection, row) for row in rows],
        }

    @app.get("/api/findings/{finding_id}")
    def get_finding(finding_id: int, connection=Depends(get_db)):
        row = _finding_or_404(connection, finding_id)
        return _finding_dict(connection, row, include_observations=True)

    @app.get("/api/findings/{finding_id}/history")
    def get_finding_history(
        finding_id: int,
        after_id: int = Query(default=0, ge=0),
        before_id: int = Query(default=0, ge=0),
        order: str = Query(default="asc", pattern="^(asc|desc)$"),
        limit: int = Query(default=200, ge=1, le=1000),
        connection=Depends(get_db),
    ):
        """Return a keyset-paginated append-only finding timeline."""
        finding_row = _finding_or_404(connection, finding_id)
        asset_id = finding_row["asset_id"]
        if order == "desc":
            if after_id:
                raise HTTPException(status_code=422, detail="after_id cannot be combined with descending order")
            cursor_clause = " AND id<?" if before_id else ""
            params = (finding_id, before_id, limit + 1) if before_id else (finding_id, limit + 1)
            rows = connection.execute(
                f"""SELECT id,finding_id,observed_at,event_type,previous_state,
                           new_state,obs_ids,actor,note,history_precision,
                           severity,text,identity_key,rule_version,occurrence_count,
                           classification,proof_class,source_evaluation_id,
                           resolution_proof
                    FROM finding_event WHERE finding_id=?{cursor_clause}
                    ORDER BY id DESC LIMIT ?""",
                params,
            ).fetchall()
        else:
            if before_id:
                raise HTTPException(status_code=422, detail="before_id requires descending order")
            rows = connection.execute(
                """SELECT id,finding_id,observed_at,event_type,previous_state,
                          new_state,obs_ids,actor,note,history_precision,
                          severity,text,identity_key,rule_version,occurrence_count,
                          classification,proof_class,source_evaluation_id,
                          resolution_proof
                   FROM finding_event WHERE finding_id=? AND id>?
                   ORDER BY id ASC LIMIT ?""",
                (finding_id, after_id, limit + 1),
            ).fetchall()
        has_more = len(rows) > limit
        items = []
        for row in rows[:limit]:
            item = dict(row)
            try:
                raw_obs_ids = json.loads(item.get("obs_ids") or "[]")
            except (TypeError, ValueError, json.JSONDecodeError):
                raw_obs_ids = []
            # Keep the immutable event payload intact, but separately expose
            # only references that still resolve to this finding's asset.
            item["obs_ids"] = raw_obs_ids
            candidates = []
            for value in raw_obs_ids if isinstance(raw_obs_ids, list) else []:
                if (
                    isinstance(value, int) and not isinstance(value, bool)
                    and value > 0 and value not in candidates
                ):
                    candidates.append(value)
            evidence_ids_total = len(candidates)
            evidence_refs_truncated = evidence_ids_total > 250
            candidates = candidates[:250]
            refs = []
            if candidates and asset_id is not None:
                placeholders = ",".join("?" for _ in candidates)
                valid_rows = connection.execute(
                    f"""SELECT id,source,key,first_seen,last_confirmed
                        FROM observation
                        WHERE asset_id=? AND id IN ({placeholders})
                        ORDER BY id""",
                    [asset_id, *candidates],
                ).fetchall()
                refs = [dict(value) for value in valid_rows]
            item["evidence_obs_ids"] = [int(value["id"]) for value in refs]
            item["evidence_refs"] = refs
            item["evidence_ids_total"] = evidence_ids_total
            item["evidence_refs_truncated"] = evidence_refs_truncated
            items.append(item)
        next_after_id = (
            items[-1]["id"] if order == "asc" and has_more and items else None
        )
        next_before_id = (
            items[-1]["id"] if order == "desc" and has_more and items else None
        )
        return {
            "finding_id": finding_id,
            "items": items,
            "limit": limit,
            "order": order,
            "has_more": has_more,
            "next_after_id": next_after_id,
            "next_before_id": next_before_id,
        }

    @app.post("/api/findings/{finding_id}/revalidate", status_code=202)
    def revalidate_finding(
        finding_id: int,
        remediation_id: int | None = Query(default=None, ge=1),
        connection=Depends(get_db),
    ):
        """Queue a passive, exact-asset revalidation for a finding's verified sources.

        Unsupported/active-only evidence sources are reported, never silently
        promoted to active scans. This request does not itself mutate finding
        state; only a registered source-specific lifecycle proof may resolve it.
        """
        finding = _finding_or_404(connection, finding_id)
        remediation = None
        if remediation_id is not None:
            remediation = connection.execute(
                "SELECT * FROM remediation WHERE id=? AND finding_id=?",
                (int(remediation_id), int(finding_id)),
            ).fetchone()
            if remediation is None:
                raise HTTPException(status_code=404, detail="Remediation not found for this finding.")
            if remediation["status"] != "fixed_unverified":
                raise HTTPException(
                    status_code=409,
                    detail={
                        "message": "Only fixed_unverified remediation records can start verification.",
                        "status": remediation["status"],
                    },
                )
        if finding["state"] not in {"open", "baseline"}:
            raise HTTPException(
                status_code=409,
                detail={
                    "message": "Only open or baseline findings can be revalidated automatically.",
                    "state": finding["state"],
                },
            )
        asset_id = int(finding["asset_id"])
        asset_kind = str(finding["asset_kind"] or "").strip().lower()
        asset_scope = str(finding["asset_scope"] or "CANDIDATE").strip().upper()
        if asset_kind not in {"domain", "ip"}:
            raise HTTPException(
                status_code=409,
                detail={"message": "Only domain and IP findings support passive revalidation."},
            )
        if asset_scope == scope.OUT_OF_SCOPE:
            raise HTTPException(
                status_code=409,
                detail={"message": "Out-of-scope assets cannot be revalidated."},
            )

        finding_detail = _finding_dict(connection, finding, include_observations=False)
        if not finding_detail.get("evidence_refs_complete"):
            raise HTTPException(
                status_code=409,
                detail={
                    "message": "Evidence references are incomplete or invalid; review the finding before revalidation.",
                    "evidence_ids_total": finding_detail.get("evidence_ids_total", 0),
                    "evidence_count": finding_detail.get("evidence_count", 0),
                    "evidence_ids_invalid": finding_detail.get("evidence_ids_invalid", 0),
                },
            )
        evidence_refs = finding_detail.get("evidence_refs") or []
        if not evidence_refs:
            raise HTTPException(
                status_code=409,
                detail={"message": "The finding has no verified observation sources to revalidate."},
            )

        source_aliases = {
            "dns_a": "dns",
            "dns_aaaa": "dns",
            "email": "email_policy",
            "ct": "crt.sh",
        }
        # Keep this allowlist aligned with the execute_run() dispatch profile.
        # Tentacles that exist in runner.py but are not dispatched by scan jobs
        # must remain unsupported here rather than producing empty "successes".
        passive_sources = set(jobs.default_sources("passive"))
        domain_only_sources = {
            "email_policy", "crt.sh", "threat_intel", "sslbl_cert",
            "passive_dns",
        }
        ip_only_sources = {
            "local_ip2asn", "local_rir_stats", "local_geoip", "public_feeds",
        }
        selected_sources = set()
        unsupported_sources = set()
        for reference in evidence_refs:
            source_name = str(reference.get("source") or "").strip().lower()
            mapped = source_aliases.get(source_name, source_name)
            compatible_kind = (
                mapped not in domain_only_sources | ip_only_sources
                or (mapped in domain_only_sources and asset_kind == "domain")
                or (mapped in ip_only_sources and asset_kind == "ip")
            )
            if mapped in passive_sources and compatible_kind:
                selected_sources.add(mapped)
            else:
                unsupported_sources.add(source_name or "(unknown)")
        if not selected_sources:
            raise HTTPException(
                status_code=409,
                detail={
                    "message": "This finding only references active-only or unsupported sources. Use the explicit scan workflow to revalidate them.",
                    "unsupported_sources": sorted(unsupported_sources),
                    "active_scans_started": False,
                },
            )

        requested_sources = sorted(selected_sources)
        # Serialize deduplication and queue insertion so concurrent button
        # presses cannot create two revalidation runs for the same finding.
        connection.execute("BEGIN IMMEDIATE")
        try:
            pending = connection.execute(
                """SELECT r.id,r.sources_json,t.payload
                   FROM scan_run r
                   JOIN task t ON t.run_id=r.id AND t.kind='scan'
                   WHERE r.org_id=? AND r.status IN ('queued','running')
                     AND t.status IN ('queued','running')
                   ORDER BY r.id DESC LIMIT 100""",
                (int(finding["org_id"]),),
            ).fetchall()
            for row in pending:
                try:
                    payload = json.loads(row["payload"] or "{}")
                except (TypeError, ValueError, json.JSONDecodeError):
                    payload = {}
                if (
                    isinstance(payload, dict)
                    and payload.get("revalidation_finding_id") == finding_id
                    and payload.get("remediation_id") == remediation_id
                ):
                    try:
                        existing_sources = json.loads(row["sources_json"] or "[]")
                    except (TypeError, ValueError, json.JSONDecodeError):
                        existing_sources = requested_sources
                    connection.commit()
                    return {
                        "finding_id": finding_id,
                        "run_id": int(row["id"]),
                        "asset_id": asset_id,
                        "status": "queued_or_running",
                        "mode": "passive",
                        "sources": existing_sources,
                        "unsupported_sources": sorted(unsupported_sources),
                        "already_queued": True,
                        "active_scans_started": False,
                    }

            run_id = jobs.create_run(
                connection,
                int(finding["org_id"]),
                mode="passive",
                source_names=requested_sources,
                limit=1,
                hours=48,
                asset_ids=[asset_id],
                revalidation_finding_id=finding_id,
                remediation_id=remediation_id,
                commit=False,
            )
            if remediation_id is not None:
                now = time.time()
                connection.execute(
                    """UPDATE remediation
                       SET status='verification_pending',updated=?,verification_run_id=?,
                           verified_source_evaluation_id=NULL,verification_note=NULL
                       WHERE id=? AND status='fixed_unverified'""",
                    (now, int(run_id), int(remediation_id)),
                )
                _append_remediation_event(
                    connection, int(remediation_id), "verification_started",
                    "fixed_unverified", "verification_pending",
                    note="Passive source-specific verification queued.",
                    run_id=int(run_id),
                    details={"sources": requested_sources, "asset_id": asset_id},
                )
            connection.commit()
        except ValueError as exc:
            connection.rollback()
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except Exception:
            connection.rollback()
            raise
        jobs.start_run_async(run_id)
        return {
            "finding_id": finding_id,
            "run_id": int(run_id),
            "asset_id": asset_id,
            "status": "queued",
            "mode": "passive",
            "sources": requested_sources,
            "unsupported_sources": sorted(unsupported_sources),
            "already_queued": False,
            "active_scans_started": False,
            "lifecycle_note": (
                "TTL expiry only requests revalidation. Finding state changes "
                "only when an applicable source-specific proof policy succeeds."
            ),
        }

    @app.post("/api/findings/{finding_id}/remediations", status_code=201)
    def create_remediation(
        finding_id: int, payload: RemediationCreate, connection=Depends(get_db)
    ):
        finding = _finding_or_404(connection, finding_id)
        if finding["state"] not in {"open", "baseline"}:
            raise HTTPException(
                status_code=409,
                detail={"message": "Only open or baseline findings can receive a remediation plan.", "state": finding["state"]},
            )
        now = time.time()
        try:
            cursor = connection.execute(
                """INSERT INTO remediation(
                       org_id,finding_id,owner,proposed_action,status,created,updated
                   ) VALUES(?,?,?,?, 'planned',?,?)""",
                (
                    int(finding["org_id"]), int(finding_id),
                    payload.owner.strip() or None,
                    payload.proposed_action.strip(), now, now,
                ),
            )
            remediation_id = int(cursor.lastrowid)
            _append_remediation_event(
                connection, remediation_id, "created", None, "planned",
                note="Remediation plan created.",
                details={"owner": payload.owner.strip() or None},
            )
            connection.commit()
        except sqlite3.IntegrityError as exc:
            connection.rollback()
            raise HTTPException(
                status_code=409,
                detail="An active remediation already exists for this finding.",
            ) from exc
        return {
            "id": remediation_id,
            "finding_id": int(finding_id),
            "org_id": int(finding["org_id"]),
            "owner": payload.owner.strip() or None,
            "proposed_action": payload.proposed_action.strip(),
            "status": "planned",
            "created": now,
            "updated": now,
            "verification_run_id": None,
            "verified_source_evaluation_id": None,
        }

    @app.get("/api/findings/{finding_id}/remediations")
    def list_finding_remediations(finding_id: int, connection=Depends(get_db)):
        _finding_or_404(connection, finding_id)
        rows = connection.execute(
            """SELECT id,org_id,finding_id,owner,proposed_action,status,created,
                      updated,verification_run_id,verified_source_evaluation_id,
                      verification_note
               FROM remediation WHERE finding_id=? ORDER BY created DESC,id DESC""",
            (int(finding_id),),
        ).fetchall()
        return {"items": [dict(row) for row in rows]}

    @app.get("/api/remediations/{remediation_id}/history")
    def get_remediation_history(
        remediation_id: int,
        after_id: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=1000),
        connection=Depends(get_db),
    ):
        remediation = connection.execute(
            "SELECT id FROM remediation WHERE id=?", (int(remediation_id),)
        ).fetchone()
        if remediation is None:
            raise HTTPException(status_code=404, detail="Remediation not found")
        rows = connection.execute(
            """SELECT id,remediation_id,observed_at,event_type,previous_status,
                      new_status,actor,note,run_id,source_evaluation_ids_json,
                      evidence_ids_json,details_json
               FROM remediation_event
               WHERE remediation_id=? AND id>? ORDER BY id ASC LIMIT ?""",
            (int(remediation_id), int(after_id), int(limit) + 1),
        ).fetchall()
        has_more = len(rows) > limit
        items = []
        for row in rows[:limit]:
            item = dict(row)
            for field in ("source_evaluation_ids_json", "evidence_ids_json", "details_json"):
                raw_field = field.removesuffix("_json")
                try:
                    item[raw_field] = json.loads(item.pop(field) or ("{}" if raw_field == "details" else "[]"))
                except (TypeError, ValueError, json.JSONDecodeError):
                    item[raw_field] = {} if raw_field == "details" else []
            items.append(item)
        return {
            "remediation_id": int(remediation_id), "items": items,
            "limit": int(limit), "has_more": has_more,
            "next_after_id": items[-1]["id"] if has_more and items else None,
        }

    @app.patch("/api/remediations/{remediation_id}")
    def update_remediation_status(
        remediation_id: int,
        payload: RemediationStatusUpdate,
        connection=Depends(get_db),
    ):
        remediation = connection.execute(
            "SELECT * FROM remediation WHERE id=?", (int(remediation_id),)
        ).fetchone()
        if remediation is None:
            raise HTTPException(status_code=404, detail="Remediation not found")
        previous = str(remediation["status"])
        requested = str(payload.status).strip().lower()
        transitions = {
            "planned": {"fixed_unverified", "cancelled"},
            "fixed_unverified": {"planned", "cancelled"},
            "failed": {"planned", "fixed_unverified", "cancelled"},
            "stale": {"planned", "fixed_unverified", "cancelled"},
        }
        if requested not in transitions.get(previous, set()):
            raise HTTPException(
                status_code=409,
                detail={
                    "message": "Invalid remediation transition. Verification states are system-controlled.",
                    "current_status": previous,
                    "requested_status": requested,
                    "allowed": sorted(transitions.get(previous, set())),
                },
            )
        now = time.time()
        connection.execute(
            """UPDATE remediation
               SET status=?,updated=?,verification_note=?,verification_run_id=NULL,
                   verified_source_evaluation_id=NULL
               WHERE id=? AND status=?""",
            (requested, now, payload.note.strip() or None, int(remediation_id), previous),
        )
        _append_remediation_event(
            connection, int(remediation_id), "status_changed",
            previous, requested, note=payload.note.strip(),
        )
        connection.commit()
        return {
            "id": int(remediation_id), "status": requested,
            "updated": now, "verification_note": payload.note.strip() or None,
        }

    @app.post("/api/remediations/{remediation_id}/verify", status_code=202)
    def verify_remediation(remediation_id: int, connection=Depends(get_db)):
        remediation = connection.execute(
            "SELECT finding_id,status FROM remediation WHERE id=?",
            (int(remediation_id),),
        ).fetchone()
        if remediation is None:
            raise HTTPException(status_code=404, detail="Remediation not found")
        return revalidate_finding(
            int(remediation["finding_id"]),
            remediation_id=int(remediation_id),
            connection=connection,
        )

    @app.post("/api/findings/{finding_id}/state")
    def set_finding_state(
        finding_id: int, payload: FindingStateUpdate, connection=Depends(get_db)
    ):
        _finding_or_404(connection, finding_id)
        allowed = {"open", "accepted", "resolved", "false_positive", "baseline"}
        if payload.state not in allowed:
            raise HTTPException(status_code=422, detail="Invalid finding state")
        connection.execute(
            """UPDATE finding
               SET state=?,note=?,resolution_source_evaluation_id=NULL,
                   resolution_proof=NULL
               WHERE id=?""",
            (payload.state, payload.note.strip(), finding_id),
        )
        connection.commit()
        return {"ok": True}

    @app.get("/api/orgs/{org_id}/risk")
    def org_risk(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        overview = risk_engine.org_overview(connection, org_id)
        score = overview["score"]
        top = overview["top_assets"]
        by_severity = overview["open_by_severity"]
        open_count = overview["open_findings"]
        assessment_rows = connection.execute(
            """SELECT ra.id,ra.asset_id,ra.finding_id,ra.score,ra.level,ra.rationale,
                      ra.factors_json,ra.created,a.value asset_value,f.severity,f.kind
               FROM risk_assessment ra
               JOIN asset a ON a.id=ra.asset_id
               LEFT JOIN finding f ON f.id=ra.finding_id
               WHERE ra.org_id=? AND (f.id IS NULL OR f.state='open')
                 AND (ra.finding_id IS NULL OR ra.id=(
                     SELECT MAX(latest.id) FROM risk_assessment latest
                     WHERE latest.finding_id=ra.finding_id
                 ))
               ORDER BY ra.score DESC,ra.id DESC LIMIT 50""",
            (org_id,),
        ).fetchall()
        assessments = []
        for row in assessment_rows:
            item = dict(row)
            try:
                item["factors"] = json.loads(item.pop("factors_json") or "[]")
            except (TypeError, ValueError, json.JSONDecodeError):
                item["factors"] = []
            assessments.append(item)
        return {
            "score": score, "level": overview["level"], "open_findings": open_count,
            "by_severity": by_severity,
            "factors": [{"asset": value, "score": value_score} for value, value_score in top[:10]],
            "scoring_model": overview["scoring_model"],
            "assessments": assessments,
        }

    @app.post("/api/orgs/{org_id}/risk/reassess")
    def reassess_org_risk(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        finding_ids = [
            row["id"] for row in connection.execute(
                """SELECT f.id FROM finding f JOIN asset a ON a.id=f.asset_id
                   WHERE a.org_id=? AND f.state='open' ORDER BY f.id""",
                (org_id,),
            ).fetchall()
        ]
        assessments = []
        try:
            for finding_id in finding_ids:
                result = risk_engine.assess_finding(connection, finding_id)
                if result is not None:
                    assessments.append(result)
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        return {
            "org_id": org_id,
            "assessed": len(assessments),
            "finding_ids": [item["finding_id"] for item in assessments],
            "assessments": assessments,
        }

    @app.get("/api/orgs/{org_id}/changes")
    def list_changes(
        org_id: int,
        hours: float = Query(default=168, ge=1, le=8760),
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=250),
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        since = time.time() - hours * 3600
        total = connection.execute(
            "SELECT COUNT(*) FROM change_event WHERE org_id=? AND created>=?",
            (org_id, since),
        ).fetchone()[0]
        rows = connection.execute(
            """SELECT e.*,a.value asset_value FROM change_event e LEFT JOIN asset a ON a.id=e.asset_id
               WHERE e.org_id=? AND e.created>=? ORDER BY e.created DESC LIMIT ? OFFSET ?""",
            (org_id, since, page_size, (page - 1) * page_size),
        ).fetchall()
        return {"total": total, "page": page, "page_size": page_size,
                "items": [dict(row) for row in rows]}

    @app.get("/api/orgs/{org_id}/diff")
    def get_diff(
        org_id: int,
        hours: float = Query(default=168, ge=1, le=8760),
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        events = diff.compute(connection, org_id, time.time() - hours * 3600)
        return {"events": events, "count": len(events)}

    @app.get("/api/orgs/{org_id}/baseline/model")
    def get_statistical_baseline(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        snapshot = baseline.latest_snapshot(connection, org_id)
        if snapshot is None:
            return {"initialized": False, "status": "not_initialized", "snapshot": None}
        return {"initialized": True, "status": snapshot["status"], "snapshot": snapshot}

    @app.post("/api/orgs/{org_id}/baseline/model", status_code=201)
    def create_statistical_baseline(
        org_id: int,
        payload: BaselineModelCreate,
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        try:
            snapshot = baseline.capture_snapshot(
                connection, org_id, window_days=payload.window_days
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"initialized": True, "status": snapshot["status"], "snapshot": snapshot}

    @app.post("/api/orgs/{org_id}/baseline")
    def set_baseline(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        events = diff.compute(connection, org_id, 0)
        new = diff.save(connection, events)
        count = diff.mark_baseline(connection, org_id)
        connection.commit()
        return {"baselined": count, "new_events": len(new)}

    @app.get("/api/orgs/{org_id}/scans/compare")
    def compare_scans(org_id: int, a: int, b: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        run_a = jobs.get_run(connection, a)
        run_b = jobs.get_run(connection, b)
        if not run_a or not run_b or run_a["org_id"] != org_id or run_b["org_id"] != org_id:
            raise HTTPException(status_code=404, detail="Scan run not found")
        ids_a = {row["value"] for row in connection.execute(
            "SELECT value FROM asset WHERE org_id=? AND first_seen<=?", (org_id, run_a.get("finished") or time.time())
        )}
        ids_b = {row["value"] for row in connection.execute(
            "SELECT value FROM asset WHERE org_id=? AND first_seen<=?", (org_id, run_b.get("finished") or time.time())
        )}
        return {"only_a": sorted(ids_a - ids_b), "only_b": sorted(ids_b - ids_a),
                "both": sorted(ids_a & ids_b), "run_a": run_a, "run_b": run_b}

    # Scan lifecycle. Active/full jobs are operator-selected and runner-gated by VERIFIED scope/exclusions.
    @app.get("/api/orgs/{org_id}/scans")
    def list_scans(
        org_id: int, limit: int = Query(default=50, ge=1, le=250),
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        return jobs.list_runs(connection, org_id=org_id, limit=limit)

    @app.post("/api/scans", status_code=202)
    def create_scan(payload: ScanCreate, connection=Depends(get_db)):
        _org_or_404(connection, payload.org_id)
        if payload.mode not in {"passive", "active", "full"}:
            raise HTTPException(status_code=422, detail="mode must be passive, active or full")
        mode = payload.mode
        if payload.brute and mode not in {"active", "full"}:
            raise HTTPException(status_code=422, detail="brute force requires active or full mode")
        run_id = jobs.create_run(
            connection, payload.org_id, mode=mode,
            source_names=payload.sources, limit=payload.limit,
            brute=payload.brute, wayback=payload.wayback, hours=payload.hours,
        )
        connection.commit()
        jobs.start_run_async(run_id)
        return jobs.get_run(connection, run_id)

    @app.get("/api/orgs/{org_id}/service-availability")
    def get_service_availability(
        org_id: int,
        hours: int = Query(default=168, ge=1, le=8760),
        asset_id: int | None = Query(default=None, ge=1),
        limit: int = Query(default=250, ge=1, le=1000),
        connection=Depends(get_db),
    ):
        """Return measured TCP/TLS samples; this is not a synthetic uptime estimate."""
        _org_or_404(connection, org_id)
        since = time.time() - int(hours) * 3600
        clauses = ["s.org_id=?", "s.checked>=?"]
        params: list[Any] = [int(org_id), since]
        if asset_id is not None:
            asset = connection.execute(
                "SELECT id FROM asset WHERE id=? AND org_id=? AND kind IN ('service','certificate')",
                (int(asset_id), int(org_id)),
            ).fetchone()
            if asset is None:
                raise HTTPException(status_code=404, detail="Service asset not found")
            clauses.append("(s.service_asset_id=? OR s.certificate_asset_id=?)")
            params.extend([int(asset_id), int(asset_id)])
        total_sample_count = int(connection.execute(
            f"""SELECT COUNT(*) FROM service_availability_sample s
                WHERE {' AND '.join(clauses)}""",
            params,
        ).fetchone()[0])
        rows = connection.execute(
            f"""SELECT s.id,s.service_asset_id,s.certificate_asset_id,s.run_id,
                       s.sample_kind,s.checked,s.reachable,s.probe_duration_ms,
                       s.tls_state,s.error_class,a.value service_value
                FROM service_availability_sample s
                JOIN asset a ON a.id=s.service_asset_id
                WHERE {' AND '.join(clauses)}
                ORDER BY s.checked DESC,s.id DESC LIMIT ?""",
            [*params, int(limit)],
        ).fetchall()
        samples = [dict(row) for row in rows]

        def percentile(values: list[float], fraction: float) -> float | None:
            if not values:
                return None
            ordered = sorted(float(value) for value in values)
            index = max(0, min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1))
            return round(ordered[index], 2)

        def summary(items: list[dict]) -> dict:
            durations = [float(item["probe_duration_ms"]) for item in items]
            reachable_count = sum(bool(item["reachable"]) for item in items)
            count = len(items)
            return {
                "sample_count": count,
                "reachable_count": reachable_count,
                "unreachable_count": count - reachable_count,
                "availability_percent": round(100.0 * reachable_count / count, 2) if count else None,
                "p50_ms": percentile(durations, 0.50),
                "p95_ms": percentile(durations, 0.95),
                "tls_invalid_count": sum(item["tls_state"] == "invalid" for item in items),
                "tls_error_count": sum(item["tls_state"] == "error" for item in items),
                "error_count": sum(bool(item["error_class"]) for item in items),
                "last_checked": max((float(item["checked"]) for item in items), default=None),
            }

        grouped: dict[int, list[dict]] = {}
        for item in samples:
            grouped.setdefault(int(item["service_asset_id"]), []).append(item)
        services = []
        for service_id, items in sorted(grouped.items(), key=lambda pair: pair[1][0]["service_value"]):
            services.append({
                "service_asset_id": service_id,
                "service_value": items[0]["service_value"],
                **summary(items),
            })
        return {
            "org_id": int(org_id),
            "window_hours": int(hours),
            "summary": summary(samples),
            "services": services,
            "samples": samples,
            "total_sample_count": total_sample_count,
            "truncated": total_sample_count > len(samples),
        }

    @app.get("/api/orgs/{org_id}/monitoring-schedules")
    def list_monitoring_schedules_route(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        return jobs.list_monitoring_schedules(connection, org_id)

    @app.post("/api/assets/{asset_id}/monitoring-schedule", status_code=201)
    def upsert_monitoring_schedule(
        asset_id: int,
        payload: MonitoringScheduleCreate,
        connection=Depends(get_db),
    ):
        asset = _asset_or_404(connection, asset_id)
        try:
            jobs.create_monitoring_schedule(
                connection,
                int(asset["org_id"]),
                asset_id,
                cadence_tier=payload.cadence_tier,
                mode=payload.mode,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        return next(
            item for item in jobs.list_monitoring_schedules(connection, int(asset["org_id"]))
            if int(item["asset_id"]) == asset_id
        )

    @app.delete("/api/assets/{asset_id}/monitoring-schedule")
    def remove_monitoring_schedule(asset_id: int, connection=Depends(get_db)):
        asset = _asset_or_404(connection, asset_id)
        if not jobs.delete_monitoring_schedule(
            connection, asset_id, int(asset["org_id"])
        ):
            raise HTTPException(status_code=404, detail="Monitoring schedule not found")
        return {"deleted": True, "asset_id": asset_id}

    @app.get("/api/scans/{run_id}")
    def get_scan(run_id: int, connection=Depends(get_db)):
        result = jobs.get_run(connection, run_id)
        if not result:
            raise HTTPException(status_code=404, detail="Scan run not found")
        return result

    @app.post("/api/scans/{run_id}/cancel")
    def cancel_scan(run_id: int, connection=Depends(get_db)):
        if not jobs.request_cancel(connection, run_id):
            raise HTTPException(status_code=409, detail="Scan cannot be cancelled")
        connection.commit()
        return jobs.get_run(connection, run_id)

    # Sources and exclusions -----------------------------------------------
    @app.get("/api/sources")
    def list_sources_route(connection=Depends(get_db)):
        sources.ensure_registry(connection)
        connection.commit()
        result = []
        for row in sources.list_sources(connection):
            event = row.get("health_event") or {}
            result.append({
                "name": row.get("name"),
                "category": row.get("category"),
                "mode": row.get("mode"),
                "available": int(row.get("available") or 0),
                "health_ok": row.get("health_ok"),
                "health_status": event.get("status"),
                "last_check": row.get("last_checked"),
                "last_success": row.get("last_ok"),
                "last_error": row.get("last_error") or row.get("health_note"),
                "last_latency_ms": event.get("latency_ms"),
                "last_check_mode": event.get("check_mode"),
                "last_failure_class": event.get("failure_class"),
                "description": row.get("category") or "",
                "capabilities": row.get("capabilities") or [],
                "license_note": row.get("license_note"),
                "contract": row.get("contract"),
                "health_event_count": int(connection.execute(
                    "SELECT COUNT(*) FROM source_health_event WHERE source=?",
                    (row.get("name"),),
                ).fetchone()[0]),
            })
        return result

    @app.get("/api/sources/contracts")
    def source_contract_report(connection=Depends(get_db)):
        sources.ensure_registry(connection)
        connection.commit()
        items = [
            {
                "name": row.get("name"),
                "mode": row.get("mode"),
                "category": row.get("category"),
                "contract": row.get("contract"),
            }
            for row in sources.list_sources(connection)
        ]
        complete = sum(bool(item["contract"]["complete"]) for item in items)
        return {
            "total": len(items),
            "complete": complete,
            "partial": len(items) - complete,
            "sources": items,
        }

    @app.get("/api/sources/{source_name}/health-history")
    def source_health_history(
        source_name: str,
        limit: int = Query(default=50, ge=1, le=250),
        before_id: int | None = Query(default=None, ge=1),
        connection=Depends(get_db),
    ):
        sources.ensure_registry(connection)
        exists = connection.execute(
            "SELECT 1 FROM source_registry WHERE name=?", (source_name,)
        ).fetchone()
        if exists is None:
            raise HTTPException(status_code=404, detail="Source not found")
        return sources.list_health_history(
            connection, source_name, limit=limit, before_id=before_id
        )

    @app.post("/api/sources/refresh")
    def refresh_sources(network: bool = False, connection=Depends(get_db)):
        results = sources.refresh(connection, network=network)
        return {
            "results": {
                "network_checks_performed": network,
                "checked": len(results) if network else 0,
                "healthy": sum(int(item.get("available") or 0) for item in results),
            },
            "sources": list_sources_route(connection),
        }

    @app.get("/api/orgs/{org_id}/exclusions")
    def list_org_exclusions(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        return exclusions.list_exclusions(connection, org_id)

    @app.post("/api/orgs/{org_id}/exclusions", status_code=201)
    def add_org_exclusion(
        org_id: int, payload: ExclusionCreate, connection=Depends(get_db)
    ):
        _org_or_404(connection, org_id)
        try:
            exclusions.add(
                connection, org_id, payload.kind, payload.pattern, payload.note
            )
            connection.commit()
        except Exception as exc:
            connection.rollback()
            raise HTTPException(status_code=422, detail=f"Invalid exclusion: {exc}")
        return exclusions.list_exclusions(connection, org_id)

    @app.delete("/api/exclusions/{exclusion_id}")
    def delete_exclusion(exclusion_id: int, connection=Depends(get_db)):
        changed = exclusions.remove(connection, exclusion_id)
        connection.commit()
        if not changed:
            raise HTTPException(status_code=404, detail="Exclusion not found")
        return {"ok": True}

    # Settings, local AI and operator audit --------------------------------
    @app.get("/api/settings")
    def get_settings(connection=Depends(get_db)):
        defaults = {"theme": "dark", "scan_limit": 300, "default_hours": 168, "graph_limit": 200}
        for key in list(defaults):
            defaults[key] = db.setting_get(connection, key, default=defaults[key])
        return defaults

    @app.put("/api/settings/{key}")
    def put_setting(key: str, payload: SettingUpdate, connection=Depends(get_db)):
        allowed = {"theme", "scan_limit", "default_hours", "graph_limit"}
        if key not in allowed:
            raise HTTPException(status_code=404, detail="Unknown setting")
        if key == "theme" and payload.value not in {"dark", "light"}:
            raise HTTPException(status_code=422, detail="Theme must be light or dark")
        if key != "theme":
            try:
                number = int(payload.value)
            except (TypeError, ValueError):
                raise HTTPException(status_code=422, detail="Setting must be an integer")
            bounds = {"scan_limit": (1, 5000), "default_hours": (1, 8760), "graph_limit": (10, 800)}
            low, high = bounds[key]
            if number < low or number > high:
                raise HTTPException(status_code=422, detail=f"{key} must be between {low} and {high}")
            payload.value = number
        db.setting_set(connection, key, payload.value)
        return {"key": key, "value": payload.value}

    @app.get("/api/ai/status")
    def ai_status():
        return ai_analyst.ollama_status()

    @app.post("/api/ai/ask")
    def ai_ask(payload: AIQuestion, connection=Depends(get_db)):
        _org_or_404(connection, payload.org_id)
        return ai_advanced.ask_with_tools(connection, payload.org_id, payload.question)

    @app.post("/api/ai/explain/{finding_id}")
    def ai_explain(finding_id: int, connection=Depends(get_db)):
        _finding_or_404(connection, finding_id)
        return ai_analyst.explain_finding(connection, finding_id)

    @app.get("/api/ai/history")
    def ai_history(
        org_id: int, limit: int = Query(default=50, ge=1, le=250),
        connection=Depends(get_db),
    ):
        _org_or_404(connection, org_id)
        return [
            dict(row) for row in connection.execute(
                "SELECT * FROM ai_analysis WHERE org_id=? ORDER BY id DESC LIMIT ?",
                (org_id, limit),
            )
        ]

    @app.get("/api/search")
    def search(q: str, org_id: int | None = None, connection=Depends(get_db)):
        term = "%" + q.strip()[:200] + "%"
        if not q.strip():
            return {"assets": [], "findings": []}
        if org_id is not None:
            _org_or_404(connection, org_id)
            assets = connection.execute(
                "SELECT id,org_id,kind,value,scope FROM asset WHERE org_id=? AND value LIKE ? ORDER BY id DESC LIMIT 25",
                (org_id, term),
            ).fetchall()
            findings = connection.execute(
                """SELECT f.id,f.kind,f.severity,f.text,a.org_id,a.value
                   FROM finding f JOIN asset a ON a.id=f.asset_id
                   WHERE a.org_id=? AND (f.text LIKE ? OR a.value LIKE ?)
                   ORDER BY f.id DESC LIMIT 25""",
                (org_id, term, term),
            ).fetchall()
        else:
            assets = connection.execute(
                "SELECT id,org_id,kind,value,scope FROM asset WHERE value LIKE ? ORDER BY id DESC LIMIT 25",
                (term,),
            ).fetchall()
            findings = connection.execute(
                """SELECT f.id,f.kind,f.severity,f.text,a.org_id,a.value
                   FROM finding f JOIN asset a ON a.id=f.asset_id
                   WHERE f.text LIKE ? OR a.value LIKE ? ORDER BY f.id DESC LIMIT 25""",
                (term, term),
            ).fetchall()
        return {"assets": [dict(row) for row in assets],
                "findings": [dict(row) for row in findings]}

    @app.get("/api/action-log")
    def action_log(
        limit: int = Query(default=100, ge=1, le=1000),
        connection=Depends(get_db),
    ):
        return [
            dict(row) for row in connection.execute(
                "SELECT * FROM action_log ORDER BY id DESC LIMIT ?", (limit,)
            )
        ]

    # Data export -----------------------------------------------------------
    @app.get("/api/orgs/{org_id}/report")
    def report(
        org_id: int,
        fmt: str = "json",
        hours: float = Query(default=168, ge=1, le=8760),
        connection=Depends(get_db),
    ):
        organization = _org_or_404(connection, org_id)
        assets = [
            dict(row) for row in connection.execute(
                "SELECT * FROM asset WHERE org_id=? ORDER BY kind,value", (org_id,)
            )
        ]
        findings = [
            dict(row) for row in connection.execute(
                """SELECT f.* FROM finding f JOIN asset a ON a.id=f.asset_id
                   WHERE a.org_id=? ORDER BY f.id DESC""", (org_id,)
            )
        ]
        events = diff.compute(connection, org_id, time.time() - hours * 3600)
        if fmt == "json":
            return {"organization": dict(organization), "generated": time.time(),
                    "assets": assets, "findings": findings, "events": events}
        if fmt == "md":
            lines = [
                "# AEGIS report", "", f"Organization: {organization['name']}",
                f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
                "", "## Assets",
            ]
            lines.extend(f"- {item['kind']} {item['value']} — {item['scope']}" for item in assets)
            lines += ["", "## Findings"]
            lines.extend(f"- [{item['severity']}] {item['kind']}: {item['text']}" for item in findings)
            lines += ["", "## Recent changes"]
            lines.extend(f"- [{item['severity']}] {item['kind']}: {item['text']}" for item in events)
            return PlainTextResponse("\n".join(lines), media_type="text/markdown")
        if fmt == "csv":
            output = io.StringIO()
            writer = csv.DictWriter(output, fieldnames=[
                "id", "kind", "value", "scope", "existence_conf",
                "attribution_conf", "first_seen", "last_seen",
            ])
            writer.writeheader()
            writer.writerows([{key: item.get(key) for key in writer.fieldnames} for item in assets])
            return PlainTextResponse(output.getvalue(), media_type="text/csv")
        raise HTTPException(status_code=422, detail="Report format must be json, csv or md")

    @app.get("/api/orgs/{org_id}/export/assets.csv")
    def export_assets(org_id: int, connection=Depends(get_db)):
        _org_or_404(connection, org_id)
        rows = connection.execute(
            """SELECT id,kind,value,scope,existence_conf,attribution_conf,first_seen,last_seen
               FROM asset WHERE org_id=? ORDER BY kind,value""", (org_id,)
        ).fetchall()
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=[
            "id", "kind", "value", "scope", "existence_conf",
            "attribution_conf", "first_seen", "last_seen",
        ])
        writer.writeheader()
        writer.writerows([dict(row) for row in rows])
        return StreamingResponse(
            iter([output.getvalue()]), media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=aegis-assets.csv"},
        )

    return app


app = create_app()

__all__ = ["app", "create_app"]
