"""Background job handlers for research (run by platform workers)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from ..platform.jobs import JobContext, PermanentJobError, RetryJob
from ..platform.security import Principal
from .connectors import ResearchInputError, ResearchNotFound, ResearchRateLimited
from .models import ResearchOrganisation, ResearchOrgFact, ResearchSourceRecord


def _principal(ctx: JobContext) -> Principal:
    return Principal(ctx.created_by or "system", None, ("admin",), frozenset({"*"}), via="system")


def search_job(ctx: JobContext, payload: dict) -> dict:
    svc = ctx.platform.research
    q = payload.get("query") or ""
    params = {k: payload[k] for k in svc.SEARCH_PARAMS if payload.get(k)}
    try:
        out = svc.search_organisations(q, principal=_principal(ctx),
                                       progress=lambda f, m: (ctx.check_cancelled(), ctx.progress(f, m)), **params)
    except ResearchInputError as e:
        raise PermanentJobError(str(e)) from None
    return out.to_dict()


def fetch_job(ctx: JobContext, payload: dict) -> dict:
    svc = ctx.platform.research
    p = _principal(ctx)
    ctx.progress(0.1, f"fetching {payload.get('source')}:{payload.get('id')}")
    try:
        bundle = svc.fetch_organisation(payload["source"], str(payload["id"]), principal=p)
    except (ResearchInputError, ResearchNotFound, KeyError) as e:
        raise PermanentJobError(str(e)) from None
    except ResearchRateLimited as e:
        raise RetryJob(str(e), delay=e.retry_after or 60) from None
    ctx.progress(0.7, "saving")
    org_id = svc.save_bundle(bundle, workspace_id=payload.get("workspace_id"), principal=p) if payload.get("save", True) else None
    return {"org_id": org_id, "bundle": bundle.to_dict() if not payload.get("save", True) else None,
            "warnings": bundle.warnings}


def refresh_job(ctx: JobContext, payload: dict) -> dict:
    """Re-fetch saved organisations from the sources they were collected from (scheduled sync)."""
    svc = ctx.platform.research
    p = _principal(ctx)
    max_orgs = int(payload.get("max_orgs", 50))
    with ctx.platform.db.session_scope(readonly=True) as s:
        pairs = s.execute(select(ResearchSourceRecord.connector, ResearchSourceRecord.source_id).join(
            ResearchOrgFact, ResearchOrgFact.source_record_id == ResearchSourceRecord.id).join(
            ResearchOrganisation, ResearchOrganisation.id == ResearchOrgFact.org_id).where(
            ResearchSourceRecord.entity_type == "organisation", ResearchOrganisation.stub.is_(False),
            ResearchOrganisation.merged_into_id.is_(None)).distinct().order_by(ResearchSourceRecord.connector)).all()
    done, errors = 0, []
    pairs = pairs[:max_orgs]
    for i, (conn, sid) in enumerate(pairs):
        ctx.check_cancelled()
        ctx.progress(i / max(1, len(pairs)), f"{conn}:{sid}")
        try:
            c = svc.connector(conn)
            if "fetch_organisation" not in c.capabilities or not c.status().ready:
                continue
            svc.save_bundle(svc.fetch_organisation(conn, sid, principal=p), principal=p)
            done += 1
        except Exception as e:  # noqa: BLE001 - keep refreshing the others
            errors.append(f"{conn}:{sid}: {e}")
            ctx.log("refresh failed", level="warning", source=conn, id=sid, error=str(e))
    return {"refreshed": done, "errors": errors[:50]}


def geocode_job(ctx: JobContext, payload: dict) -> dict:
    return {"points": ctx.platform.research.geocode_organisation(int(payload["org_id"]), principal=_principal(ctx))}


def register_jobs(platform: Any) -> None:
    reg = platform.jobs.registry
    reg.register("research.search", search_job, max_attempts=2, description="Search organisations in research sources")
    reg.register("research.fetch", fetch_job, max_attempts=3, description="Fetch and save an organisation")
    reg.register("research.refresh", refresh_job, max_attempts=1, description="Refresh saved organisations")
    reg.register("research.geocode", geocode_job, max_attempts=2, description="Geocode organisation addresses")
