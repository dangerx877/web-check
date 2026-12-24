"""/jobs: list/get/cancel/retry, events polling and Server-Sent Events stream."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, AsyncIterator, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from webcheck_pro.platform.jobs import Job

from .. import schemas as S
from ..access import ensure_job_readable, readable_jobs_clause
from ..auth import AuthInfo
from ..deps import Page, actor, api_state, pagination, parse_sort, require
from ..errors import ApiError, not_found
from ._util import event_dict, job_dict, like_pattern, page_out, paged

router = APIRouter(prefix="/jobs", tags=["jobs"])
JOB_SORT = {"id": Job.id, "created_at": Job.created_at, "finished_at": Job.finished_at, "priority": Job.priority,
            "status": Job.status, "kind": Job.kind}


def get_job_or_404(st: Any, job_id: int, info: AuthInfo | None = None) -> Job:
    """The job, or 404 if it does not exist or ``info`` may not see jobs of its kind."""
    j = st.platform.jobs.get(job_id)
    if j is None:
        raise not_found("job")
    if info is not None:
        ensure_job_readable(info.principal, j)
    return j


StatusFilter = Literal["queued", "running", "succeeded", "failed", "cancelled"]


def _may_manage(info: AuthInfo, job: Job) -> bool:
    return info.principal.has("jobs:manage") or job.created_by == info.principal.username


@router.get("", response_model=S.Page[S.JobOut])
def list_jobs(request: Request, page: Page = Depends(pagination),
              status: list[StatusFilter] | None = Query(None, max_length=5),
              kind: str | None = Query(None, max_length=100),
              created_by: str | None = Query(None, max_length=200), sort: str | None = Query(None, max_length=200),
              info: AuthInfo = Depends(require("data:read"))) -> dict:
    st = api_state(request)
    q = select(Job)
    visible = readable_jobs_clause(info.principal, Job.kind)
    if visible is not None:
        q = q.where(visible)
    if status:
        q = q.where(Job.status.in_(status))
    if kind:
        if "*" in kind:
            q = q.where(Job.kind.like(like_pattern(kind), escape="\\"))
        else:
            q = q.where(Job.kind == kind)
    if created_by:
        q = q.where(Job.created_by == created_by)
    rows, total = paged(st.platform, q, page, parse_sort(sort, JOB_SORT, "-id"))
    return page_out([job_dict(j, full=False) for j in rows], total, page)


@router.get("/kinds", response_model=list[S.JobKind])
def job_kinds(request: Request, info: AuthInfo = Depends(require("data:read"))) -> list[dict]:
    from ..access import may_read_job
    reg = api_state(request).platform.jobs.registry
    return [{"kind": k, "description": reg.get(k).description} for k in reg.kinds() if may_read_job(info.principal, k)]


@router.get("/{job_id}", response_model=S.JobOut)
def get_job(job_id: int, request: Request, info: AuthInfo = Depends(require("data:read"))) -> dict:
    return job_dict(get_job_or_404(api_state(request), job_id, info))


@router.post("/{job_id}/cancel", response_model=S.Message)
def cancel_job(job_id: int, request: Request, info: AuthInfo = Depends(require("data:read"))) -> dict:
    st = api_state(request)
    job = get_job_or_404(st, job_id, info)
    if not _may_manage(info, job):
        raise ApiError(403, "only the job's creator or holders of 'jobs:manage' may cancel it", code="forbidden")
    if not st.platform.jobs.cancel(job_id, actor=actor(info)):
        raise ApiError(409, f"job is {job.status}; nothing to cancel", code="conflict")
    return {"ok": True, "detail": "cancellation requested"}


@router.post("/{job_id}/retry", response_model=S.Message)
def retry_job(job_id: int, request: Request, info: AuthInfo = Depends(require("jobs:manage"))) -> dict:
    st = api_state(request)
    job = get_job_or_404(st, job_id, info)
    if not st.platform.jobs.retry(job_id, actor=actor(info)):
        raise ApiError(409, f"job is {job.status}; only failed or cancelled jobs can be retried", code="conflict")
    return {"ok": True, "detail": "re-queued"}


@router.get("/{job_id}/events", response_model=list[S.JobEventOut], summary="Poll events newer than ?after=")
def job_events(job_id: int, request: Request, after: int = Query(0, ge=0), limit: int = Query(500, ge=1, le=5000),
               info: AuthInfo = Depends(require("data:read"))) -> list[dict]:
    st = api_state(request)
    get_job_or_404(st, job_id, info)
    return [event_dict(e) for e in st.platform.jobs.events_since(job_id, after, limit)]


def _sse(event: str, data: Any, eid: int | None = None) -> bytes:
    out = ""
    if eid is not None:
        out += f"id: {eid}\n"
    out += f"event: {event}\n"
    payload = json.dumps(data, default=str, ensure_ascii=False)
    out += "".join(f"data: {line}\n" for line in payload.splitlines() or [""])
    return (out + "\n").encode("utf-8")


@router.get("/{job_id}/events/stream", summary="Server-Sent Events: job events until the job finishes",
            response_class=StreamingResponse,
            responses={200: {"content": {"text/event-stream": {}}},
                       429: {"description": "too many concurrent streams for this principal"}})
async def job_events_stream(job_id: int, request: Request, after: int = Query(0, ge=0),
                            info: AuthInfo = Depends(require("data:read"))) -> StreamingResponse:
    st = api_state(request)
    jobs = st.platform.jobs
    job0 = await run_in_threadpool(jobs.get, job_id)
    if job0 is None:
        raise not_found("job")
    ensure_job_readable(info.principal, job0)
    last = after
    lei = request.headers.get("last-event-id", "")
    if lei.isdigit() and len(lei) <= 18:
        last = max(last, int(lei))
    opts = st.options
    deadline = time.monotonic() + opts.sse_max_seconds
    # concurrent streams per principal (each open stream polls the database): OWASP API4
    key = info.principal.username
    if opts.sse_max_streams_per_user and st.sse_streams.get(key, 0) >= opts.sse_max_streams_per_user:
        raise ApiError(429, f"at most {opts.sse_max_streams_per_user} concurrent event streams per user",
                       code="too-many-streams", headers={"Retry-After": "5"})
    st.sse_streams[key] = st.sse_streams.get(key, 0) + 1
    bearer = request.headers.get("authorization", "").partition(" ")[2].strip()

    def still_authorized() -> bool:
        """Logout, password change, disabling the user, token revocation or losing the permission end
        an open stream within ``sse_auth_recheck_seconds`` instead of after ``sse_max_seconds``."""
        try:
            cur = st.auth.resolve(bearer)
        except Exception:  # noqa: BLE001 - any failure means "no longer authorized"
            return False
        from ..access import may_read_job
        return not cur.enrol_only and cur.principal.has("data:read") and may_read_job(cur.principal, job0.kind)

    async def gen() -> AsyncIterator[bytes]:
        nonlocal last
        next_check = time.monotonic() + max(1, opts.sse_auth_recheck_seconds)
        try:
            yield b"retry: 2000\n\n"
            idle = 0.0
            while time.monotonic() < deadline:
                if time.monotonic() >= next_check:
                    next_check = time.monotonic() + max(1, opts.sse_auth_recheck_seconds)
                    if not await run_in_threadpool(still_authorized):
                        yield _sse("unauthorized", {"detail": "authentication no longer valid; stream closed"})
                        return
                events = await run_in_threadpool(jobs.events_since, job_id, last, 500)
                for e in events:
                    last = e.id
                    yield _sse(e.kind, event_dict(e), e.id)
                if not events:
                    job = await run_in_threadpool(jobs.get, job_id)
                    if job is None or job.finished:
                        if job is not None:
                            more = await run_in_threadpool(jobs.events_since, job_id, last, 500)
                            for e in more:
                                last = e.id
                                yield _sse(e.kind, event_dict(e), e.id)
                            yield _sse("end", {"status": job.status, "progress": job.progress, "error": job.error})
                        return
                    if await request.is_disconnected():
                        return
                    await asyncio.sleep(0.4)
                    idle += 0.4
                    if idle >= 15:
                        idle = 0.0
                        yield b": keep-alive\n\n"
                else:
                    idle = 0.0
            yield _sse("timeout", {"detail": "stream time limit reached; reconnect with Last-Event-ID"})
        finally:
            release()

    released = False

    def release() -> None:
        nonlocal released
        if released:
            return
        released = True
        n = st.sse_streams.get(key, 1) - 1
        if n > 0:
            st.sse_streams[key] = n
        else:
            st.sse_streams.pop(key, None)

    return _CountedStream(gen(), release, media_type="text/event-stream",
                          headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


class _CountedStream(StreamingResponse):
    """Releases the stream slot however the response ends (also when the generator never started)."""

    def __init__(self, content: Any, release: Any, **kw: Any):
        super().__init__(content, **kw)
        self._release = release

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._release()
