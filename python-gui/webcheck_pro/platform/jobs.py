"""Database-backed job queue (``platform.jobs``).

Any process sharing the database can enqueue or execute jobs, so several workers on several
machines form a distributed worker pool. Claiming uses ``SELECT … FOR UPDATE SKIP LOCKED`` on
PostgreSQL and an atomic ``UPDATE … WHERE status='queued'`` with a claim token on SQLite.

Define a handler (usually in your package's ``register(platform)``)::

    @platform.jobs.handler("crawler.crawl", max_attempts=2)
    def crawl(ctx: JobContext, payload: dict) -> dict:
        for i, url in enumerate(urls):
            ctx.check_cancelled()            # raises JobCancelled if the user cancelled
            ctx.progress(i / len(urls), f"fetching {url}")
        ctx.log("done", pages=len(urls))
        return {"pages": len(urls)}          # JSON-serialisable result

    job_id = platform.jobs.enqueue("crawler.crawl", {"seed": "https://example.com"}, created_by="alice")
    events = platform.jobs.events_since(job_id, last_id=0)   # poll for live progress / logs

Errors: raise :class:`PermanentJobError` to fail without retry, :class:`RetryJob` to retry after a
given delay; any other exception retries with exponential backoff until ``max_attempts``.
"""

from __future__ import annotations

import datetime as _dt
import enum
import json
import logging
import random
import threading
import time
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from sqlalchemy import (Boolean, Float, ForeignKey, Index, Integer, String, Text, delete, func, select,
                        update)
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, BigIntPK, Database, JSONType, UTCDateTime, lock_key, new_uuid, utcnow

log = logging.getLogger(__name__)


class JobStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @classmethod
    def finished(cls) -> tuple[str, ...]:
        return (cls.SUCCEEDED.value, cls.FAILED.value, cls.CANCELLED.value)


class JobCancelled(Exception):
    """Raised inside a handler (via ``ctx.check_cancelled()``) when cancellation was requested."""


class PermanentJobError(Exception):
    """Fail the job immediately, without further retries."""


class RetryJob(Exception):
    """Request a retry after ``delay`` seconds (counts as an attempt)."""

    def __init__(self, message: str = "retry requested", delay: float | None = None):
        super().__init__(message)
        self.delay = delay


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (Index("ix_jobs_claim", "status", "priority", "run_after"),
                      Index("ix_jobs_kind_status", "kind", "status"),
                      Index("ix_jobs_dedupe", "dedupe_key"))

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(100), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=JobStatus.QUEUED.value)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    run_after: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    locked_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    locked_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    heartbeat: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    claim_token: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    progress: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    progress_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    result: Mapped[Any] = mapped_column(JSONType, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(200), nullable=False, default="system")
    dedupe_key: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    started_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    @property
    def finished(self) -> bool:
        return self.status in JobStatus.finished()

    def __repr__(self) -> str:
        return f"<Job {self.id} {self.kind} {self.status} {self.progress:.0%}>"


class JobEvent(Base):
    __tablename__ = "job_events"
    __table_args__ = (Index("ix_job_events_job", "job_id", "id"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False)
    ts: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)          # progress | log | status
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    progress: Mapped[float | None] = mapped_column(Float, nullable=True)
    data: Mapped[Any] = mapped_column(JSONType, nullable=True)


def _jsonable(v: Any) -> Any:
    return json.loads(json.dumps(v, default=str)) if v is not None else None


# ------------------------------------------------------------ registry --
@dataclass
class HandlerSpec:
    kind: str
    fn: Callable[["JobContext", dict], Any]
    max_attempts: int | None = None
    description: str = ""


class JobRegistry:
    def __init__(self) -> None:
        self._handlers: dict[str, HandlerSpec] = {}

    def handler(self, kind: str, *, max_attempts: int | None = None, description: str = "") -> Callable:
        """Decorator registering ``fn(ctx, payload) -> result`` for jobs of ``kind``."""
        def deco(fn: Callable) -> Callable:
            self.register(kind, fn, max_attempts=max_attempts, description=description)
            return fn
        return deco

    def register(self, kind: str, fn: Callable, *, max_attempts: int | None = None, description: str = "") -> None:
        if not kind or len(kind) > 100:
            raise ValueError("job kind must be 1-100 characters")
        self._handlers[kind] = HandlerSpec(kind, fn, max_attempts, description or (fn.__doc__ or "").strip())

    def get(self, kind: str) -> HandlerSpec | None:
        return self._handlers.get(kind)

    def kinds(self) -> list[str]:
        return sorted(self._handlers)

    def __contains__(self, kind: str) -> bool:
        return kind in self._handlers


# ------------------------------------------------------------- context --
class JobContext:
    """Handed to job handlers."""

    PROGRESS_MIN_INTERVAL = 0.5
    CANCEL_POLL_INTERVAL = 1.0

    def __init__(self, queue: "JobQueue", job: Job, worker_id: str, platform: Any = None,
                 cancel_flag: threading.Event | None = None):
        self.queue = queue
        self.platform = platform
        self.job_id: int = job.id
        self.kind: str = job.kind
        self.payload: dict = job.payload or {}
        self.attempt: int = job.attempts
        self.max_attempts: int = job.max_attempts
        self.created_by: str = job.created_by
        self.worker_id = worker_id
        self.claim_token = job.claim_token
        self._cancel = cancel_flag or threading.Event()
        self._last_progress_write = 0.0
        self._last_fraction = -1.0
        self._last_cancel_poll = 0.0

    def progress(self, fraction: float, message: str | None = None, *, force: bool = False) -> None:
        """Report progress in [0, 1]. Writes are throttled (≥0.5 s apart unless the message changes
        materially or ``force``)."""
        fraction = max(0.0, min(1.0, float(fraction)))
        now = time.monotonic()
        if not force and now - self._last_progress_write < self.PROGRESS_MIN_INTERVAL \
                and abs(fraction - self._last_fraction) < 0.05 and fraction < 1.0:
            return
        self._last_progress_write = now
        self._last_fraction = fraction
        self.queue.set_progress(self.job_id, fraction, message, token=self.claim_token)

    def log(self, message: str, level: str = "info", **data: Any) -> None:
        self.queue.add_event(self.job_id, "log", str(message), level=level, data=data or None)

    def is_cancelled(self) -> bool:
        if self._cancel.is_set():
            return True
        now = time.monotonic()
        if now - self._last_cancel_poll >= self.CANCEL_POLL_INTERVAL:
            self._last_cancel_poll = now
            if self.queue.cancel_requested(self.job_id):
                self._cancel.set()
        return self._cancel.is_set()

    def check_cancelled(self) -> None:
        if self.is_cancelled():
            raise JobCancelled()


# --------------------------------------------------------------- queue --
class JobQueue:
    def __init__(self, db: Database, registry: JobRegistry | None = None, *, default_max_attempts: int = 3,
                 backoff_base: float = 5.0, backoff_max: float = 3600.0,
                 audit: Callable[..., Any] | None = None):
        self.db = db
        self.registry = registry or JobRegistry()
        self.default_max_attempts = default_max_attempts
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self._audit = audit
        self.wakeup = threading.Event()    # set on local enqueue so in-process workers react fast

    def handler(self, kind: str, **kw: Any) -> Callable:
        return self.registry.handler(kind, **kw)

    # ------------------------------------------------------- producer --
    def enqueue(self, kind: str, payload: dict | None = None, *, priority: int = 0, max_attempts: int | None = None,
                run_after: _dt.datetime | None = None, delay: float | None = None, created_by: str = "system",
                dedupe_key: str | None = None, session: Any = None) -> int:
        """Queue a job; returns its id. With ``dedupe_key`` an existing queued/running job with the same
        key is returned instead of creating a duplicate."""
        spec = self.registry.get(kind)
        attempts = max_attempts or (spec.max_attempts if spec and spec.max_attempts else self.default_max_attempts)
        when = run_after or utcnow()
        if delay:
            when = when + _dt.timedelta(seconds=delay)

        def _do(s: Any) -> int:
            if dedupe_key:
                # Serialise check-then-insert per key: on PostgreSQL (READ COMMITTED) two concurrent
                # producers would otherwise both see "no active job" and insert duplicates. SQLite
                # write transactions are already serialised (BEGIN IMMEDIATE).
                self.db.advisory_lock(s, lock_key("wcp:job-dedupe:" + dedupe_key))
                existing = s.execute(select(Job.id).where(
                    Job.dedupe_key == dedupe_key,
                    Job.status.in_([JobStatus.QUEUED.value, JobStatus.RUNNING.value])).limit(1)).scalar()
                if existing:
                    return int(existing)
            job = Job(kind=kind, payload=_jsonable(payload or {}), priority=int(priority), max_attempts=max(1, attempts),
                      run_after=when, created_by=created_by[:200], dedupe_key=dedupe_key)
            s.add(job)
            s.flush()
            return int(job.id)
        if session is not None:
            jid = _do(session)
        else:
            with self.db.session_scope() as s:
                jid = _do(s)
        self.wakeup.set()
        return jid

    def get(self, job_id: int) -> Job | None:
        with self.db.session_scope(readonly=True) as s:
            return s.get(Job, job_id)

    def list(self, *, status: str | Iterable[str] | None = None, kind: str | None = None,
             created_by: str | None = None, limit: int = 100, offset: int = 0) -> list[Job]:
        q = select(Job)
        if status:
            q = q.where(Job.status.in_([status] if isinstance(status, str) else list(status)))
        if kind:
            q = q.where(Job.kind == kind)
        if created_by:
            q = q.where(Job.created_by == created_by)
        q = q.order_by(Job.id.desc()).limit(max(1, min(limit, 5000))).offset(max(0, offset))
        with self.db.session_scope(readonly=True) as s:
            return list(s.execute(q).scalars().all())

    def stats(self) -> dict[str, int]:
        with self.db.session_scope(readonly=True) as s:
            rows = s.execute(select(Job.status, func.count()).group_by(Job.status)).all()
        out = {st.value: 0 for st in JobStatus}
        out.update({r[0]: int(r[1]) for r in rows})
        return out

    def cancel(self, job_id: int, *, actor: str = "system") -> bool:
        """Cancel a queued job immediately or request cancellation of a running job."""
        now = utcnow()
        with self.db.session_scope() as s:
            n = s.execute(update(Job).where(Job.id == job_id, Job.status == JobStatus.QUEUED.value)
                          .values(status=JobStatus.CANCELLED.value, finished_at=now, cancel_requested=True)).rowcount
            if n:
                s.add(JobEvent(job_id=job_id, kind="status", message="cancelled", data={"by": actor}))
            else:
                n = s.execute(update(Job).where(Job.id == job_id, Job.status == JobStatus.RUNNING.value)
                              .values(cancel_requested=True)).rowcount
                if n:
                    s.add(JobEvent(job_id=job_id, kind="status", message="cancellation requested", data={"by": actor}))
        if n and self._audit:
            self._audit(actor, "job.cancel", "job", str(job_id), {})
        return bool(n)

    def retry(self, job_id: int, *, actor: str = "system") -> bool:
        """Re-queue a failed or cancelled job (attempt counter reset)."""
        with self.db.session_scope() as s:
            n = s.execute(update(Job).where(Job.id == job_id, Job.status.in_(
                [JobStatus.FAILED.value, JobStatus.CANCELLED.value])).values(
                status=JobStatus.QUEUED.value, attempts=0, run_after=utcnow(), error=None, cancel_requested=False,
                finished_at=None, locked_by=None, claim_token=None, progress=0.0)).rowcount
            if n:
                s.add(JobEvent(job_id=job_id, kind="status", message="re-queued", data={"by": actor}))
        if n:
            self.wakeup.set()
            if self._audit:
                self._audit(actor, "job.retry", "job", str(job_id), {})
        return bool(n)

    def events_since(self, job_id: int, last_id: int = 0, limit: int = 500) -> list[JobEvent]:
        """Events (progress/log/status) newer than ``last_id`` – poll this for live monitoring."""
        with self.db.session_scope(readonly=True) as s:
            return list(s.execute(select(JobEvent).where(JobEvent.job_id == job_id, JobEvent.id > last_id)
                                  .order_by(JobEvent.id).limit(max(1, min(limit, 5000)))).scalars().all())

    def wait(self, job_id: int, timeout: float = 30.0, poll: float = 0.05) -> Job:
        """Block until the job finishes (or ``TimeoutError``)."""
        end = time.monotonic() + timeout
        while True:
            job = self.get(job_id)
            if job is None:
                raise KeyError(job_id)
            if job.finished:
                return job
            if time.monotonic() > end:
                raise TimeoutError(f"job {job_id} still {job.status} after {timeout}s")
            time.sleep(poll)

    def purge(self, older_than: _dt.timedelta | None = None, *, before: _dt.datetime | None = None) -> int:
        """Delete finished jobs (and their events) that finished more than ``older_than`` ago, or
        before the absolute time ``before``."""
        if (older_than is None) == (before is None):
            raise ValueError("give exactly one of older_than or before")
        cutoff = before if before is not None else utcnow() - older_than  # type: ignore[operator]
        with self.db.session_scope() as s:
            ids = select(Job.id).where(Job.status.in_(JobStatus.finished()), Job.finished_at < cutoff)
            s.execute(delete(JobEvent).where(JobEvent.job_id.in_(ids)))
            return s.execute(delete(Job).where(Job.status.in_(JobStatus.finished()), Job.finished_at < cutoff)).rowcount

    # ------------------------------------------------------- consumer --
    def claim(self, worker_id: str, kinds: Iterable[str] | None = None) -> Job | None:
        """Atomically claim the next runnable job (highest priority, oldest first)."""
        kinds = list(kinds) if kinds is not None else None
        if kinds is not None and not kinds:
            return None
        now = utcnow()
        token = new_uuid()
        c = Job.__table__.alias("cand")   # alias: avoid auto-correlation with the UPDATE target
        cand = select(c.c.id).where(c.c.status == JobStatus.QUEUED.value, c.c.run_after <= now)
        if kinds is not None:
            cand = cand.where(c.c.kind.in_(kinds))
        cand = cand.order_by(c.c.priority.desc(), c.c.run_after, c.c.id).limit(1)
        if self.db.is_postgres:
            cand = cand.with_for_update(skip_locked=True)
        stmt = (update(Job).where(Job.id == cand.scalar_subquery(), Job.status == JobStatus.QUEUED.value)
                .values(status=JobStatus.RUNNING.value, locked_by=worker_id[:200], locked_at=now, heartbeat=now,
                        claim_token=token, attempts=Job.attempts + 1,
                        started_at=func.coalesce(Job.started_at, now))
                .execution_options(synchronize_session=False))
        with self.db.session_scope() as s:
            if s.execute(stmt).rowcount != 1:
                return None
            job = s.execute(select(Job).where(Job.claim_token == token)).scalar_one()
            s.add(JobEvent(job_id=job.id, kind="status", message=f"running (attempt {job.attempts})",
                           data={"worker": worker_id}))
            return job

    def heartbeat(self, worker_id: str, job_ids: Iterable[int]) -> list[int]:
        """Refresh heartbeats; returns the ids the worker must stop: cancellation was requested, or
        the job is no longer running under this worker (its lock was recovered after a stall and it
        may already run elsewhere – continuing would duplicate side effects)."""
        ids = list(job_ids)
        if not ids:
            return []
        with self.db.session_scope() as s:
            s.execute(update(Job).where(Job.id.in_(ids), Job.locked_by == worker_id,
                                        Job.status == JobStatus.RUNNING.value).values(heartbeat=utcnow()))
            rows = s.execute(select(Job.id, Job.cancel_requested, Job.locked_by, Job.status)
                             .where(Job.id.in_(ids))).all()
        found = {r.id for r in rows}
        stop = [r.id for r in rows if r.cancel_requested or r.locked_by != worker_id
                or r.status != JobStatus.RUNNING.value]
        return sorted(set(stop) | (set(ids) - found))      # deleted rows: stop as well

    def cancel_requested(self, job_id: int) -> bool:
        with self.db.session_scope(readonly=True) as s:
            return bool(s.execute(select(Job.cancel_requested).where(Job.id == job_id)).scalar())

    def set_progress(self, job_id: int, fraction: float, message: str | None = None, *, token: str | None = None) -> None:
        vals: dict[str, Any] = {"progress": fraction, "heartbeat": utcnow()}
        if message is not None:
            vals["progress_message"] = str(message)[:2000]
        with self.db.session_scope() as s:
            cond = [Job.id == job_id]
            if token:
                cond.append(Job.claim_token == token)
            if s.execute(update(Job).where(*cond).values(**vals)).rowcount != 1:
                return          # lock lost (recovered by another worker) or job gone: no stray events
            s.add(JobEvent(job_id=job_id, kind="progress", progress=fraction,
                           message=str(message)[:2000] if message else ""))

    def add_event(self, job_id: int, kind: str, message: str, *, level: str = "info",
                  progress: float | None = None, data: Any = None) -> None:
        with self.db.session_scope() as s:
            s.add(JobEvent(job_id=job_id, kind=kind, level=level[:16], message=message[:10000], progress=progress,
                           data=_jsonable(data)))

    def complete(self, job: Job | JobContext, result: Any = None) -> bool:
        tok = job.claim_token
        jid = job.id if isinstance(job, Job) else job.job_id
        with self.db.session_scope() as s:
            n = s.execute(update(Job).where(Job.id == jid, Job.claim_token == tok,
                                            Job.status == JobStatus.RUNNING.value).values(
                status=JobStatus.SUCCEEDED.value, result=_jsonable(result), progress=1.0, finished_at=utcnow(),
                locked_by=None, claim_token=None, error=None)).rowcount
            if n:
                s.add(JobEvent(job_id=jid, kind="status", message="succeeded", progress=1.0))
        return bool(n)

    def backoff(self, attempts: int) -> float:
        base = min(self.backoff_max, self.backoff_base * (2 ** max(0, attempts - 1)))
        return base * (1 + random.random() * 0.1)

    def fail(self, job: Job | JobContext, error: str, *, retry: bool = True, delay: float | None = None,
             detail: str | None = None) -> str:
        """Record a failure; re-queue with backoff while attempts remain. Returns the new status."""
        jid = job.id if isinstance(job, Job) else job.job_id
        tok = job.claim_token
        with self.db.session_scope() as s:
            row = s.execute(select(Job.attempts, Job.max_attempts, Job.cancel_requested)
                            .where(Job.id == jid, Job.claim_token == tok)).first()
            if row is None:
                return "lost"   # lock was recovered by someone else
            can_retry = retry and row.attempts < row.max_attempts and not row.cancel_requested
            if can_retry:
                wait = self.backoff(row.attempts) if delay is None else max(0.0, delay)
                status = JobStatus.QUEUED.value
                vals = dict(status=status, run_after=utcnow() + _dt.timedelta(seconds=wait), locked_by=None,
                            claim_token=None, error=error[:10000])
                msg = f"attempt {row.attempts} failed; retry in {wait:.1f}s: {error[:500]}"
            else:
                status = JobStatus.FAILED.value
                vals = dict(status=status, finished_at=utcnow(), locked_by=None, claim_token=None, error=error[:10000])
                msg = f"failed: {error[:500]}"
            if s.execute(update(Job).where(Job.id == jid, Job.claim_token == tok,
                                           Job.status == JobStatus.RUNNING.value).values(**vals)).rowcount != 1:
                return "lost"
            s.add(JobEvent(job_id=jid, kind="status", level="error", message=msg,
                           data={"traceback": detail[-8000:]} if detail else None))
        return status

    def mark_cancelled(self, job: Job | JobContext) -> None:
        jid = job.id if isinstance(job, Job) else job.job_id
        with self.db.session_scope() as s:
            n = s.execute(update(Job).where(Job.id == jid, Job.claim_token == job.claim_token,
                                            Job.status == JobStatus.RUNNING.value).values(
                status=JobStatus.CANCELLED.value, finished_at=utcnow(), locked_by=None, claim_token=None)).rowcount
            if n:
                s.add(JobEvent(job_id=jid, kind="status", message="cancelled"))

    def release(self, job: Job | JobContext, reason: str = "worker shutting down") -> bool:
        """Give a claimed job back to the queue without consuming an attempt (graceful shutdown
        before the handler started)."""
        jid = job.id if isinstance(job, Job) else job.job_id
        with self.db.session_scope() as s:
            n = s.execute(update(Job).where(Job.id == jid, Job.claim_token == job.claim_token,
                                            Job.status == JobStatus.RUNNING.value).values(
                status=JobStatus.QUEUED.value, locked_by=None, claim_token=None, run_after=utcnow(),
                attempts=func.max(Job.attempts - 1, 0) if self.db.is_sqlite else func.greatest(Job.attempts - 1, 0)
            )).rowcount
            if n:
                s.add(JobEvent(job_id=jid, kind="status", level="warning", message=f"released: {reason}"))
        if n:
            self.wakeup.set()
        return bool(n)

    def recover_stale(self, stale_after: float) -> int:
        """Re-queue (or fail, when out of attempts) running jobs whose heartbeat is older than
        ``stale_after`` seconds – their worker died. Re-queued jobs wait the normal retry backoff, so
        a "poison" job that crashes its worker process does not hammer every worker in turn."""
        cutoff = utcnow() - _dt.timedelta(seconds=stale_after)
        n = 0
        with self.db.session_scope() as s:
            rows = s.execute(select(Job.id, Job.attempts, Job.max_attempts, Job.locked_by, Job.cancel_requested)
                             .where(Job.status == JobStatus.RUNNING.value, Job.heartbeat < cutoff)).all()
            for r in rows:
                if r.cancel_requested:
                    vals = dict(status=JobStatus.CANCELLED.value, finished_at=utcnow())
                    msg = "cancelled (worker lost)"
                elif r.attempts < r.max_attempts:
                    wait = self.backoff(r.attempts)
                    vals = dict(status=JobStatus.QUEUED.value, run_after=utcnow() + _dt.timedelta(seconds=wait),
                                error=f"worker {r.locked_by} stopped responding")
                    msg = f"worker {r.locked_by} stopped responding; re-queued (retry in {wait:.1f}s)"
                else:
                    vals = dict(status=JobStatus.FAILED.value, finished_at=utcnow(),
                                error=f"worker {r.locked_by} stopped responding (attempts exhausted)")
                    msg = "failed: worker lost and attempts exhausted"
                k = s.execute(update(Job).where(Job.id == r.id, Job.status == JobStatus.RUNNING.value,
                                                Job.heartbeat < cutoff)
                              .values(locked_by=None, claim_token=None, **vals)).rowcount
                if k:
                    n += k
                    s.add(JobEvent(job_id=r.id, kind="status", level="warning", message=msg))
        if n:
            self.wakeup.set()
        return n

    # ------------------------------------------------------ execution --
    def execute(self, job: Job, worker_id: str, *, platform: Any = None,
                cancel_flag: threading.Event | None = None) -> str:
        """Run a claimed job in the current thread; returns its final/new status."""
        spec = self.registry.get(job.kind)
        if spec is None:
            return self.fail(job, f"no handler registered for job kind {job.kind!r}", retry=False)
        ctx = JobContext(self, job, worker_id, platform, cancel_flag)
        try:
            if ctx.is_cancelled():
                raise JobCancelled()
            result = spec.fn(ctx, job.payload or {})
        except JobCancelled:
            self.mark_cancelled(job)
            return JobStatus.CANCELLED.value
        except PermanentJobError as e:
            return self.fail(job, f"{type(e).__name__}: {e}", retry=False, detail=traceback.format_exc())
        except RetryJob as e:
            return self.fail(job, str(e), retry=True, delay=e.delay)
        except Exception as e:  # noqa: BLE001 - handler errors are recorded, never crash the worker
            log.warning("job %s (%s) failed: %s", job.id, job.kind, e)
            return self.fail(job, f"{type(e).__name__}: {e}", retry=True, detail=traceback.format_exc())
        self.complete(job, result)
        return JobStatus.SUCCEEDED.value
