import datetime as dt
import threading
import time

from sqlalchemy import update

from webcheck_pro.platform.db import utcnow
from webcheck_pro.platform.jobs import Job, JobQueue, PermanentJobError, RetryJob
from webcheck_pro.platform.worker import Worker


def test_enqueue_run_and_progress_events(platform):
    q = platform.jobs

    @q.handler("demo.sum")
    def _sum(ctx, payload):
        n = payload["n"]
        for i in range(n):
            ctx.progress((i + 1) / n, f"step {i + 1}", force=True)
        ctx.log("finished", total=n)
        return {"sum": sum(range(n))}

    jid = q.enqueue("demo.sum", {"n": 4}, created_by="alice")
    assert q.get(jid).status == "queued"
    w = Worker(platform, concurrency=1)
    assert w.run_until_idle(10) == 1
    job = q.get(jid)
    assert job.status == "succeeded" and job.result == {"sum": 6} and job.progress == 1.0
    evs = q.events_since(jid)
    kinds = [e.kind for e in evs]
    assert kinds[0] == "status" and "progress" in kinds and "log" in kinds and kinds[-1] == "status"
    prog = [e.progress for e in evs if e.kind == "progress"]
    assert prog == sorted(prog) and prog[-1] == 1.0
    later = q.events_since(jid, last_id=evs[2].id)
    assert [e.id for e in later] == [e.id for e in evs[3:]]
    assert next(e for e in evs if e.kind == "log").data == {"total": 4}


def test_concurrent_claims_no_double_processing(platform):
    q = platform.jobs
    n_jobs = 40
    ids = [q.enqueue("demo.noop", {"i": i}) for i in range(n_jobs)]
    claimed: list[int] = []
    lock = threading.Lock()
    errors = []

    def claimer(wid):
        try:
            while True:
                job = q.claim(f"w{wid}", ["demo.noop"])
                if job is None:
                    return
                with lock:
                    claimed.append(job.id)
                q.complete(job, {"by": wid})
        except Exception as e:  # pragma: no cover
            errors.append(e)
    threads = [threading.Thread(target=claimer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors
    assert sorted(claimed) == sorted(ids)            # each exactly once
    assert q.stats()["succeeded"] == n_jobs


def test_priority_and_run_after(platform):
    q = platform.jobs
    low = q.enqueue("demo.p", priority=0)
    high = q.enqueue("demo.p", priority=10)
    future = q.enqueue("demo.p", priority=100, delay=3600)
    assert q.claim("w", ["demo.p"]).id == high
    assert q.claim("w", ["demo.p"]).id == low
    assert q.claim("w", ["demo.p"]) is None
    assert q.get(future).status == "queued"
    assert q.claim("w", ["other.kind"]) is None


def test_retries_with_backoff_then_failure(platform):
    q = platform.jobs
    attempts = []

    @q.handler("demo.flaky", max_attempts=3)
    def flaky(ctx, payload):
        attempts.append(ctx.attempt)
        raise RuntimeError("temporary outage")

    jid = q.enqueue("demo.flaky")
    w = Worker(platform)
    w.process_one()
    job = q.get(jid)
    assert job.status == "queued" and job.attempts == 1 and "temporary outage" in job.error
    assert job.run_after > utcnow() - dt.timedelta(seconds=1)
    for _ in range(2):
        with platform.db.session_scope() as s:       # skip the backoff wait
            s.execute(update(Job).where(Job.id == jid).values(run_after=utcnow()))
        w.process_one()
    job = q.get(jid)
    assert job.status == "failed" and job.attempts == 3 and attempts == [1, 2, 3]
    assert any("traceback" in (e.data or {}) for e in q.events_since(jid))
    assert q.retry(jid) and q.get(jid).status == "queued" and q.get(jid).attempts == 0


def test_backoff_growth():
    q = JobQueue.__new__(JobQueue)
    q.backoff_base, q.backoff_max = 2.0, 30.0
    b = [q.backoff(a) for a in (1, 2, 3, 4, 10)]
    assert 2.0 <= b[0] <= 2.2 and 4.0 <= b[1] <= 4.4 and 8.0 <= b[2] <= 8.8 and 16 <= b[3] <= 17.6
    assert 30.0 <= b[4] <= 33.0


def test_permanent_error_and_retry_request(platform):
    q = platform.jobs

    @q.handler("demo.perm", max_attempts=5)
    def perm(ctx, payload):
        raise PermanentJobError("bad input")

    @q.handler("demo.later", max_attempts=5)
    def later(ctx, payload):
        if ctx.attempt == 1:
            raise RetryJob("rate limited", delay=0)
        return "ok"

    a, b = q.enqueue("demo.perm"), q.enqueue("demo.later")
    Worker(platform).run_until_idle(10)
    assert q.get(a).status == "failed" and q.get(a).attempts == 1
    assert q.get(b).status == "succeeded" and q.get(b).attempts == 2 and q.get(b).result == "ok"


def test_unknown_kind_fails(platform):
    q = platform.jobs
    jid = q.enqueue("nobody.handles.this")
    job = q.claim("w", None)
    q.execute(job, "w")
    assert q.get(jid).status == "failed" and "no handler" in q.get(jid).error


def test_stale_lock_recovery(platform):
    q = platform.jobs
    jid = q.enqueue("demo.crash", max_attempts=2)
    job = q.claim("dead-worker", ["demo.crash"])
    assert job.id == jid
    assert q.recover_stale(60) == 0                      # heartbeat is fresh
    with platform.db.session_scope() as s:
        s.execute(update(Job).where(Job.id == jid).values(heartbeat=utcnow() - dt.timedelta(minutes=10)))
    assert q.recover_stale(60) == 1
    assert q.get(jid).status == "queued" and q.get(jid).locked_by is None
    assert q.complete(job, "late result") is False       # the dead worker's token is no longer valid
    assert q.get(jid).run_after > job.locked_at          # recovered jobs wait the retry backoff
    with platform.db.session_scope() as s:
        s.execute(update(Job).where(Job.id == jid).values(run_after=utcnow() - dt.timedelta(seconds=1)))
    job2 = q.claim("w2", ["demo.crash"])
    with platform.db.session_scope() as s:
        s.execute(update(Job).where(Job.id == jid).values(heartbeat=utcnow() - dt.timedelta(minutes=10)))
    assert q.recover_stale(60) == 1
    assert q.get(job2.id).status == "failed"             # attempts exhausted


def test_cancel_queued_and_running(platform):
    q = platform.jobs
    started = threading.Event()

    @q.handler("demo.long")
    def long(ctx, payload):
        started.set()
        for _ in range(500):
            ctx.check_cancelled()
            time.sleep(0.01)
        return "finished"

    queued = q.enqueue("demo.noop2")
    assert q.cancel(queued) and q.get(queued).status == "cancelled"
    assert q.cancel(queued) is False
    jid = q.enqueue("demo.long")
    w = Worker(platform, concurrency=2, heartbeat_interval=0.1, poll_interval=0.05).start()
    try:
        assert started.wait(10)
        assert q.cancel(jid, actor="bob")
        job = q.wait(jid, timeout=10)
        assert job.status == "cancelled"
    finally:
        w.stop()
    assert any(e.message == "cancellation requested" for e in q.events_since(jid))
    assert platform.audit.query(action="job.cancel")


def test_background_worker_picks_up_jobs(platform):
    q = platform.jobs

    @q.handler("demo.echo")
    def echo(ctx, payload):
        return payload

    platform.start_background(scheduler=False)
    try:
        jid = q.enqueue("demo.echo", {"x": 1})
        assert q.wait(jid, timeout=10).result == {"x": 1}
    finally:
        platform.stop_background()


def test_dedupe_and_purge(platform):
    q = platform.jobs
    a = q.enqueue("demo.d", dedupe_key="k1")
    assert q.enqueue("demo.d", dedupe_key="k1") == a
    q.cancel(a)
    b = q.enqueue("demo.d", dedupe_key="k1")
    assert b != a
    with platform.db.session_scope() as s:
        s.execute(update(Job).where(Job.id == a).values(finished_at=utcnow() - dt.timedelta(days=40)))
    assert q.purge(dt.timedelta(days=30)) == 1
    assert q.get(a) is None and q.get(b) is not None
