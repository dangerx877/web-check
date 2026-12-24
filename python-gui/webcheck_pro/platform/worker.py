"""Job workers.

* **In-process** (desktop GUI): ``w = Worker(platform, concurrency=4); w.start(); …; w.stop()``
  – a dispatcher thread claims jobs into a thread pool; a heartbeat thread keeps locks alive and
  propagates cancellation requests.
* **Standalone** (servers): ``python -m webcheck_pro worker --concurrency 8`` runs
  :meth:`Worker.run_forever`. Start as many as you like on any machine sharing the database.
* Tests/CLI: :meth:`Worker.run_until_idle` processes everything currently runnable and returns.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Iterable

from .jobs import JobQueue

log = logging.getLogger(__name__)


def default_worker_id() -> str:
    return f"{socket.gethostname()[:60]}:{os.getpid()}:{uuid.uuid4().hex[:6]}"


class Worker:
    def __init__(self, platform: Any = None, *, queue: JobQueue | None = None, concurrency: int | None = None,
                 kinds: Iterable[str] | None = None, poll_interval: float | None = None,
                 heartbeat_interval: float | None = None, stale_after: float | None = None,
                 worker_id: str | None = None):
        if queue is None and platform is None:
            raise ValueError("Worker needs a platform or a queue")
        self.platform = platform
        self.queue: JobQueue = queue or platform.jobs
        wcfg = platform.config.workers if platform is not None else None
        self.concurrency = max(1, concurrency or (wcfg.concurrency if wcfg else 4))
        self.poll_interval = poll_interval or (wcfg.poll_interval if wcfg else 1.0)
        self.heartbeat_interval = heartbeat_interval or (wcfg.heartbeat_interval if wcfg else 10.0)
        self.stale_after = stale_after or (wcfg.stale_after if wcfg else 120.0)
        self._kinds = list(kinds) if kinds is not None else None
        self.worker_id = worker_id or default_worker_id()
        self._stop = threading.Event()            # stop claiming new jobs
        self._hb_stop = threading.Event()         # stop heartbeating (only after running jobs drained)
        self._active: dict[int, threading.Event] = {}     # job id -> cancel flag
        self._futures: dict[int, Future] = {}
        self._lock = threading.Lock()
        self._pool: ThreadPoolExecutor | None = None
        self._jobs: dict[int, Any] = {}               # job id -> claimed Job (for release on shutdown)
        self._threads: list[threading.Thread] = []
        self.processed = 0

    @property
    def kinds(self) -> list[str]:
        return self._kinds if self._kinds is not None else self.queue.registry.kinds()

    @property
    def running(self) -> bool:
        return bool(self._threads) and not self._stop.is_set()

    def active_jobs(self) -> list[int]:
        with self._lock:
            return list(self._active)

    # ------------------------------------------------------------ core --
    def process_one(self) -> bool:
        """Claim and run one job synchronously in this thread. Returns False if nothing was runnable."""
        job = self.queue.claim(self.worker_id, self.kinds)
        if job is None:
            return False
        self._run(job, threading.Event())
        return True

    def _run(self, job: Any, flag: threading.Event) -> None:
        with self._lock:
            self._active[job.id] = flag
        try:
            self.queue.execute(job, self.worker_id, platform=self.platform, cancel_flag=flag)
        except Exception:  # noqa: BLE001 - DB hiccup while recording the result; stale recovery will re-run
            log.exception("worker %s: error while finishing job %s", self.worker_id, job.id)
        finally:
            with self._lock:
                self._active.pop(job.id, None)
                self._futures.pop(job.id, None)
                self._jobs.pop(job.id, None)
                self.processed += 1
            self.queue.wakeup.set()

    def run_until_idle(self, timeout: float = 60.0) -> int:
        """Process runnable jobs with up to ``concurrency`` threads until none are left (jobs
        scheduled for the future are not waited for). Returns the number processed."""
        end = time.monotonic() + timeout
        start_count = self.processed
        with ThreadPoolExecutor(max_workers=self.concurrency, thread_name_prefix="wcp-job") as pool:
            futures: set[Future] = set()
            while time.monotonic() < end:
                futures = {f for f in futures if not f.done()}
                claimed = False
                while len(futures) < self.concurrency:
                    job = self.queue.claim(self.worker_id, self.kinds)
                    if job is None:
                        break
                    claimed = True
                    futures.add(pool.submit(self._run, job, threading.Event()))
                if not claimed and not futures:
                    break
                time.sleep(0.01)
            for f in futures:
                f.result(timeout=max(0.1, end - time.monotonic()))
        return self.processed - start_count

    # ----------------------------------------------------- background --
    def start(self) -> "Worker":
        if self._threads:
            return self
        self._stop.clear()
        self._hb_stop.clear()
        self._pool = ThreadPoolExecutor(max_workers=self.concurrency, thread_name_prefix="wcp-job")
        for target, name in ((self._dispatch_loop, "wcp-dispatch"), (self._heartbeat_loop, "wcp-heartbeat")):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)
        log.info("worker %s started (concurrency %d, kinds %s)", self.worker_id, self.concurrency, self.kinds)
        return self

    def stop(self, wait: bool = True, timeout: float | None = 30.0, cancel_running: bool = False) -> None:
        """Graceful shutdown: stop claiming, let running jobs finish (or ask them to cancel with
        ``cancel_running``) while **heartbeats continue**, so a long drain is not mistaken for a dead
        worker and re-run elsewhere. Jobs claimed but not yet started are released to the queue."""
        self._stop.set()
        self.queue.wakeup.set()
        if cancel_running:
            with self._lock:
                for flag in self._active.values():
                    flag.set()
        threads = list(self._threads)
        for t in threads:
            if t.name == "wcp-dispatch":
                t.join(timeout)
        pool, self._pool = self._pool, None
        if pool:
            with self._lock:
                pending = {jid: f for jid, f in self._futures.items() if not f.running() and not f.done()}
            pool.shutdown(wait=False, cancel_futures=True)
            for jid, f in pending.items():
                if f.cancelled():
                    job = self._jobs.pop(jid, None)
                    if job is not None:
                        try:
                            self.queue.release(job)
                        except Exception:  # noqa: BLE001 - stale recovery will pick it up
                            log.exception("worker %s: could not release job %s", self.worker_id, jid)
                    with self._lock:
                        self._active.pop(jid, None)
                        self._futures.pop(jid, None)
            if wait:
                pool.shutdown(wait=True)
        self._hb_stop.set()
        for t in threads:
            t.join(timeout)
        self._threads.clear()

    def run_forever(self) -> None:
        """Blocking loop for the standalone worker process (Ctrl+C / SIGTERM to stop)."""
        import signal
        self.start()

        def _term(*_a: Any) -> None:
            self._stop.set()
            self.queue.wakeup.set()
        if threading.current_thread() is threading.main_thread():
            for sig in ("SIGTERM", "SIGBREAK"):   # SIGBREAK: Ctrl+Break on Windows
                if hasattr(signal, sig):
                    try:
                        signal.signal(getattr(signal, sig), _term)
                    except (ValueError, OSError):
                        pass
        try:
            while not self._stop.wait(0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            self.stop(wait=True, cancel_running=True)

    def _dispatch_loop(self) -> None:
        last_recover = 0.0
        while not self._stop.is_set():
            try:
                now = time.monotonic()
                if now - last_recover > max(5.0, self.stale_after / 2):
                    last_recover = now
                    self.queue.recover_stale(self.stale_after)
                with self._lock:
                    free = self.concurrency - len(self._active)
                job = self.queue.claim(self.worker_id, self.kinds) if free > 0 else None
                if job is not None:
                    flag = threading.Event()
                    pool = self._pool
                    if pool is None:                # stop() raced with this claim
                        self.queue.release(job)
                        break
                    with self._lock:
                        self._active[job.id] = flag
                        self._jobs[job.id] = job
                        self._futures[job.id] = pool.submit(self._run, job, flag)
                    continue
            except Exception:  # noqa: BLE001 - e.g. database temporarily unavailable
                log.exception("worker %s: dispatch error", self.worker_id)
                self._stop.wait(min(30.0, self.poll_interval * 5))
            self.queue.wakeup.wait(self.poll_interval)
            self.queue.wakeup.clear()

    def _heartbeat_loop(self) -> None:
        while not self._hb_stop.wait(self.heartbeat_interval):
            try:
                ids = self.active_jobs()
                for jid in self.queue.heartbeat(self.worker_id, ids):
                    with self._lock:
                        flag = self._active.get(jid)
                    if flag:
                        flag.set()
            except Exception:  # noqa: BLE001
                log.exception("worker %s: heartbeat error", self.worker_id)
