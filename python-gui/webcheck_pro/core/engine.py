"""Scan engine: selects modules, runs them concurrently, streams results via callbacks.

Scheduling model (compare nuclei's worker pools and ZAP's scanner threads):

* at most ``config.workers`` modules run at once, each in its own **daemon** thread, so a module stuck in
  a blocking call can never keep the process alive after the scan (ThreadPoolExecutor workers are joined
  at interpreter exit);
* ``module_timeout`` is measured from the moment a module actually starts (not from when it was queued);
  a module that exceeds it is reported as timed out, its per-module cancel token is set (its next
  ``ctx`` call raises ScanCancelled) and its slot is freed;
* ``scan_timeout`` bounds the whole scan: when it expires, running modules are cancelled and queued ones
  are reported as skipped;
* after ``cancel()`` (or the scan time limit) running modules get ``CANCEL_GRACE`` seconds to notice their
  cancel token; modules that ignore it are then abandoned (their daemon threads keep running detached, any
  late result is discarded) and reported as cancelled, so cancellation never waits for ``module_timeout``;
* identical findings reported twice by one module are merged (same fingerprint).
"""

from __future__ import annotations

import datetime as dt
import queue
import threading
import time
from typing import Callable, Iterable

from .context import ScanCancelled, ScanConfig, ScanContext
from .models import Finding, Intrusiveness, ModuleResult, ScanReport
from .module import BaseModule, Skip, load_all
from .target import Target

_POLL = 0.25
CANCEL_GRACE = 2.0      # seconds running modules get to stop after cancel() / the scan time limit


class _Running:
    __slots__ = ("cls", "thread", "cancel", "started")

    def __init__(self, cls: type[BaseModule], thread: threading.Thread, cancel: threading.Event):
        self.cls = cls
        self.thread = thread
        self.cancel = cancel
        self.started: float | None = None


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """Drop exact repeats (same fingerprint and severity), keeping the first occurrence's order."""
    seen: set[tuple[str, int]] = set()
    out = []
    for f in findings:
        key = (f.fingerprint, int(f.severity))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


class Scanner:
    cancel_grace: float = CANCEL_GRACE

    def __init__(self, target: Target | str, config: ScanConfig | None = None,
                 modules: Iterable[str] | None = None,
                 on_log: Callable[[str], None] | None = None,
                 on_start: Callable[[str], None] | None = None,
                 on_result: Callable[[ModuleResult], None] | None = None):
        self.target = Target.parse(target) if isinstance(target, str) else target
        self.config = config or ScanConfig()
        self.registry = load_all()
        self.selected = list(dict.fromkeys(modules)) if modules is not None else list(self.registry)
        unknown = [m for m in self.selected if m not in self.registry]
        if unknown:
            raise ValueError(f"Unknown modules: {unknown}")
        self.on_log = on_log or (lambda m: None)
        self.on_start = on_start or (lambda n: None)
        self.on_result = on_result or (lambda r: None)
        self.ctx = ScanContext(self.target, self.config, log=self.on_log)
        self._lock = threading.Lock()

    def cancel(self) -> None:
        self.ctx.cancel_event.set()

    def plan(self) -> tuple[list[type[BaseModule]], list[ModuleResult]]:
        """Split selection into runnable modules and skipped results (with reasons)."""
        run, skipped = [], []
        for name in self.selected:
            cls = self.registry[name]
            reason = None
            if cls.level > self.config.max_level:
                reason = f"requires '{cls.level.name.lower()}' profile (current: {self.config.profile})"
            elif cls.level >= Intrusiveness.ACTIVE and not self.config.authorized:
                reason = "active module: authorisation not confirmed"
            elif cls.third_party and not self.config.use_third_party:
                reason = "third-party lookups disabled"
            if reason:
                skipped.append(ModuleResult(cls.name, cls.label, cls.category, skipped=reason))
            else:
                run.append(cls)
        return run, skipped

    def _run_one(self, cls: type[BaseModule], cancel: threading.Event | None = None,
                 started: Callable[[], None] | None = None) -> ModuleResult:
        res = ModuleResult(cls.name, cls.label, cls.category)
        if started:
            started()
        self.on_start(cls.name)
        start = time.perf_counter()
        mod = None
        with self.ctx.module_scope(cancel or threading.Event()):
            try:
                mod = cls(self.ctx)
                res.data = mod.run() or {}
            except Skip as e:
                res.skipped = str(e) or "not applicable"
            except ScanCancelled:
                res.skipped = "cancelled"
            except Exception as e:  # noqa: BLE001 - one module must never kill the scan
                res.error = f"{type(e).__name__}: {e}"[:500]
        res.findings = dedupe_findings(list(mod.findings) if mod is not None else [])
        for f in res.findings:
            f.module = cls.name
        res.duration = time.perf_counter() - start
        return res

    def _emit(self, report: ScanReport, r: ModuleResult) -> None:
        report.results.append(r)
        try:
            self.on_result(r)
        except Exception as e:  # noqa: BLE001 - a broken UI callback must not abort the scan
            self.on_log(f"on_result callback failed: {type(e).__name__}: {e}")

    def run(self) -> ScanReport:
        report = ScanReport(target=self.target.url, host=self.target.host, profile=self.config.profile,
                            started_at=dt.datetime.now().isoformat(timespec="seconds"))
        runnable, skipped = self.plan()
        for r in skipped:
            self._emit(report, r)
        self.on_log(f"Scanning {self.target.url} with {len(runnable)} modules (profile={self.config.profile})")
        done_q: queue.Queue[tuple[_Running, ModuleResult]] = queue.Queue()
        running: dict[str, _Running] = {}
        pending = list(runnable)
        scan_deadline = (time.monotonic() + self.config.scan_timeout) if self.config.scan_timeout else None
        stop_reason: str | None = None
        stop_deadline: float | None = None
        workers = max(1, int(self.config.workers))
        try:
            while pending or running:
                if stop_reason is None and self.ctx.cancel_event.is_set():
                    stop_reason = "cancelled"
                if stop_reason is None and scan_deadline is not None and time.monotonic() > scan_deadline:
                    stop_reason = f"scan time limit ({self.config.scan_timeout:g}s) reached"
                    self.on_log(f"Scan time limit reached; stopping {len(running)} running module(s)")
                    for job in running.values():
                        job.cancel.set()
                if stop_reason is not None and stop_deadline is None:
                    stop_deadline = time.monotonic() + self.cancel_grace
                    for job in running.values():
                        job.cancel.set()
                if stop_reason is not None:
                    for cls in pending:
                        self._emit(report, ModuleResult(cls.name, cls.label, cls.category, skipped=stop_reason))
                    pending.clear()
                while pending and len(running) < workers:
                    cls = pending.pop(0)
                    job = _Running(cls, None, threading.Event())  # type: ignore[arg-type]

                    def target(job=job):
                        try:
                            r = self._run_one(job.cls, job.cancel,
                                              started=lambda: setattr(job, "started", time.monotonic()))
                        except BaseException as e:  # noqa: BLE001 - e.g. a failing on_start callback
                            r = ModuleResult(job.cls.name, job.cls.label, job.cls.category,
                                             error=f"{type(e).__name__}: {e}"[:500])
                        done_q.put((job, r))

                    job.thread = threading.Thread(target=target, name=f"wcp-{cls.name}", daemon=True)
                    running[cls.name] = job
                    job.thread.start()
                if not running:
                    break
                try:
                    job, r = done_q.get(timeout=_POLL)
                except queue.Empty:
                    job, r = None, None
                if job is not None and running.get(job.cls.name) is job:
                    del running[job.cls.name]
                    if stop_reason and stop_reason != "cancelled" and r.skipped == "cancelled":
                        r.skipped = stop_reason
                    self._emit(report, r)
                now = time.monotonic()
                if stop_deadline is not None and now >= stop_deadline and running:
                    self.on_log(f"Abandoning {len(running)} module(s) that ignored cancellation: "
                                f"{', '.join(sorted(running))}")
                    for name, job in list(running.items()):
                        del running[name]          # a late result from its thread is discarded below
                        self._emit(report, ModuleResult(job.cls.name, job.cls.label, job.cls.category,
                                                        skipped=stop_reason,
                                                        duration=now - (job.started or now)))
                    break
                for name, job in list(running.items()):
                    if job.started is not None and now - job.started > self.config.module_timeout:
                        job.cancel.set()          # its next ctx call raises ScanCancelled
                        del running[name]
                        self._emit(report, ModuleResult(job.cls.name, job.cls.label, job.cls.category,
                                                        error=f"timed out after {self.config.module_timeout:g}s",
                                                        duration=now - job.started))
        finally:
            for job in running.values():
                job.cancel.set()
            self.ctx.close()
        report.finished_at = dt.datetime.now().isoformat(timespec="seconds")
        order = {n: i for i, n in enumerate(self.registry)}
        report.results.sort(key=lambda r: (order.get(r.module, 10**6), r.module))
        extra = ""
        if self.ctx.blocked_count:
            extra += f", {self.ctx.blocked_count} blocked by scope policy"
        if self.ctx.retry_count:
            extra += f", {self.ctx.retry_count} retries"
        self.on_log(f"Finished: {len(report.findings)} findings, score {report.score()} ({report.grade()}), "
                    f"{self.ctx.target_request_count} requests to target, {self.ctx.request_count} in total"
                    f"{extra}")
        return report
