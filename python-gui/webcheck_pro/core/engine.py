"""Scan engine: selects modules, runs them concurrently, streams results via callbacks."""

from __future__ import annotations

import datetime as dt
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Callable, Iterable

from .context import ScanCancelled, ScanConfig, ScanContext
from .models import Intrusiveness, ModuleResult, ScanReport
from .module import BaseModule, Skip, load_all
from .target import Target


class Scanner:
    def __init__(self, target: Target | str, config: ScanConfig | None = None,
                 modules: Iterable[str] | None = None,
                 on_log: Callable[[str], None] | None = None,
                 on_start: Callable[[str], None] | None = None,
                 on_result: Callable[[ModuleResult], None] | None = None):
        self.target = Target.parse(target) if isinstance(target, str) else target
        self.config = config or ScanConfig()
        self.registry = load_all()
        self.selected = list(modules) if modules is not None else list(self.registry)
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

    def _run_one(self, cls: type[BaseModule]) -> ModuleResult:
        res = ModuleResult(cls.name, cls.label, cls.category)
        self.on_start(cls.name)
        start = time.perf_counter()
        mod = cls(self.ctx)
        try:
            res.data = mod.run() or {}
        except Skip as e:
            res.skipped = str(e) or "not applicable"
        except ScanCancelled:
            res.skipped = "cancelled"
        except Exception as e:  # noqa: BLE001 - one module must never kill the scan
            res.error = f"{type(e).__name__}: {e}"[:500]
        res.findings = mod.findings
        for f in res.findings:
            f.module = cls.name
        res.duration = time.perf_counter() - start
        return res

    def run(self) -> ScanReport:
        report = ScanReport(target=self.target.url, host=self.target.host, profile=self.config.profile,
                            started_at=dt.datetime.now().isoformat(timespec="seconds"))
        runnable, skipped = self.plan()
        for r in skipped:
            report.results.append(r)
            self.on_result(r)
        self.on_log(f"Scanning {self.target.url} with {len(runnable)} modules (profile={self.config.profile})")
        pool = ThreadPoolExecutor(max_workers=self.config.workers, thread_name_prefix="wcp")
        try:
            futures: dict[Future, tuple[type[BaseModule], float]] = {}
            queue = list(runnable)
            while queue or futures:
                while queue and len(futures) < self.config.workers and not self.ctx.cancel_event.is_set():
                    cls = queue.pop(0)
                    futures[pool.submit(self._run_one, cls)] = (cls, time.monotonic())
                if self.ctx.cancel_event.is_set():
                    for cls in queue:
                        r = ModuleResult(cls.name, cls.label, cls.category, skipped="cancelled")
                        report.results.append(r)
                        self.on_result(r)
                    queue.clear()
                if not futures:
                    break
                done, _ = wait(futures, timeout=0.5, return_when=FIRST_COMPLETED)
                now = time.monotonic()
                for fut in list(futures):
                    cls, started = futures[fut]
                    if fut in done:
                        r = fut.result()
                    elif now - started > self.config.module_timeout:
                        r = ModuleResult(cls.name, cls.label, cls.category,
                                         error=f"timed out after {self.config.module_timeout:g}s",
                                         duration=now - started)
                    else:
                        continue
                    del futures[fut]
                    report.results.append(r)
                    self.on_result(r)
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            self.ctx.close()
        report.finished_at = dt.datetime.now().isoformat(timespec="seconds")
        order = {n: i for i, n in enumerate(self.registry)}
        report.results.sort(key=lambda r: order.get(r.module, 999))
        self.on_log(f"Finished: {len(report.findings)} findings, score {report.score()} ({report.grade()}), "
                    f"{self.ctx.request_count} requests to target")
        return report
