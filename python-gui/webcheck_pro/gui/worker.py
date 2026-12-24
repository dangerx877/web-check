"""Background scan worker: runs core.engine.Scanner in a daemon Python thread and relays callbacks as Qt
signals.

Scanner callbacks fire from the worker thread and from the engine's pool threads; emitting a signal
is thread-safe and the (auto -> queued) connections deliver them in the GUI thread, so widgets are
only ever touched from the main thread.

Why not a QThread: a module that ignores cancellation (blocked in a socket read, a slow third-party API)
keeps the scan running after the user closes the window. Destroying a running QThread aborts the whole
process ("QThread: Destroyed while thread is still running"), and waiting for it froze the UI. A daemon
thread can simply be abandoned: its results are dropped and it never blocks interpreter exit.
"""

from __future__ import annotations

import threading
import traceback
from typing import Iterable

from PySide6.QtCore import QObject, Signal

from ..core.context import ScanConfig
from ..core.engine import Scanner
from ..core.target import Target

#: Workers still running after their window went away (kept referenced until their thread ends).
_ABANDONED: set["ScanWorker"] = set()
_ABANDONED_LOCK = threading.Lock()


def abandoned_count() -> int:
    with _ABANDONED_LOCK:
        return len(_ABANDONED)


class ScanWorker(QObject):
    module_started = Signal(str)          # module name
    module_result = Signal(object)        # ModuleResult
    log = Signal(str)
    finished = Signal(object, int)        # ScanReport, request count
    failed = Signal(str)
    done = Signal()                       # always emitted last (success, failure or cancel)

    def __init__(self, target: Target | str, config: ScanConfig, modules: Iterable[str]):
        super().__init__()
        self.target = target
        self.config = config
        self.modules = list(modules)
        self._scanner: Scanner | None = None
        self._lock = threading.Lock()
        self._cancelled = False
        self.finished_running = False

    def run(self) -> None:
        try:
            scanner = Scanner(self.target, self.config, self.modules,
                              on_log=lambda m: self._emit(self.log, m),
                              on_start=lambda n: self._emit(self.module_started, n),
                              on_result=lambda r: self._emit(self.module_result, r))
            with self._lock:
                self._scanner = scanner
                if self._cancelled:
                    scanner.cancel()
            report = scanner.run()
            self._emit(self.finished, report, int(scanner.ctx.request_count))
        except Exception as e:  # noqa: BLE001
            self._emit(self.log, "".join(traceback.format_exception_only(type(e), e)).strip())
            self._emit(self.failed, f"{type(e).__name__}: {e}")
        finally:
            with _ABANDONED_LOCK:
                self.finished_running = True
                _ABANDONED.discard(self)
            self._emit(self.done)

    @staticmethod
    def _emit(signal, *args) -> None:
        try:
            signal.emit(*args)
        except RuntimeError:   # the receiving window (and with it the C++ side) is already gone
            pass

    def cancel(self) -> None:
        """Thread-safe; may be called from the GUI thread at any time."""
        with self._lock:
            self._cancelled = True
            if self._scanner is not None:
                self._scanner.cancel()

    @property
    def cancelled(self) -> bool:
        return self._cancelled


class ScanController(QObject):
    """Owns the scan thread + worker pair; ``stopped`` is emitted (in the GUI thread) when the thread ends."""

    module_started = Signal(str)
    module_result = Signal(object)
    log = Signal(str)
    finished = Signal(object, int)
    failed = Signal(str)
    stopped = Signal()                    # worker fully finished

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)
        self.thread: threading.Thread | None = None
        self.worker: ScanWorker | None = None

    @property
    def running(self) -> bool:
        return self.thread is not None

    def start(self, target: Target | str, config: ScanConfig, modules: Iterable[str]) -> None:
        if self.running:
            raise RuntimeError("A scan is already running")
        worker = ScanWorker(target, config, modules)
        worker.module_started.connect(self.module_started)
        worker.module_result.connect(self.module_result)
        worker.log.connect(self.log)
        worker.finished.connect(self.finished)
        worker.failed.connect(self.failed)
        worker.done.connect(self._on_done)
        thread = threading.Thread(target=worker.run, name="wcp-scan", daemon=True)
        self.thread, self.worker = thread, worker
        thread.start()

    def cancel(self) -> None:
        if self.worker is not None:
            self.worker.cancel()

    def wait(self, msecs: int = 5000) -> bool:
        """Block until the worker thread ended (True) or ``msecs`` passed (False). Prefer ``stopped``."""
        t = self.thread
        if t is None:
            return True
        t.join(max(0, msecs) / 1000)
        return not t.is_alive()

    def abandon(self) -> None:
        """Cancel and detach a running scan (window closing): the daemon thread finishes on its own and its
        results are discarded. Never blocks."""
        worker = self.worker
        if worker is None:
            return
        worker.cancel()
        for sig in (worker.module_started, worker.module_result, worker.log, worker.finished, worker.failed,
                    worker.done):
            try:
                sig.disconnect()
            except (RuntimeError, TypeError):
                pass
        with _ABANDONED_LOCK:
            if not worker.finished_running:
                _ABANDONED.add(worker)
        self.thread = self.worker = None

    def _on_done(self) -> None:
        if self.thread is not None:
            self.thread.join(1.0)          # run() has returned; the thread is exiting
        self.thread = self.worker = None
        self.stopped.emit()
