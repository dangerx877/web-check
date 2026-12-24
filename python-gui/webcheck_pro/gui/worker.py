"""Background scan worker: runs core.engine.Scanner in a QThread and relays callbacks as Qt signals.

Scanner callbacks fire from the worker thread and from the engine's pool threads; emitting a signal
is thread-safe and the (auto/queued) connections deliver them in the GUI thread, so widgets are
only ever touched from the main thread.
"""

from __future__ import annotations

import threading
import traceback
from typing import Iterable

from PySide6.QtCore import QObject, QThread, Signal, Slot

from ..core.context import ScanConfig
from ..core.engine import Scanner
from ..core.target import Target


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

    @Slot()
    def run(self) -> None:
        try:
            scanner = Scanner(self.target, self.config, self.modules,
                              on_log=self.log.emit, on_start=self.module_started.emit,
                              on_result=self.module_result.emit)
            with self._lock:
                self._scanner = scanner
                if self._cancelled:
                    scanner.cancel()
            report = scanner.run()
            self.finished.emit(report, int(scanner.ctx.request_count))
        except Exception as e:  # noqa: BLE001
            self.log.emit("".join(traceback.format_exception_only(type(e), e)).strip())
            self.failed.emit(f"{type(e).__name__}: {e}")
        finally:
            self.done.emit()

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
    """Owns the QThread + worker pair and keeps Python references alive until the thread ends."""

    module_started = Signal(str)
    module_result = Signal(object)
    log = Signal(str)
    finished = Signal(object, int)
    failed = Signal(str)
    stopped = Signal()                    # thread fully finished

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)
        self.thread: QThread | None = None
        self.worker: ScanWorker | None = None

    @property
    def running(self) -> bool:
        return self.thread is not None

    def start(self, target: Target | str, config: ScanConfig, modules: Iterable[str]) -> None:
        if self.running:
            raise RuntimeError("A scan is already running")
        thread = QThread()
        thread.setObjectName("wcp-scan")
        worker = ScanWorker(target, config, modules)
        worker.moveToThread(thread)
        worker.module_started.connect(self.module_started)
        worker.module_result.connect(self.module_result)
        worker.log.connect(self.log)
        worker.finished.connect(self.finished)
        worker.failed.connect(self.failed)
        worker.done.connect(thread.quit)
        thread.started.connect(worker.run)
        thread.finished.connect(self._on_thread_finished)
        self.thread, self.worker = thread, worker
        thread.start()

    def cancel(self) -> None:
        if self.worker is not None:
            self.worker.cancel()

    def wait(self, msecs: int = 5000) -> bool:
        return self.thread.wait(msecs) if self.thread is not None else True

    def _on_thread_finished(self) -> None:
        thread, worker = self.thread, self.worker
        self.thread = self.worker = None
        if worker is not None:
            worker.deleteLater()
        if thread is not None:
            thread.deleteLater()
        self.stopped.emit()
