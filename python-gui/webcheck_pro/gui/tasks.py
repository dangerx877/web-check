"""Run blocking service calls off the UI thread (QThreadPool + QRunnable) and deliver the result back on
the UI thread through Qt signals. Callbacks are skipped when their receiver widget has been deleted."""

from __future__ import annotations

import logging
import threading
import traceback
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

try:  # shiboken6 ships with PySide6
    from shiboken6 import isValid as _is_valid
except Exception:  # pragma: no cover
    def _is_valid(obj: Any) -> bool:  # type: ignore[misc]
        return True

log = logging.getLogger("webcheck_pro.gui")

_POOL: QThreadPool | None = None
_ACTIVE: set["Task"] = set()
_LOCK = threading.Lock()


def pool() -> QThreadPool:
    global _POOL
    if _POOL is None:
        _POOL = QThreadPool()
        _POOL.setMaxThreadCount(max(4, QThreadPool.globalInstance().maxThreadCount()))
    return _POOL


class TaskError:
    """Exception captured in a worker thread: ``exc`` plus the formatted traceback."""

    def __init__(self, exc: BaseException, details: str):
        self.exc = exc
        self.details = details

    def __str__(self) -> str:
        return f"{type(self.exc).__name__}: {self.exc}"


class _Signals(QObject):
    done = Signal(object)
    failed = Signal(object)
    progress = Signal(object)


class Task(QRunnable):
    def __init__(self, fn: Callable[..., Any], pass_progress: bool = False):
        super().__init__()
        self.setAutoDelete(False)
        self.fn = fn
        self.pass_progress = pass_progress
        self.signals = _Signals()

    def run(self) -> None:
        try:
            result = self.fn(self.signals.progress.emit) if self.pass_progress else self.fn()
        except BaseException as e:  # noqa: BLE001 - delivered to the UI
            log.debug("background task failed", exc_info=True)
            self.signals.failed.emit(TaskError(e, traceback.format_exc()))
        else:
            self.signals.done.emit(result)


def _guard(receiver: Any, cb: Callable[[Any], None] | None) -> Callable[[Any], None]:
    def call(value: Any) -> None:
        if cb is None:
            return
        if receiver is not None and not _is_valid(receiver):
            return
        cb(value)
    return call


def run_task(receiver: QObject | None, fn: Callable[..., Any], on_done: Callable[[Any], None] | None = None,
             on_error: Callable[[TaskError], None] | None = None, on_progress: Callable[[Any], None] | None = None,
             ) -> Task:
    """Run ``fn()`` (or ``fn(progress_emit)`` when ``on_progress`` is given) in the pool."""
    task = Task(fn, pass_progress=on_progress is not None)

    def finish(_: Any = None) -> None:
        with _LOCK:
            _ACTIVE.discard(task)

    task.signals.done.connect(_guard(receiver, on_done))
    task.signals.failed.connect(_guard(receiver, on_error))
    if on_progress is not None:
        task.signals.progress.connect(_guard(receiver, on_progress))
    task.signals.done.connect(finish)
    task.signals.failed.connect(finish)
    with _LOCK:
        _ACTIVE.add(task)
    pool().start(task)
    return task


def active_count() -> int:
    with _LOCK:
        return len(_ACTIVE)
