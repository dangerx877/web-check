"""Shared helpers for tests/gui (plain module with a unique name so that test files import it instead of
``conftest``: several test folders have a conftest.py, and ``from conftest import ...`` picks whichever
was imported first when more than one folder is collected in one pytest run)."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import httpx
from PySide6.QtWidgets import QApplication

FIX = Path(__file__).resolve().parent.parent / "fixtures"
SHOTS = Path(os.environ.get("WCP_SCREENSHOT_DIR") or Path(tempfile.gettempdir()) / "wcp_gui_shots")


class Router:
    """url-prefix -> (status, body, headers); unknown URLs -> 404. Offline: never touches the network."""

    def __init__(self) -> None:
        self.routes: list[tuple[str, tuple]] = []
        self.requests: list[httpx.Request] = []

    def add(self, prefix: str, resp: tuple) -> None:
        self.routes.insert(0, (prefix, resp))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)
        for prefix, resp in self.routes:
            if url.startswith(prefix):
                if callable(resp):
                    return resp(request)
                status, body, headers = resp
                return httpx.Response(status, content=body, headers=headers or {})
        return httpx.Response(404, content=b"not found")


def pump(ms: float = 50) -> None:
    """Process events while releasing the GIL (QTest.qWait can starve worker threads)."""
    app = QApplication.instance()
    end = time.monotonic() + ms / 1000
    while True:
        app.processEvents()
        time.sleep(0.005)
        if time.monotonic() >= end:
            break


def wait_until(pred, timeout: float = 20.0, msg: str = "condition") -> None:
    from webcheck_pro.gui import tasks
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        pump(20)
        try:
            if pred():
                return
        except Exception:  # noqa: BLE001 - keep polling
            pass
    raise AssertionError(f"timed out waiting for {msg} (active tasks: {tasks.active_count()})")


def settle(timeout: float = 20.0) -> None:
    """Wait until all background GUI tasks have finished and their callbacks ran."""
    from webcheck_pro.gui import tasks
    wait_until(lambda: tasks.active_count() == 0, timeout, "background tasks")
    pump(30)
    wait_until(lambda: tasks.active_count() == 0, timeout, "background tasks")


def shot(widget, name: str) -> None:
    try:
        SHOTS.mkdir(parents=True, exist_ok=True)
        widget.grab().save(str(SHOTS / f"gui3_{name}.png"))
    except Exception:  # noqa: BLE001 - screenshots are best effort
        pass
