"""GUI integration fixtures: offscreen Qt, an isolated SQLite platform with all plugins (test data is created
through the service APIs inside each test only), helpers that pump the event loop without QTest.qWait."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import time  # noqa: E402
from pathlib import Path  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

FIX = Path(__file__).resolve().parent.parent / "fixtures"
SHOTS = Path(os.environ.get("WCP_SCREENSHOT_DIR", "/tmp/claude-0/s/645521733498/scratchpad"))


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


@pytest.fixture(scope="session")
def qapp(tmp_path_factory):
    os.environ["WEBCHECK_PRO_HOME"] = str(tmp_path_factory.mktemp("wcp_home"))
    from webcheck_pro.gui import theme
    from webcheck_pro.gui.app import create_app
    app = create_app(["test"])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture
def router() -> Router:
    return Router()


@pytest.fixture
def gplatform(tmp_path, router):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path / "home", transport=httpx.MockTransport(router), load_plugins=True)
    assert not p.plugin_errors, p.plugin_errors
    yield p
    p.close()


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


@pytest.fixture
def make_shell(qapp, gplatform, tmp_path):
    from webcheck_pro.gui.settings import AppSettings
    from webcheck_pro.gui.shell import PlatformWindow
    made = []

    def make(principal=None, *, background=False):
        pr = principal or gplatform.security.local_principal()
        w = PlatformWindow(gplatform, pr, AppSettings(tmp_path / "gui.ini"), start_background=background,
                           viz_fallback=True)
        w.resize(1440, 900)
        w.show()
        made.append(w)
        settle()
        return w

    yield make
    for w in made:
        w.close()
        w.deleteLater()
    settle()
    pump(50)


def shot(widget, name: str) -> None:
    try:
        SHOTS.mkdir(parents=True, exist_ok=True)
        widget.grab().save(str(SHOTS / f"gui3_{name}.png"))
    except Exception:  # noqa: BLE001 - screenshots are best effort
        pass
