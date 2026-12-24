"""GUI integration fixtures: offscreen Qt, an isolated SQLite platform with all plugins (test data is created
through the service APIs inside each test only), helpers that pump the event loop without QTest.qWait."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import sys  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gui_helpers import Router, pump, settle  # noqa: E402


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


