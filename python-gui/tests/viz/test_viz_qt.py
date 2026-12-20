"""Tests for webcheck_pro.viz.qt: request policy, fallback widget, temp-file handling and an offscreen
QtWebEngine smoke test (run in a subprocess; skipped when WebEngine cannot start in this environment)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets")

import viz_samples as S  # noqa: E402
from webcheck_pro import viz  # noqa: E402
from webcheck_pro.viz import qt as vqt  # noqa: E402

HERE = Path(__file__).resolve().parent


@pytest.fixture(scope="module")
def qapp():
    from PySide6.QtWidgets import QApplication
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    return QApplication.instance() or QApplication([])


def test_url_policy():
    allowed = vqt._host_patterns(["https://tile.openstreetmap.org", "https://*.tiles.example.org"])
    ok = vqt.url_allowed
    assert ok("file:///tmp/x.html", allowed) and ok("data:image/png;base64,AA", allowed)
    assert ok("blob:file:///abc", allowed) and ok("about:blank", allowed)
    assert ok("https://tile.openstreetmap.org/1/0/0.png", allowed)
    assert ok("https://a.tiles.example.org/1/0/0.png", allowed)
    assert not ok("https://tiles.example.org.evil.com/x.png", allowed)
    assert not ok("https://evil.example/tile.openstreetmap.org", allowed)
    assert not ok("http://tile.openstreetmap.org/1/0/0.png", allowed)  # scheme must match
    assert not ok("https://example.com/", [])
    assert not ok("ftp://tile.openstreetmap.org/", allowed)
    assert not ok("javascript:alert(1)", allowed)


def test_map_allowed_hosts_from_csp():
    assert vqt.map_allowed_hosts(S.map_html(tile_url=viz.DEFAULT_TILE_URL, offline=False)) == \
        ["https://tile.openstreetmap.org"]
    assert vqt.map_allowed_hosts(S.graph_html()) == []


def test_private_temp_files():
    p = vqt.write_temp_html("<!DOCTYPE html><p>x</p>")
    assert p.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert p.parent == vqt.private_temp_dir() and p.parent.name.startswith("wcviz-")
    if os.name == "posix":
        assert (p.parent.stat().st_mode & 0o077) == 0  # not readable by other users
    p.unlink()


def test_fallback_widget(qapp):
    view = vqt.VizView(force_fallback=True)
    assert not view.has_webengine
    assert not view.open_button.isEnabled()
    path = view.show_html(S.bar_html())
    assert path.exists() and view.open_button.isEnabled()
    second = view.show_html(S.pie_html())
    assert not path.exists() and second.exists()  # previous temp file replaced
    view.clear()
    assert not second.exists() and view.current_file is None
    view.deleteLater()


def test_webengine_offscreen_smoke(tmp_path):
    if not vqt.HAVE_WEBENGINE:
        pytest.skip("QtWebEngine not installed")
    results = {}
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen",
               QTWEBENGINE_CHROMIUM_FLAGS="--no-sandbox --disable-gpu --disable-dev-shm-usage")
    for name, fn in (("graph", S.graph_html), ("dashboard", S.dashboard_html), ("map", S.map_html)):
        f = tmp_path / f"{name}.html"
        f.write_text(fn(), encoding="utf-8")
        try:
            proc = subprocess.run([sys.executable, str(HERE / "qt_smoke.py"), str(f)], env=env, capture_output=True,
                                  text=True, timeout=120)
        except subprocess.TimeoutExpired:
            pytest.skip("QtWebEngine did not start in time in this environment")
        line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT ")), None)
        if line is None:
            if '"skip"' in proc.stdout:
                pytest.skip("QtWebEngine unavailable")
            pytest.skip(f"QtWebEngine could not start here: {proc.stderr[-400:]}")
        results[name] = json.loads(line[len("RESULT "):])
    for name, r in results.items():
        assert r["loaded"] is True, (name, r)
        state = r["state"]
        assert isinstance(state, dict), (name, r)
        assert state["ready"] is True and state["xss"] is None and state["errors"] == [], (name, state)
        assert r["console"] == [], (name, r["console"])
        assert r["url_after_nav"] == "file", (name, r)
    assert results["graph"]["state"]["canvas"] >= 1
    assert results["dashboard"]["state"]["canvas"] >= 5
