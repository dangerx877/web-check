"""Real-browser tests: every visualisation is loaded in headless Chromium (Playwright for Node) to check it
renders, logs no console errors / CSP violations, and that hostile labels never execute.

Skipped when Node.js or its Playwright package / browser are not available.
Set WCVIZ_SCREENSHOT_DIR to save screenshots (viz_<name>.png) for visual review.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import viz_samples as S
from webcheck_pro import viz

HERE = Path(__file__).resolve().parent


def _node_env():
    node = shutil.which("node")
    if not node:
        return None
    env = dict(os.environ)
    npm = shutil.which("npm")
    if npm:
        try:
            root = subprocess.run([npm, "root", "-g"], capture_output=True, text=True, timeout=60).stdout.strip()
            if root:
                env["NODE_PATH"] = os.pathsep.join(p for p in (env.get("NODE_PATH"), root) if p)
        except (OSError, subprocess.SubprocessError):
            pass
    probe = subprocess.run([node, "-e", "require('playwright')"], env=env, capture_output=True, timeout=60)
    if probe.returncode != 0:
        return None
    return node, env


CASES = {
    "graph": (lambda: S.graph_html(theme="dark"), "vis"),
    "graph_light": (lambda: S.graph_html(theme="light"), "vis"),
    "graph_hier": (lambda: S.graph_html(layout="hierarchical", physics=False), "vis"),
    "graph_external": (lambda: S.graph_html(inline=False), "vis"),
    "topology": (S.topology_html, "vis"),
    "tree": (S.tree_html, "echarts"),
    "tree_dark": (lambda: S.tree_html(theme="dark"), "echarts"),
    "timeline": (S.timeline_html, "echarts"),
    "heatmap": (S.heatmap_html, "echarts"),
    "heatmap_matrix": (lambda: viz.build_heatmap_html([[1, 2, None], [0, 5, 3]], x_labels=["Jan", "Feb", "Mar"],
                                                      y_labels=["CWE-79", S.XSS], x_name="Month", title="CWE",
                                                      theme="light"), "echarts"),
    "map": (S.map_html, "leaflet"),
    "map_dark": (lambda: S.map_html(theme="dark"), "leaflet"),
    "map_online_fallback": (lambda: S.map_html(tile_url=viz.DEFAULT_TILE_URL, offline=False), "leaflet_online"),
    "map_external": (lambda: S.map_html(inline=False), "leaflet"),
    "dashboard": (S.dashboard_html, "dashboard"),
    "dashboard_light": (lambda: S.dashboard_html(theme="light"), "dashboard"),
    "bar": (S.bar_html, "echarts"),
    "line": (S.line_html, "echarts"),
    "pie": (S.pie_html, "echarts"),
}


@pytest.fixture(scope="module")
def browser_results(tmp_path_factory):
    ne = _node_env()
    if ne is None:
        pytest.skip("node + playwright not available")
    node, env = ne
    out = tmp_path_factory.mktemp("vizbrowser")
    items = []
    for name, (fn, kind) in CASES.items():
        f = out / f"{name}.html"
        f.write_text(fn(), encoding="utf-8")
        items.append(f"{f}:{kind}")
    shots = os.environ.get("WCVIZ_SCREENSHOT_DIR") or "-"
    if shots != "-":
        Path(shots).mkdir(parents=True, exist_ok=True)
    res_file = out / "results.json"
    proc = subprocess.run([node, str(HERE / "browser_check.js"), str(res_file), shots, *items], env=env,
                          capture_output=True, text=True, timeout=600)
    if proc.returncode != 0 or not res_file.exists():
        if "Executable doesn't exist" in proc.stderr or "browserType.launch" in proc.stderr:
            pytest.skip("Playwright browser not installed: " + proc.stderr[-300:])
        pytest.fail(f"browser run failed: {proc.stderr[-2000:]}")
    raw = json.loads(res_file.read_text(encoding="utf-8"))
    return {Path(k).stem: v for k, v in raw.items()}


@pytest.mark.parametrize("name", sorted(CASES))
def test_renders_without_errors(browser_results, name):
    r = browser_results[name]
    assert "exception" not in r, r.get("exception")
    errors = r["errors"]
    if name == "map_online_fallback":  # tile requests are deliberately blocked to simulate being offline
        errors = [e for e in errors if not e.startswith("Failed to load resource")]
    assert errors == [], errors
    assert r["vizErrors"] == [], r["vizErrors"]
    assert r["rendered"] is True


@pytest.mark.parametrize("name", sorted(CASES))
def test_xss_payload_does_not_execute(browser_results, name):
    r = browser_results[name]
    assert r["xss"] is None
    assert r["injected"] == 0
    assert r["unsafeLinks"] == 0


def test_graph_search_shows_details(browser_results):
    assert browser_results["graph"]["detailsShown"] is True
    assert browser_results["topology"]["detailsShown"] is True


def test_map_markers(browser_results):
    assert browser_results["map"]["markers"] >= 7
