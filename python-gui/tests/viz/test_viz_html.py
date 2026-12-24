"""Python-level tests for webcheck_pro.viz: document structure, safe data embedding, CSP hashes, input
validation, dashboard spec round-trips and vendored assets."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

import viz_samples as S
from webcheck_pro import viz
from webcheck_pro.viz import _core
from webcheck_pro.viz.charts import aggregate_records, normalize_events, to_epoch_ms
from webcheck_pro.viz.graph import normalize_graph

ALL_BUILDERS = sorted(S.ALL)


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.stack: list[str] = []
        self.errors: list[str] = []
        self.json_blocks: dict[str, str] = {}
        self._cur_json: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if tag == "script" and a.get("type") == "application/json":
            self._cur_json = a.get("id")
            self._buf = []
        if tag not in ("meta", "br", "img", "input", "link"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag == "script" and self._cur_json is not None:
            self.json_blocks[self._cur_json] = "".join(self._buf)
            self._cur_json = None
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unbalanced </{tag}> (stack: {self.stack[-3:]})")
            return
        self.stack.pop()

    def handle_data(self, data):
        if self._cur_json is not None:
            self._buf.append(data)


def parse(doc: str) -> _Collector:
    p = _Collector()
    p.feed(doc)
    p.close()
    return p


@pytest.fixture(scope="module", params=ALL_BUILDERS)
def doc(request):
    return request.param, S.ALL[request.param][0]()


def test_valid_document_structure(doc):
    name, html = doc
    assert html.startswith("<!DOCTYPE html>")
    p = parse(html)
    assert not p.errors, p.errors
    assert not p.stack, p.stack
    tags = [t for t, _ in p.tags]
    for required in ("html", "head", "body", "title", "main", "meta"):
        assert required in tags, (name, required)
    # exactly one data block and it parses back to the payload
    data = json.loads(p.json_blocks["wcviz-data"])
    assert data["kind"] in ("graph", "tree", "timeline", "heatmap", "map", "dashboard", "bar", "line", "pie")


def test_xss_payloads_never_raw(doc):
    name, html = doc
    # The hostile label must never appear unescaped anywhere in the document.
    assert S.XSS not in html
    assert "<img src=x" not in html
    # Outside the inert JSON data blocks the payload markers do not occur at all.
    outside = re.sub(r'<script type="application/json" id="[^"]+">.*?</script>', "", html, flags=re.S)
    outside = re.sub(r"<title>.*?</title>", "", outside, flags=re.S)  # HTML-escaped, inert
    assert "__xss" not in outside and "javascript:window" not in outside
    # Executable script elements: only the vendored + own code, none containing the payload.
    for body in _core.inline_scripts(html):
        assert "__xss" not in body
    # Data blocks contain no raw '<', '>' or '&'.
    p = parse(html)
    for block in p.json_blocks.values():
        assert "<" not in block and ">" not in block and "&" not in block
        assert "\u2028" not in block and "\u2029" not in block


def test_title_escaped(doc):
    name, html = doc
    m = re.search(r"<title>(.*?)</title>", html, re.S)
    assert m and "<" not in m.group(1)


def test_csp_hashes_match_inline_scripts(doc):
    name, html = doc
    csp = viz.extract_csp(html)
    assert csp
    directives = {d.split()[0]: d.split()[1:] for d in (x.strip() for x in csp.split(";")) if d}
    assert directives["default-src"] == ["'none'"]
    assert directives["connect-src"] == ["'none'"]
    assert directives["object-src"] == ["'none'"]
    assert directives["base-uri"] == ["'none'"]
    assert "'unsafe-inline'" not in directives["script-src"]
    assert "'unsafe-eval'" not in directives["script-src"]
    scripts = _core.inline_scripts(html)
    assert scripts
    expected = {"'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'" for s in scripts}
    assert expected == set(directives["script-src"])
    assert set(directives["img-src"]) >= {"data:", "blob:"}


def test_csp_tile_host_only_for_online_maps():
    online = S.map_html(tile_url=viz.DEFAULT_TILE_URL, offline=False)
    csp = viz.extract_csp(online)
    assert "img-src data: blob: https://tile.openstreetmap.org" in csp
    offline = S.map_html(tile_url=None)
    assert "openstreetmap" not in viz.extract_csp(offline)
    sub = viz.build_map_html([], tile_url="https://{s}.tiles.example.org/{z}/{x}/{y}.png")
    assert "https://*.tiles.example.org" in viz.extract_csp(sub)
    for bad in ("javascript:alert(1)", "https://evil.example'; script-src *", "ftp://x/{z}"):
        with pytest.raises(viz.VizError):
            viz.build_map_html([], tile_url=bad)


def test_json_for_script_escapes():
    s = viz.json_for_script({"a": "</script><!-- \u2028\u2029 & >"})
    assert "<" not in s and ">" not in s and "&" not in s
    assert "\u2028" not in s and "\u2029" not in s
    assert json.loads(s) == {"a": "</script><!-- \u2028\u2029 & >"}
    assert json.loads(viz.json_for_script({"n": float("nan"), "i": float("inf")})) == {"n": None, "i": None}


def test_inline_false_references_vendor_files():
    html = S.graph_html(inline=False)
    assert len(html) < 200_000
    m = re.search(r'<script src="([^"]+vis-network\.min\.js)"', html)
    assert m and m.group(1).startswith("file:")
    assert "integrity=" not in html  # SRI is not enforceable for file: URLs
    assert "file:" in viz.extract_csp(html)
    http = viz.build_graph_html([{"id": "a"}], [], inline=False, asset_base="https://static.example/viz/")
    assert 'integrity="sha384-' in http and "https://static.example" in viz.extract_csp(http)
    rel = viz.build_graph_html([{"id": "a"}], [], inline=False, asset_base="vendor")
    assert '<script src="vendor/vis-network/vis-network.min.js"' in rel and "'self'" in viz.extract_csp(rel)


def test_themes():
    assert 'data-theme="dark"' in S.graph_html(theme="dark")
    assert 'data-theme="light"' in S.graph_html(theme="light")
    auto = viz.build_graph_html([{"id": "a"}], [], theme="auto")
    assert "data-theme=" not in auto.split("<head>")[0]
    with pytest.raises(viz.VizError):
        viz.build_graph_html([{"id": "a"}], [], theme="neon")


def test_severity_palette_matches_gui():
    assert viz.SEVERITY_COLORS == {"info": "#6e7781", "low": "#0969da", "medium": "#9a6700", "high": "#bc4c00",
                                   "critical": "#da3633"}
    css = (_core.ASSETS_DIR / "base.css").read_text(encoding="utf-8")
    for name, color in viz.SEVERITY_COLORS.items():
        assert f"--sev-{name}: {color}" in css
    try:
        from webcheck_pro.core.models import Severity
    except Exception:  # pragma: no cover
        return
    for sev in Severity:
        n = viz.normalize_severity(sev)
        assert n in viz.SEVERITY_COLORS
        assert viz.SEVERITY_COLORS[n].lower() == str(sev.color).lower()


def test_normalize_severity():
    ns = viz.normalize_severity
    assert ns("CRITICAL") == "critical" and ns("moderate") == "medium" and ns("important") == "high"
    assert ns(9.8) == "critical" and ns(7.0) == "high" and ns(5.3) == "medium" and ns(0.1) == "low"
    assert ns(0) == "info" and ns(4) == "critical"  # small ints are ordinal levels
    assert ns("bogus") is None and ns(None) is None


# --------------------------------------------------------------------------- graph validation

def test_graph_normalisation():
    g = normalize_graph(
        [{"id": "a", "color": "red; background:url(x)", "url": "javascript:alert(1)", "shape": "<svg>"},
         {"id": "b", "color": "#00ff00", "url": "https://ok.example/x", "shape": "box"},
         {"id": "a", "details": {"k": "v"}}],
        [{"source": "a", "target": "b", "weight": "3"}, {"source": "a", "target": "missing"}])
    a, b = g["nodes"]
    assert "color" not in a and "url" not in a and "shape" not in a
    assert a["details"] == {"k": "v"}  # duplicate ids merge
    assert b["color"] == "#00ff00" and b["url"] == "https://ok.example/x" and b["shape"] == "box"
    assert g["edges"] == [{"id": "e0", "from": "a", "to": "b", "weight": 3.0}]
    assert g["dropped_edges"] == 1
    with pytest.raises(viz.VizError):
        normalize_graph([{"label": "no id"}], [])
    with pytest.raises(viz.VizError):
        viz.build_graph_html([{"id": "a"}], [], layout="circular")


def test_topology_types_and_levels():
    html = viz.build_topology_html([{"id": "ex.com", "type": "domain"}, {"id": "1.2.3.4", "type": "ip"},
                                    {"id": "?", "type": "weird"}], [{"source": "ex.com", "target": "1.2.3.4"}])
    data = json.loads(parse(html).json_blocks["wcviz-data"])["payload"]
    groups = {n["id"]: (n["group"], n.get("level")) for n in data["nodes"]}
    assert groups == {"ex.com": ("domain", 0), "1.2.3.4": ("ip", 2), "?": ("other", 2)}
    assert data["options"]["layout"] == "hierarchical" and data["options"]["arrows"] is True
    assert set(data["groups"]) == {"domain", "ip", "other"}


# ------------------------------------------------------------------------- charts validation

def test_tree_validation():
    with pytest.raises(viz.VizError):
        viz.build_ownership_tree_html({"name": "x"}, orient="diagonal")
    node = {"name": "loop"}
    node["children"] = [node]
    with pytest.raises(viz.VizError):
        viz.build_ownership_tree_html(node)
    html = viz.build_ownership_tree_html({"name": "P", "children": [{"name": "C", "percentage": 150}]})
    root = json.loads(parse(html).json_blocks["wcviz-data"])["payload"]["root"]
    assert root["children"][0]["percentage"] == 100.0  # clamped
    deep = {"name": "0"}
    cur = deep
    for i in range(3000):  # deep chains must not hit the recursion limit
        nxt = {"name": str(i + 1)}
        cur["children"] = [nxt]
        cur = nxt
    assert viz.build_ownership_tree_html(deep)


def test_epoch_parsing():
    assert to_epoch_ms("2026-01-01T00:00:00Z") == 1767225600000.0
    assert to_epoch_ms("2026-01-01") == 1767225600000.0
    assert to_epoch_ms(1767225600) == 1767225600000.0
    assert to_epoch_ms(1767225600000) == 1767225600000.0
    assert to_epoch_ms("2026-03") is not None
    assert to_epoch_ms("garbage") is None and to_epoch_ms(None) is None


def test_timeline_events():
    evs, skipped = normalize_events(S.timeline_events())
    assert skipped == 1
    assert [e["start"] for e in evs] == sorted(e["start"] for e in evs)
    rng = [e for e in evs if "end" in e]
    assert len(rng) == 1 and rng[0]["title"] == "Remediation window"
    assert all("url" not in e for e in evs)  # javascript: URL dropped


def test_heatmap_aggregation_and_validation():
    recs = [{"a": "web", "s": "high"}, {"a": "web", "s": "HIGH"}, {"a": "db", "s": 9.8}, {"a": "db", "s": None}]
    xs, ys, m = aggregate_records(recs, x_field="s", y_field="a")
    # x_field "s" isn't named "severity", so values are kept as-is (no severity normalisation).
    assert ys == ["db", "web"]
    xs, ys, m = aggregate_records([{"asset": "web", "severity": "HIGH"}, {"asset": "web", "severity": 9.8},
                                   {"asset": "db", "severity": "low"}], x_field="severity", y_field="asset")
    assert xs == ["critical", "high", "low"] and ys == ["db", "web"]
    assert m == [[0.0, 0.0, 1.0], [1.0, 1.0, 0.0]]
    xs, ys, m = aggregate_records([{"x": "a", "y": "b", "v": 2}, {"x": "a", "y": "b", "v": 4}], x_field="x",
                                  y_field="y", value_field="v", agg="mean")
    assert m == [[3.0]]
    with pytest.raises(viz.VizError):
        viz.build_heatmap_html([[1, 2]], x_labels=["a"], y_labels=["r"])
    with pytest.raises(viz.VizError):
        viz.build_heatmap_html()
    with pytest.raises(viz.VizError):
        viz.build_heatmap_html([[1]], x_labels=["a"], y_labels=["b"], scheme="rainbow")


def test_chart_specs():
    pie = viz.pie_chart({f"s{i}": i + 1 for i in range(12)}, max_slices=5)
    assert len(pie["items"]) == 5 and pie["items"][-1]["name"] == "Other"
    assert pie["items"][-1]["value"] == sum(range(1, 9))
    bar = viz.bar_chart(["a", "b", "c"], {"x": [1, "2", None, 99]})
    assert bar["series"][0]["values"] == [1.0, 2.0, None]
    sev = viz.severity_counts_chart({"Critical": 2, 7.5: 3, "low": 1})
    assert sev["categories"][:2] == ["Critical", "High"] and sev["series"][0]["values"][:2] == [2.0, 3.0]
    assert sev["colors_by_category"][0] == "#da3633"


def test_map_points_validation():
    html = S.map_html()
    payload = json.loads(parse(html).json_blocks["wcviz-data"])["payload"]
    assert payload["skipped"] == 1 and len(payload["points"]) == 8
    assert all("url" not in p for p in payload["points"])
    basemap = json.loads(parse(html).json_blocks["wcviz-basemap"])
    assert basemap["type"] == "FeatureCollection" and len(basemap["features"]) > 150


# ------------------------------------------------------------------------------- dashboards

def test_dashboard_spec_roundtrip():
    spec = viz.normalize_dashboard_spec(S.dashboard_spec())
    text = viz.dashboard_spec_to_json(spec)
    again = viz.dashboard_spec_from_json(text)
    assert again == spec  # saved specs reload identically (idempotent normalisation)
    assert {w["type"] for w in spec["widgets"]} == set(viz.WIDGET_TYPES)
    html = viz.build_dashboard_html(again)
    assert "visjs.github.io" in html and "Apache Software Foundation" in html


@pytest.mark.parametrize("bad", [
    {"widgets": [{"type": "nope"}]},
    {"widgets": [{"type": "kpi", "id": "a"}, {"type": "kpi", "id": "a"}]},
    {"widgets": [{"type": "kpi", "id": "<x>"}]},
    {"columns": 40, "widgets": []},
    {"widgets": [{"type": "kpi", "col": 12, "colspan": 3}]},
    {"widgets": [{"type": "bar", "data": {}}]},
])
def test_dashboard_spec_rejects(bad):
    with pytest.raises(viz.VizError):
        viz.normalize_dashboard_spec(bad)


def test_dashboard_only_needed_libs():
    html = viz.build_dashboard_html([{"type": "kpi", "data": {"value": 1}}, {"type": "table",
                                     "data": {"columns": ["a"], "rows": [[1]]}}])
    assert "visjs.github.io" not in html and "Apache Software Foundation" not in html and len(html) < 120_000


# ---------------------------------------------------------------------------------- vendored

def test_vendored_assets_and_licences():
    vendor = Path(viz.VENDOR_DIR)
    manifest = (vendor / "VENDORED.md").read_text(encoding="utf-8")
    for lib, files in _core.LIB_SCRIPTS.items():
        for rel in files:
            f = vendor / rel
            assert f.is_file() and f.stat().st_size > 1000, rel
            content = f.read_text(encoding="utf-8")
            assert "sourceMappingURL" not in content
            assert "</script" not in content.lower()
    for lic in ("vis-network/LICENSE-APACHE-2.0", "vis-network/LICENSE-MIT", "echarts/LICENSE", "echarts/NOTICE",
                "leaflet/LICENSE", "leaflet.markercluster/MIT-LICENCE.txt", "naturalearth/LICENSE.md"):
        assert (vendor / lic).is_file(), lic
    for name in ("vis-network", "echarts", "leaflet", "leaflet.markercluster", "Natural Earth"):
        assert name in manifest
    assert (vendor / _core.BASEMAP_FILE).stat().st_size < 1_000_000


def test_no_remote_references_in_documents():
    for name in ALL_BUILDERS:
        html = S.ALL[name][0]()
        # No CDN script/style/link references
        assert not re.search(r'<(script|link)[^>]+(src|href)="https?://', html), name
