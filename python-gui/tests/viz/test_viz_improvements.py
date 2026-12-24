"""Tests for the 15-viz improvements: large-graph aggregation, infrastructure topology from inventory,
WCAG contrast of the theme tokens, and real-browser feature checks (keyboard, tables, SVG/CSV export)."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

import viz_samples as S
from test_viz_browser import _node_env
from webcheck_pro import viz
from webcheck_pro.viz import graph as G

HERE = Path(__file__).resolve().parent
CSS = (Path(viz.__file__).parent / "assets" / "base.css").read_text(encoding="utf-8")


# ------------------------------------------------------------------------------- aggregation

def _star_graph(n_leaves, hubs=3):
    nodes = [{"id": f"h{i}", "label": f"hub{i}", "group": "domain"} for i in range(hubs)]
    edges = []
    for j in range(n_leaves):
        nodes.append({"id": f"s{j}", "label": f"sub{j}.example", "group": "subdomain"})
        edges.append({"source": f"h{j % hubs}", "target": f"s{j}", "label": "A"})
    return nodes, edges


def test_small_graph_not_aggregated():
    nodes, edges = _star_graph(50)
    p = G.graph_payload(nodes, edges)
    assert "aggregated" not in p and len(p["nodes"]) == 53


def test_aggregation_keeps_best_connected_and_counts_rest():
    nodes, edges = _star_graph(200)
    p = G.graph_payload(nodes, edges, max_nodes=50)
    ids = {n["id"] for n in p["nodes"]}
    assert {"h0", "h1", "h2"} <= ids  # hubs have the highest degree
    assert len(p["nodes"]) <= 50
    agg = [n for n in p["nodes"] if n.get("aggregate")]
    assert len(agg) == 1 and agg[0]["group"] == "subdomain"
    hidden = p["aggregated"]["hidden_nodes"]
    assert agg[0]["details"]["Aggregated nodes"] == hidden == 203 - (len(p["nodes"]) - 1)
    assert len(agg[0]["details"]["Examples"]) == 25
    # every edge endpoint exists; merged edges count the real links they replace
    for e in p["edges"]:
        assert e["from"] in ids and e["to"] in ids
    merged = sum(e["details"]["Merged links"] for e in p["edges"] if "Merged links" in e.get("details", {}))
    kept_edges = sum(1 for e in p["edges"] if "Merged links" not in e.get("details", {}))
    assert merged + kept_edges == 200


def test_aggregate_id_never_collides():
    nodes = [{"id": G.AGGREGATE_PREFIX + "x", "group": "x"}] + [{"id": str(i), "group": "x"} for i in range(20)]
    p = G.graph_payload(nodes, [], max_nodes=5)
    ids = [n["id"] for n in p["nodes"]]
    assert len(ids) == len(set(ids))


def test_aggregation_disabled_and_validated():
    nodes, edges = _star_graph(100)
    assert len(G.graph_payload(nodes, edges, max_nodes=None)["nodes"]) == 103
    with pytest.raises(viz.VizError):
        G.aggregate_graph(G.normalize_graph(nodes, edges), 0)


# ------------------------------------------------------------------------ inventory topology

def test_topology_from_inventory():
    hosts, links = viz.topology_from_inventory(
        "Example.com.", hosts={"www.example.com": ["192.0.2.10", "2001:db8::1"], "api.example.com": ["192.0.2.11"],
                               "bad.example.com": ["not-an-ip"]},
        ip_asn={"192.0.2.10": {"asn": 64500, "name": "Example Net", "prefix": "192.0.2.0/24"},
                "192.0.2.11": "AS64500 Example Net", "198.51.100.9": "AS1 unused"},
        certificates=[{"fingerprint": "ab12", "names": ["*.example.com"], "issuer": "Example CA"},
                      {"id": "c2", "names": ["unrelated.test"]}],
        nameservers=["ns1.example.net"], mx=["mx.example.net."], ports={"192.0.2.10": [443, "22/ssh"]},
        cnames={"cdn.example.com": "edge.cdnprovider.test"})
    by_id = {h["id"]: h for h in hosts}
    assert by_id["example.com"]["type"] == "domain"
    assert by_id["www.example.com"]["type"] == "subdomain"
    assert by_id["2001:db8::1"]["type"] == "ip"
    assert "not-an-ip" not in by_id and "198.51.100.9" not in by_id
    assert by_id["AS64500"]["type"] == "asn" and by_id["AS64500"]["details"]["prefix"] == "192.0.2.0/24"
    assert by_id["edge.cdnprovider.test"]["type"] == "cdn"
    assert by_id["mx.example.net"]["type"] == "mx"
    pairs = {(l["source"], l["target"], l.get("label")) for l in links}
    assert ("www.example.com", "2001:db8::1", "AAAA") in pairs
    assert ("cdn.example.com", "edge.cdnprovider.test", "CNAME") in pairs
    # wildcard covers exactly one label: www/api/bad/cdn yes, the apex no
    cert_links = {l["source"] for l in links if l["target"] == "cert:ab12"}
    assert cert_links == {"www.example.com", "api.example.com", "bad.example.com", "cdn.example.com"}
    assert "cert:c2" not in by_id  # covers nothing in the graph
    html = viz.build_topology_html(hosts, links)
    assert "Cert: " in html


@pytest.mark.parametrize("pattern,host,ok", [("*.example.com", "a.example.com", True),
                                             ("*.example.com", "a.b.example.com", False),
                                             ("*.example.com", "example.com", False),
                                             ("WWW.example.com.", "www.example.com", True),
                                             ("a*.example.com", "ab.example.com", False)])
def test_cert_wildcard_matching(pattern, host, ok):
    assert G._cert_matches(pattern, host) is ok


# --------------------------------------------------------------------------- WCAG contrast

def _lum(h):
    h = h.lstrip("#")
    vals = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    vals = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in vals]
    return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]


def _ratio(a, b):
    x, y = sorted((_lum(a), _lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


def _tokens(block):
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})", block))


def _themes():
    light = _tokens(CSS.split("@media (prefers-color-scheme: dark)")[0])
    dark_block = CSS.split(':root[data-theme="dark"] {')[1].split("}")[0]
    dark = dict(light)
    dark.update(_tokens(dark_block))
    return {"light": light, "dark": dark}


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_theme_tokens_meet_wcag_aa(theme):
    t = _themes()[theme]
    for fg in ("text", "muted", "link"):
        for bg in ("bg", "surface", "surface2", "raised"):
            assert _ratio(t[fg], t[bg]) >= 4.5, (theme, fg, bg, _ratio(t[fg], t[bg]))
    assert _ratio(t["accent-text"], t["accent-strong"]) >= 4.5  # pressed toolbar buttons
    assert _ratio(t["good"], t["surface"]) >= 4.5  # KPI "better" delta text
    assert _ratio(t["control-border"], t["surface"]) >= 3.0  # WCAG 1.4.11 control boundary
    assert _ratio(t["control-border"], t["bg"]) >= 3.0


def test_csp_still_strict():
    for html in (S.graph_html(), S.bar_html(), S.map_html()):
        csp = viz.extract_csp(html)
        assert "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]
        assert "'unsafe-eval'" not in csp and "connect-src 'none'" in csp


# ------------------------------------------------------------------------------ browser

@pytest.fixture(scope="module")
def features(tmp_path_factory):
    ne = _node_env()
    if ne is None:
        pytest.skip("node + playwright not available")
    node, env = ne
    out = tmp_path_factory.mktemp("vizfeat")
    nodes, edges = _star_graph(6500, hubs=40)
    files = {"graph": S.graph_html(theme="light"), "big": viz.build_graph_html(nodes, edges, title="Big", theme="dark"),
             "bar": S.bar_html(), "dash": S.dashboard_html()}
    paths = []
    for k, v in files.items():
        f = out / f"{k}.html"
        f.write_text(v, encoding="utf-8")
        paths.append(str(f))
    import os
    shots = os.environ.get("WCVIZ_SCREENSHOT_DIR") or "-"
    res = out / "res.json"
    proc = subprocess.run([node, str(HERE / "browser_features.js"), str(res), shots, *paths], env=env,
                          capture_output=True, text=True, timeout=600)
    if proc.returncode != 0 or not res.exists():
        if "Executable doesn't exist" in proc.stderr:
            pytest.skip("Playwright browser not installed")
        pytest.fail(proc.stderr[-2000:])
    return json.loads(res.read_text(encoding="utf-8"))


def test_graph_keyboard_tables_and_exports(features):
    r = features["graph"]
    assert r["errors"] == [] and r["xss"] is None
    assert r["selected"] == 1 and r["status"].startswith("Node 1 of ")
    assert r["details"] is True
    assert r["tables"] == 2 and r["rows"] > 20
    kinds = {d["m"]: d for d in r["downloads"]}
    svg = kinds["image/svg+xml"]["c"]
    assert svg.startswith("<svg") and "<script" not in svg.lower() and "&lt;/script&gt;" in svg
    assert "Acme Holdings" in kinds["text/csv;charset=utf-8"]["c"]
    assert r["clusters"] >= 2
    assert r["csvCell"] == ["\"'=HYPERLINK(\"\"x\"\")\"", "-12.5", "'@SUM(A1)", "\"a,b\""]


def test_large_graph_is_aggregated_and_frozen(features):
    r = features["big"]
    assert r["errors"] == []
    assert r["nodes"] <= viz.DEFAULT_MAX_RENDER_NODES
    assert "summarised" in r["status"]
    assert r["physics"] is False  # frozen after stabilisation
    assert r["ms"] < 90_000


def test_chart_aria_svg_and_patterns(features):
    r = features["bar"]
    assert r["errors"] == []
    assert len(r["aria"]) > 20
    assert any(d["m"] == "image/svg+xml" and d["c"].lstrip().startswith("<svg") for d in r["downloads"])


def test_dashboard_widget_tables_and_badges(features):
    r = features["dashboard"]
    assert r["errors"] == []
    assert r["status"].endswith("widgets")  # graph widget no longer overwrites the dashboard status
    assert r["widgetTableButtons"] >= 5 and r["widgetTable"] is True
    assert r["sevBadgeContrast"] and min(r["sevBadgeContrast"]) >= 4.5
