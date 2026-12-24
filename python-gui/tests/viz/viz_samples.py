"""Test fixtures for the visualisation tests (synthetic inputs, used only by the test-suite).

Every builder is fed hostile strings (``XSS``) in labels/details to prove they never execute.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from webcheck_pro import viz

XSS = "</script><script>window.__xss=1</script><img src=x onerror=\"window.__xss=2\">"
XSS_URL = "javascript:window.__xss=3"


def graph_html(theme="dark", inline=True, **kw):
    groups = {"org": {"label": "Organisation"}, "person": {"label": "Officer"}, "domain": {"label": "Domain"},
              "repo": {"label": "Repository"}}
    nodes = [{"id": "acme", "label": "Acme Holdings", "group": "org", "size": 24,
              "details": {"Jurisdiction": "GB", "Registry": "https://find-and-update.company-information.service.gov.uk/",
                          "Note": XSS, "Bad link": XSS_URL}, "url": "https://example.com/"},
             {"id": "x", "label": XSS, "group": "org", "details": {XSS: XSS}}]
    edges = [{"source": "acme", "target": "x", "label": XSS}]
    for i in range(1, 9):
        nodes.append({"id": f"sub{i}", "label": f"Acme Subsidiary {i}", "group": "org"})
        edges.append({"source": "acme", "target": f"sub{i}", "label": "owns"})
        nodes.append({"id": f"d{i}", "label": f"acme{i}.example", "group": "domain"})
        edges.append({"source": f"sub{i}", "target": f"d{i}"})
        if i % 2:
            nodes.append({"id": f"p{i}", "label": f"Director {i}", "group": "person"})
            edges.append({"source": f"p{i}", "target": f"sub{i}", "label": "director", "dashed": True})
        if i % 3 == 0:
            nodes.append({"id": f"r{i}", "label": f"acme/repo-{i}", "group": "repo"})
            edges.append({"source": f"sub{i}", "target": f"r{i}"})
    return viz.build_graph_html(nodes, edges, title="Relationships " + XSS, groups=groups, theme=theme,
                                inline=inline, **kw)


def topology_html(theme="dark", inline=True):
    hosts = [{"id": "example.com", "type": "domain", "details": {"Registrar": "Example Registrar"}}]
    links = []
    for i, sub in enumerate(["www", "api", "mail", "cdn", XSS]):
        hid = f"{sub}.example.com" if sub != XSS else XSS
        hosts.append({"id": hid, "type": "subdomain"})
        links.append({"source": "example.com", "target": hid})
        ip = f"192.0.2.{10 + i}"
        hosts.append({"id": ip, "type": "ip"})
        links.append({"source": hid, "target": ip, "label": "A"})
        asn = "AS64500" if i < 3 else "AS64501"
        hosts.append({"id": asn, "type": "asn", "label": asn + " Example Net"})
        links.append({"source": ip, "target": asn})
        hosts.append({"id": f"{ip}:443", "type": "port", "label": "443/https"})
        links.append({"source": ip, "target": f"{ip}:443"})
    hosts.append({"id": "ns1.example.net", "type": "nameserver"})
    links.append({"source": "example.com", "target": "ns1.example.net", "label": "NS"})
    hosts.append({"id": "mx.example.net", "type": "mx"})
    links.append({"source": "example.com", "target": "mx.example.net", "label": "MX"})
    return viz.build_topology_html(hosts, links, title="Topology: example.com", theme=theme, inline=inline)


def tree_html(theme="light", inline=True):
    root = {"name": "Acme Holdings plc", "type": "company", "jurisdiction": "GB", "children": [
        {"name": "Acme UK Ltd", "percentage": 100, "jurisdiction": "GB", "children": [
            {"name": "Acme Logistics Ltd", "percentage": 75.5}, {"name": "Acme Retail Ltd", "percentage": 51}]},
        {"name": "Acme Inc.", "percentage": 100, "jurisdiction": "US-DE", "children": [
            {"name": XSS, "percentage": 20, "url": XSS_URL, "details": {"x": XSS}},
            {"name": "Acme Cloud LLC", "percentage": 60}]},
        {"name": "Acme GmbH", "percentage": 49.9, "jurisdiction": "DE"}]}
    return viz.build_ownership_tree_html(root, title="Ownership " + XSS, theme=theme, inline=inline)


def timeline_events():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    evs = []
    sev = ["low", "medium", "high", "critical", "info"]
    for i in range(24):
        evs.append({"time": base + timedelta(days=11 * i), "title": f"CVE-2026-{1000 + i} published",
                    "category": "Advisories", "severity": sev[i % 5], "description": "Advisory synchronised"})
    for i in range(10):
        evs.append({"time": (base + timedelta(days=25 * i)).isoformat(), "title": f"Snapshot {i}",
                    "category": "Website changes"})
    evs.append({"start": "2026-03-01", "end": "2026-04-15", "title": "Remediation window", "category": "Remediation"})
    evs.append({"time": "2026-05-05T10:00:00Z", "title": XSS, "category": XSS, "description": XSS, "url": XSS_URL})
    evs.append({"time": "not a date", "title": "skipped"})
    return evs


def timeline_html(theme="dark", inline=True):
    return viz.build_timeline_html(timeline_events(), title="Timeline", theme=theme, inline=inline)


def heatmap_html(theme="dark", inline=True):
    records = []
    assets = ["web-01", "web-02", "db-01", "mail-01", "vpn-gw", XSS]
    sev = ["critical", "high", "medium", "low", "info"]
    for a_i, a in enumerate(assets):
        for s_i, s in enumerate(sev):
            for _ in range((a_i * 3 + s_i * 2) % 7):
                records.append({"asset": a, "severity": s})
    return viz.build_heatmap_html(records=records, x_field="severity", y_field="asset", scheme="severity",
                                  x_name="Severity", y_name="Asset", value_name="Open findings",
                                  title="Vulnerabilities by asset", theme=theme, inline=inline)


def map_html(theme="light", inline=True, tile_url=None, offline=True):
    pts = [{"lat": 51.5072, "lon": -0.1276, "label": "London office", "category": "Office"},
           {"lat": 51.52, "lon": -0.10, "label": "London DC", "category": "Data centre"},
           {"lat": 40.7128, "lon": -74.006, "label": "New York office", "category": "Office"},
           {"lat": 37.7749, "lon": -122.4194, "label": "SF office", "category": "Office"},
           {"lat": 50.1109, "lon": 8.6821, "label": "Frankfurt DC", "category": "Data centre"},
           {"lat": 1.3521, "lon": 103.8198, "label": XSS, "category": XSS, "details": {"x": XSS}, "url": XSS_URL},
           {"lat": -33.8688, "lon": 151.2093, "label": "Sydney office", "category": "Office"},
           {"lat": 35.6762, "lon": 139.6503, "label": "Tokyo DC", "category": "Data centre"},
           {"lat": 999, "lon": 0, "label": "invalid"}]
    return viz.build_map_html(pts, title="Business locations", theme=theme, inline=inline, tile_url=tile_url,
                              offline=offline)


def dashboard_spec():
    ev = timeline_events()
    return {"title": "Security overview", "columns": 12, "widgets": [
        {"id": "k1", "type": "kpi", "title": "Critical findings", "data": {"value": 4, "delta": -2, "label": "vs last week",
                                                                          "higher_is_better": False, "severity": "critical"}},
        {"id": "k2", "type": "kpi", "title": "Assets monitored", "data": {"value": 128, "delta": 6, "label": "vs last week"}},
        {"id": "k3", "type": "kpi", "title": "Mean CVSS", "data": {"value": 6.4, "label": "open vulnerabilities", "severity": "medium"}},
        {"id": "k4", "type": "kpi", "title": XSS, "data": {"value": XSS, "unit": XSS, "label": XSS}},
        {"id": "b1", "type": "bar", "title": "Findings by severity",
         "data": viz.severity_counts_chart({"critical": 4, "high": 11, "medium": 23, "low": 30, "info": 12})},
        {"id": "p1", "type": "pie", "title": "Findings by category", "colspan": 6,
         "data": {"items": [{"name": "TLS", "value": 12}, {"name": "Headers", "value": 20}, {"name": "DNS", "value": 7},
                            {"name": XSS, "value": 3}]}},
        {"id": "l1", "type": "line", "title": "Open vulnerabilities", "colspan": 6,
         "data": viz.line_chart([datetime(2026, m, 1) for m in range(1, 13)],
                                [{"name": "Critical", "values": [3, 4, 4, 6, 5, 7, 6, 5, 4, 4, 3, 4]},
                                 {"name": "High", "values": [10, 12, 11, 15, 14, 13, 12, 12, 11, 10, 11, 11]}])},
        {"id": "t1", "type": "table", "title": "Top issues", "colspan": 6,
         "data": {"columns": ["CVE", "Severity", "Asset", "Reference"], "severity_column": 1,
                  "rows": [["CVE-2026-1001", "critical", "web-01", "https://nvd.nist.gov/"],
                           ["CVE-2026-1002", "high", "db-01", XSS_URL], [XSS, "medium", XSS, XSS]]}},
        {"id": "h1", "type": "heatmap", "title": "CWE × month", "colspan": 6,
         "data": {"matrix": [[1, 0, 3], [2, 5, 1], [0, 1, 0]], "x_labels": ["Jan", "Feb", "Mar"],
                  "y_labels": ["CWE-79", "CWE-89", XSS]}},
        {"id": "g1", "type": "graph", "title": "Relationships", "colspan": 6, "rowspan": 3,
         "data": {"nodes": [{"id": "a", "label": "Acme"}, {"id": "b", "label": XSS, "group": "x"}, {"id": "c", "label": "Sub"}],
                  "edges": [{"source": "a", "target": "b"}, {"source": "a", "target": "c"}]}},
        {"id": "tl", "type": "timeline", "title": "Activity", "colspan": 12, "data": {"events": ev}},
    ]}


def dashboard_html(theme="dark", inline=True):
    return viz.build_dashboard_html(dashboard_spec(), theme=theme, inline=inline)


def bar_html(theme="light", inline=True):
    return viz.build_bar_chart_html(["a", XSS, "c"], [{"name": XSS, "values": [1, 2, 3]}], title="Bar", theme=theme,
                                    inline=inline)


def line_html(theme="light", inline=True):
    return viz.build_line_chart_html(["Q1", "Q2", "Q3"], {"Series A": [1, 3, 2], XSS: [2, 1, 4]}, title="Line",
                                     theme=theme, inline=inline)


def pie_html(theme="dark", inline=True):
    return viz.build_pie_chart_html({"x": 1, XSS: 2, "z": 3}, title="Pie", theme=theme, inline=inline)


ALL = {
    "graph": (graph_html, "vis"), "topology": (topology_html, "vis"), "tree": (tree_html, "echarts"),
    "timeline": (timeline_html, "echarts"), "heatmap": (heatmap_html, "echarts"), "map": (map_html, "leaflet"),
    "dashboard": (dashboard_html, "dashboard"), "bar": (bar_html, "echarts"), "line": (line_html, "echarts"),
    "pie": (pie_html, "echarts"),
}
