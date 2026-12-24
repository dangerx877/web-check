"""Self-contained interactive HTML visualisations built from plain Python data.

Every ``build_*_html`` function returns a complete HTML document string.  By default the vendored
JavaScript libraries (vis-network, ECharts, Leaflet – see ``vendor/VENDORED.md``) are inlined so a single
file works offline; ``inline=False`` references them by URL (``asset_base``, default the package's
``vendor`` directory as a ``file://`` URI) to keep memory low in the desktop GUI.

Data is always treated as untrusted (JSON-embedded, strict per-document CSP with script hashes, DOM built
with ``textContent``).  No database dependency: callers pass dicts / lists.

Used by the desktop GUI (:mod:`webcheck_pro.viz.qt`), exported reports and the REST API.
"""

from ._core import (CATEGORICAL_DARK, CATEGORICAL_LIGHT, SEVERITY_COLORS, SEVERITY_ORDER, VENDOR_DIR, VizError,
                    extract_csp, inline_scripts, json_for_script, normalize_severity)
from .charts import (aggregate_records, bar_chart, build_bar_chart_html, build_heatmap_html, build_line_chart_html,
                     build_ownership_tree_html, build_pie_chart_html, build_timeline_html, line_chart, pie_chart,
                     severity_counts_chart)
from .dashboard import (WIDGET_TYPES, build_dashboard_html, dashboard_spec_from_json, dashboard_spec_to_json,
                        normalize_dashboard_spec)
from .geo import DEFAULT_TILE_ATTRIBUTION, DEFAULT_TILE_URL, build_map_html
from .graph import (DEFAULT_MAX_RENDER_NODES, TOPOLOGY_TYPES, aggregate_graph, build_graph_html, build_topology_html,
                    topology_from_inventory)

__all__ = [
    "VizError", "SEVERITY_COLORS", "SEVERITY_ORDER", "CATEGORICAL_LIGHT", "CATEGORICAL_DARK", "VENDOR_DIR",
    "build_graph_html", "build_topology_html", "TOPOLOGY_TYPES", "aggregate_graph", "topology_from_inventory",
    "DEFAULT_MAX_RENDER_NODES",
    "build_ownership_tree_html", "build_timeline_html", "build_heatmap_html", "aggregate_records",
    "build_map_html", "DEFAULT_TILE_URL", "DEFAULT_TILE_ATTRIBUTION",
    "build_dashboard_html", "normalize_dashboard_spec", "dashboard_spec_to_json", "dashboard_spec_from_json",
    "WIDGET_TYPES",
    "bar_chart", "line_chart", "pie_chart", "severity_counts_chart",
    "build_bar_chart_html", "build_line_chart_html", "build_pie_chart_html",
    "json_for_script", "extract_csp", "inline_scripts", "normalize_severity",
]
