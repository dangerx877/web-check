"""Customisable dashboards: a JSON-serialisable layout spec rendered as a responsive widget grid.

Spec (also the save format)::

    {
      "title": "Security overview",
      "columns": 12,              # grid columns (1-24)
      "row_height": 130,          # px per grid row
      "widgets": [
        {"id": "w1", "type": "kpi", "title": "Open criticals", "colspan": 3, "rowspan": 1,
         "row": 1, "col": 1,      # optional explicit placement (1-based); omitted -> auto flow
         "data": {"value": 4, "unit": "", "label": "...", "delta": -2, "severity": "critical"}},
        {"id": "w2", "type": "bar", "colspan": 6, "rowspan": 2, "data": bar_chart(...)},
        ...
      ]
    }

Widget ``data`` shapes: ``kpi`` {value, unit?, label?, delta?, delta_label?, higher_is_better?, severity?};
``bar`` :func:`~.charts.bar_chart`; ``line`` :func:`~.charts.line_chart`; ``pie`` :func:`~.charts.pie_chart`;
``table`` {columns: [...], rows: [[...]], severity_column?}; ``heatmap`` :func:`~.charts.heatmap_payload` args
or its output; ``timeline`` {events: [...]}; ``graph`` {nodes: [...], edges: [...], groups?, layout?}.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from ._core import VizError, clean_value, normalize_severity, number, render_page, text
from .charts import bar_chart, heatmap_payload, line_chart, pie_chart, timeline_payload
from .graph import graph_payload

WIDGET_TYPES = ("kpi", "bar", "line", "pie", "table", "heatmap", "timeline", "graph")
_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
MAX_WIDGETS = 64
DEFAULT_SPANS = {"kpi": (3, 1), "bar": (6, 2), "line": (6, 2), "pie": (4, 2), "table": (6, 2), "heatmap": (6, 3),
                 "timeline": (12, 2), "graph": (6, 3)}


def _widget_data(wtype: str, data: Any) -> dict[str, Any]:
    data = data if isinstance(data, Mapping) else {}
    if wtype == "kpi":
        out: dict[str, Any] = {}
        v = data.get("value")
        out["value"] = number(v) if number(v) is not None else (text(v)[:50] if v is not None else None)
        for k in ("unit", "label", "delta_label"):
            if data.get(k) is not None:
                out[k] = text(data[k])[:120]
        d = number(data.get("delta"))
        if d is not None:
            out["delta"] = d
        if data.get("higher_is_better") is not None:
            out["higher_is_better"] = bool(data["higher_is_better"])
        sev = normalize_severity(data.get("severity"))
        if sev:
            out["severity"] = sev
        return out
    if wtype == "bar":
        if "categories" not in data:
            raise VizError("bar widget needs 'categories' and 'series'")
        return bar_chart(data["categories"], data.get("series", []), horizontal=data.get("horizontal", False),
                         stacked=data.get("stacked", False), value_name=data.get("value_name", ""),
                         colors_by_category=data.get("colors_by_category"))
    if wtype == "line":
        if "x" not in data:
            raise VizError("line widget needs 'x' and 'series'")
        x = data["x"]
        if data.get("time_axis") and all(isinstance(v, (int, float)) for v in x):
            x = [v / 1000.0 if abs(v) >= 1e11 else v for v in x]  # already epoch ms after a save
        return line_chart(x, data.get("series", []), time_axis=data.get("time_axis"), smooth=data.get("smooth", False),
                          area=data.get("area", False), stacked=data.get("stacked", False),
                          value_name=data.get("value_name", ""))
    if wtype == "pie":
        return pie_chart(data.get("items", []), donut=data.get("donut", True))
    if wtype == "table":
        cols = [text(c)[:200] for c in data.get("columns", [])]
        rows = [[clean_value(c) for c in list(r)[:len(cols)]] for r in list(data.get("rows", []))[:5000]]
        out = {"columns": cols, "rows": rows}
        sc = data.get("severity_column")
        if isinstance(sc, int) and 0 <= sc < len(cols):
            out["severity_column"] = sc
        return out
    if wtype == "heatmap":
        if "matrix" in data and "scheme" in data and "value_name" in data:  # already a payload
            return heatmap_payload(data["matrix"], x_labels=data["x_labels"], y_labels=data["y_labels"],
                                   value_range=data.get("value_range"), scheme=data["scheme"],
                                   x_name=data.get("x_name", ""), y_name=data.get("y_name", ""),
                                   value_name=data["value_name"])
        kw = {k: data[k] for k in ("records", "x_labels", "y_labels", "x_field", "y_field", "value_field", "agg",
                                   "value_range", "scheme", "x_name", "y_name", "value_name") if k in data}
        return heatmap_payload(data.get("matrix"), **kw)
    if wtype == "timeline":
        events = data.get("events", [])
        # saved specs contain epoch-ms "start"; normalise_events accepts it.
        out = timeline_payload(events, categories=data.get("categories"), colors=data.get("colors"))
        out.pop("skipped", None)  # keep saved specs idempotent
        return out
    if wtype == "graph":
        nodes = data.get("nodes", [])
        edges = [dict(e) for e in data.get("edges", [])]
        return graph_payload(nodes, edges, groups=data.get("groups"), layout=data.get("layout", "force"),
                             direction=(data.get("options") or {}).get("direction", data.get("direction", "LR")),
                             physics=data.get("physics", True), search=False, legend=data.get("legend", True),
                             arrows=data.get("arrows", False))
    raise VizError(f"unknown widget type {wtype!r}")


def normalize_dashboard_spec(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a dashboard spec and return a normalised, JSON-serialisable copy."""
    if not isinstance(spec, Mapping):
        raise VizError("dashboard spec must be a mapping")
    cols = int(number(spec.get("columns"), 12) or 12)
    if not 1 <= cols <= 24:
        raise VizError("columns must be between 1 and 24")
    row_h = int(number(spec.get("row_height"), 130) or 130)
    widgets_in = list(spec.get("widgets") or [])
    if len(widgets_in) > MAX_WIDGETS:
        raise VizError(f"too many widgets (> {MAX_WIDGETS})")
    widgets = []
    ids: set[str] = set()
    for i, w in enumerate(widgets_in):
        if not isinstance(w, Mapping):
            raise VizError("widgets must be mappings")
        wtype = text(w.get("type")).lower()
        if wtype not in WIDGET_TYPES:
            raise VizError(f"widget {i}: type must be one of {WIDGET_TYPES}")
        wid = text(w.get("id"), f"w{i + 1}")
        if not _ID_RE.match(wid) or wid in ids:
            raise VizError(f"widget {i}: invalid or duplicate id {wid!r}")
        ids.add(wid)
        dc, dr = DEFAULT_SPANS[wtype]
        colspan = int(number(w.get("colspan"), dc) or dc)
        rowspan = int(number(w.get("rowspan"), dr) or dr)
        out: dict[str, Any] = {"id": wid, "type": wtype, "title": text(w.get("title"))[:200],
                               "colspan": max(1, min(cols, colspan)), "rowspan": max(1, min(12, rowspan))}
        for k in ("row", "col"):
            v = number(w.get(k))
            if v is not None:
                out[k] = max(1, int(v))
        if "col" in out and out["col"] + out["colspan"] - 1 > cols:
            raise VizError(f"widget {wid!r} does not fit in {cols} columns")
        out["data"] = _widget_data(wtype, w.get("data"))
        widgets.append(out)
    return {"title": text(spec.get("title"), "Dashboard")[:300], "columns": cols, "row_height": max(60, min(600, row_h)),
            "widgets": widgets}


def dashboard_spec_to_json(spec: Mapping[str, Any]) -> str:
    """Serialise a (validated) dashboard spec for saving."""
    return json.dumps(normalize_dashboard_spec(spec), ensure_ascii=False, indent=2)


def dashboard_spec_from_json(data: str) -> dict[str, Any]:
    """Load and validate a saved dashboard spec."""
    try:
        obj = json.loads(data)
    except json.JSONDecodeError as exc:
        raise VizError(f"invalid dashboard JSON: {exc}") from exc
    return normalize_dashboard_spec(obj)


def build_dashboard_html(widgets: list[Mapping[str, Any]] | Mapping[str, Any], *, title: str | None = None,
                         columns: int | None = None, row_height: int | None = None, theme: str = "auto",
                         inline: bool = True, asset_base: str | None = None) -> str:
    """Render a dashboard. ``widgets`` is a list of widget dicts or a full spec mapping (see module doc)."""
    if isinstance(widgets, Mapping):
        spec = dict(widgets)
    else:
        spec = {"widgets": list(widgets)}
    if title is not None:
        spec["title"] = title
    if columns is not None:
        spec["columns"] = columns
    if row_height is not None:
        spec["row_height"] = row_height
    norm = normalize_dashboard_spec(spec)
    types = {w["type"] for w in norm["widgets"]}
    libs = []
    if types & {"bar", "line", "pie", "heatmap", "timeline"}:
        libs.append("echarts")
    if "graph" in types:
        libs.append("vis-network")
    return render_page(kind="dashboard", title=norm["title"], payload=norm, libs=libs, theme=theme, inline=inline,
                       asset_base=asset_base)
