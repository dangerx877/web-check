"""ECharts based visualisations: ownership tree, timeline, heatmap, bar / line / pie charts."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import date, datetime, timezone
from typing import Any

from ._core import (SEVERITY_ORDER, VizError, clean_value, normalize_severity, number, render_page, safe_http_url,
                    text)
from .graph import safe_color

MAX_TREE_NODES = 20_000
MAX_EVENTS = 50_000
MAX_CELLS = 250_000


# ------------------------------------------------------------------------------------- helpers

def to_epoch_ms(value: Any) -> float | None:
    """Parse datetimes, dates, ISO-8601 strings or epoch seconds/milliseconds into epoch milliseconds (UTC)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.timestamp() * 1000.0
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc).timestamp() * 1000.0
    if isinstance(value, (int, float)):
        f = number(value)
        if f is None:
            return None
        return f * 1000.0 if abs(f) < 1e11 else f  # seconds vs milliseconds
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        f = number(s)
        if f is not None:
            return to_epoch_ms(f)
        if s.endswith("Z") or s.endswith("z"):
            s = s[:-1] + "+00:00"
        try:
            return to_epoch_ms(datetime.fromisoformat(s))
        except ValueError:
            pass
        for fmt in ("%Y-%m", "%Y"):
            try:
                return to_epoch_ms(datetime.strptime(s, fmt))
            except ValueError:
                continue
    return None


def _details(value: Any) -> dict[str, Any] | None:
    return clean_value(value) if isinstance(value, Mapping) and value else None


# ---------------------------------------------------------------------------------- ownership

def normalize_tree(root: Mapping[str, Any]) -> dict[str, Any]:
    """Node: ``{"name", "percentage"?, "type"?, "jurisdiction"?, "source"?, "as_of"?, "url"?, "details"?,
    "children": [...]}`` – iterative (no recursion limit issues), cycles impossible since input is a tree;
    the same mapping object appearing twice is rejected."""
    if not isinstance(root, Mapping):
        raise VizError("root must be a mapping")
    count = 0
    seen: set[int] = set()

    def conv(n: Mapping[str, Any]) -> dict[str, Any]:
        nonlocal count
        out: dict[str, Any] = {"name": text(n.get("name", n.get("label")), "(unnamed)")[:300]}
        pct = number(n.get("percentage", n.get("share")))
        if pct is not None:
            out["percentage"] = round(max(0.0, min(100.0, pct)), 4)
        for k in ("type", "jurisdiction", "source", "as_of"):
            if n.get(k) is not None:
                out[k] = text(n[k])[:300]
        url = safe_http_url(n.get("url"))
        if url:
            out["url"] = url
        det = _details(n.get("details"))
        if det:
            out["details"] = det
        return out

    result = conv(root)
    stack: list[tuple[Mapping[str, Any], dict[str, Any]]] = [(root, result)]
    while stack:
        src, dst = stack.pop()
        if id(src) in seen:
            raise VizError("ownership tree contains a cycle")
        seen.add(id(src))
        kids = src.get("children") or []
        if kids:
            dst["children"] = []
            for c in kids:
                if not isinstance(c, Mapping):
                    raise VizError("children must be mappings")
                count += 1
                if count > MAX_TREE_NODES:
                    raise VizError(f"tree too large (> {MAX_TREE_NODES} nodes)")
                cc = conv(c)
                dst["children"].append(cc)
                stack.append((c, cc))
    return result


def build_ownership_tree_html(root: Mapping[str, Any], *, title: str = "Ownership structure",
                              orient: str = "LR", initial_depth: int = -1, theme: str = "auto",
                              inline: bool = True, asset_base: str | None = None) -> str:
    """Hierarchical ownership / subsidiary tree with percentages (ECharts tree, collapsible, zoom/pan).

    root: ``{"name": "Parent plc", "children": [{"name": "Sub Ltd", "percentage": 75.0, "jurisdiction": "GB",
    "source": "Companies House", "children": [...]}, ...]}``.
    """
    if orient not in ("LR", "RL", "TB", "BT"):
        raise VizError("orient must be LR, RL, TB or BT")
    payload = {"root": normalize_tree(root), "options": {"orient": orient, "initialDepth": int(initial_depth)}}
    return render_page(kind="tree", title=title, payload=payload, libs=["echarts"], theme=theme, inline=inline,
                       asset_base=asset_base)


# ----------------------------------------------------------------------------------- timeline

def normalize_events(events: Iterable[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Event: ``{"time"|"start"|"date", "end"?, "title"|"label", "category"?, "severity"?, "description"?,
    "source"?, "url"?, "details"?}``. Returns (events sorted by start, number skipped for bad dates)."""
    out: list[dict[str, Any]] = []
    skipped = 0
    for e in events:
        if not isinstance(e, Mapping):
            raise VizError("events must be mappings")
        start = to_epoch_ms(e.get("time", e.get("start", e.get("date", e.get("timestamp")))))
        if start is None:
            skipped += 1
            continue
        ev: dict[str, Any] = {"start": start, "title": text(e.get("title", e.get("label")), "(event)")[:300]}
        end = to_epoch_ms(e.get("end"))
        if end is not None and end > start:
            ev["end"] = end
        if e.get("category") is not None:
            ev["category"] = text(e["category"])[:100]
        sev = normalize_severity(e.get("severity"))
        if sev:
            ev["severity"] = sev
        for k in ("description", "source"):
            if e.get(k) is not None:
                ev[k] = text(e[k])[:4000]
        url = safe_http_url(e.get("url"))
        if url:
            ev["url"] = url
        det = _details(e.get("details"))
        if det:
            ev["details"] = det
        out.append(ev)
        if len(out) > MAX_EVENTS:
            raise VizError(f"too many events (> {MAX_EVENTS})")
    out.sort(key=lambda x: x["start"])
    return out, skipped


def timeline_payload(events, *, categories=None, colors=None) -> dict[str, Any]:
    evs, skipped = normalize_events(events)
    payload: dict[str, Any] = {"events": evs, "skipped": skipped}
    if categories:
        payload["categories"] = [text(c)[:100] for c in categories]
        known = set(payload["categories"])
        for ev in evs:
            if ev.get("category", "Events") not in known:
                payload["categories"].append(ev.get("category", "Events"))
                known.add(ev.get("category", "Events"))
    if colors:
        payload["colors"] = {text(k)[:100]: v for k, v in colors.items() if safe_color(v)}
    return payload


def build_timeline_html(events: Iterable[Mapping[str, Any]], *, title: str = "Timeline",
                        categories: Sequence[str] | None = None, colors: Mapping[str, str] | None = None,
                        theme: str = "auto", inline: bool = True, asset_base: str | None = None) -> str:
    """Interactive timeline: one swim-lane per category, point and range events, zoom (wheel/slider),
    brush range selection (lists selected events), tooltips, details panel, table view, PNG export."""
    payload = timeline_payload(events, categories=categories, colors=colors)
    return render_page(kind="timeline", title=title, payload=payload, libs=["echarts"], theme=theme,
                       inline=inline, asset_base=asset_base)


# ------------------------------------------------------------------------------------ heatmap

def aggregate_records(records: Iterable[Mapping[str, Any]], *, x_field: str, y_field: str,
                      value_field: str | None = None, agg: str = "count",
                      x_labels: Sequence[Any] | None = None, y_labels: Sequence[Any] | None = None
                      ) -> tuple[list[str], list[str], list[list[float | None]]]:
    """Pivot records into (x_labels, y_labels, matrix[y][x]). agg: count | sum | max | mean."""
    if agg not in ("count", "sum", "max", "mean"):
        raise VizError("agg must be count, sum, max or mean")
    cells: dict[tuple[str, str], list[float]] = {}
    xs: list[str] = [text(x) for x in x_labels] if x_labels is not None else []
    ys: list[str] = [text(y) for y in y_labels] if y_labels is not None else []
    fixed_x, fixed_y = x_labels is not None, y_labels is not None
    sx, sy = set(xs), set(ys)
    for r in records:
        if not isinstance(r, Mapping):
            raise VizError("records must be mappings")
        x = r.get(x_field)
        y = r.get(y_field)
        if x is None or y is None:
            continue
        x = normalize_severity(x) if x_field == "severity" else x
        y = normalize_severity(y) if y_field == "severity" else y
        x, y = text(x), text(y)
        if x not in sx:
            if fixed_x:
                continue
            sx.add(x)
            xs.append(x)
        if y not in sy:
            if fixed_y:
                continue
            sy.add(y)
            ys.append(y)
        v = 1.0 if agg == "count" else number(r.get(value_field) if value_field else None)
        if v is None:
            continue
        cells.setdefault((x, y), []).append(v)
    if not fixed_x:
        if set(xs) <= set(SEVERITY_ORDER):
            xs = [s for s in reversed(SEVERITY_ORDER) if s in sx]
        else:
            xs.sort()
    if not fixed_y:
        if set(ys) <= set(SEVERITY_ORDER):
            ys = [s for s in reversed(SEVERITY_ORDER) if s in sy]
        else:
            ys.sort()
    matrix: list[list[float | None]] = []
    for y in ys:
        row: list[float | None] = []
        for x in xs:
            vals = cells.get((x, y))
            if not vals:
                row.append(0.0 if agg == "count" else None)
            elif agg in ("count", "sum"):
                row.append(sum(vals))
            elif agg == "max":
                row.append(max(vals))
            else:
                row.append(sum(vals) / len(vals))
        matrix.append(row)
    return xs, ys, matrix


def heatmap_payload(matrix=None, *, records=None, x_labels=None, y_labels=None, x_field="x", y_field="y",
                    value_field=None, agg="count", value_range=None, scheme="sequential", x_name="", y_name="",
                    value_name="Value") -> dict[str, Any]:
    if scheme not in ("sequential", "severity"):
        raise VizError("scheme must be 'sequential' or 'severity'")
    if records is not None:
        xs, ys, mat = aggregate_records(records, x_field=x_field, y_field=y_field, value_field=value_field, agg=agg,
                                        x_labels=x_labels, y_labels=y_labels)
    elif matrix is not None:
        if x_labels is None or y_labels is None:
            raise VizError("x_labels and y_labels are required with a matrix")
        xs, ys = [text(x)[:200] for x in x_labels], [text(y)[:200] for y in y_labels]
        mat = []
        rows = list(matrix)
        if len(rows) != len(ys):
            raise VizError("matrix must have one row per y label")
        for row in rows:
            row = list(row)
            if len(row) != len(xs):
                raise VizError("each matrix row must have one value per x label")
            mat.append([number(v) for v in row])
    else:
        raise VizError("provide a matrix or records")
    if len(xs) * len(ys) > MAX_CELLS:
        raise VizError(f"heatmap too large (> {MAX_CELLS} cells)")
    payload: dict[str, Any] = {"x_labels": xs, "y_labels": ys, "matrix": mat, "scheme": scheme,
                               "x_name": text(x_name)[:100], "y_name": text(y_name)[:100],
                               "value_name": text(value_name)[:100] or "Value"}
    if value_range is not None:
        lo, hi = value_range
        payload["value_range"] = [number(lo), number(hi)]
    return payload


def build_heatmap_html(matrix: Sequence[Sequence[Any]] | None = None, *, records: Iterable[Mapping[str, Any]] | None = None,
                       x_labels: Sequence[Any] | None = None, y_labels: Sequence[Any] | None = None,
                       x_field: str = "x", y_field: str = "y", value_field: str | None = None, agg: str = "count",
                       value_range: tuple[float | None, float | None] | None = None, scheme: str = "sequential",
                       x_name: str = "", y_name: str = "", value_name: str = "Value",
                       title: str = "Heatmap", theme: str = "auto", inline: bool = True,
                       asset_base: str | None = None) -> str:
    """Heatmap (e.g. assets × severity, CWE × month).

    Either ``matrix[y][x]`` with ``x_labels``/``y_labels``, or ``records`` pivoted on ``x_field``/``y_field``
    (``agg`` = count|sum|max|mean of ``value_field``). ``scheme="severity"`` uses the severity colour ramp.
    """
    payload = heatmap_payload(matrix, records=records, x_labels=x_labels, y_labels=y_labels, x_field=x_field,
                              y_field=y_field, value_field=value_field, agg=agg, value_range=value_range,
                              scheme=scheme, x_name=x_name, y_name=y_name, value_name=value_name)
    return render_page(kind="heatmap", title=title, payload=payload, libs=["echarts"], theme=theme, inline=inline,
                       asset_base=asset_base)


# --------------------------------------------------------------------------- bar / line / pie

def _series(series: Any, n: int) -> list[dict[str, Any]]:
    if isinstance(series, Mapping):  # {"name": [values]}
        series = [{"name": k, "values": v} for k, v in series.items()]
    out = []
    for i, s in enumerate(series or []):
        if not isinstance(s, Mapping):
            s = {"name": f"Series {i + 1}", "values": s}
        vals = [number(v) for v in list(s.get("values") or [])[:n]]
        vals += [None] * (n - len(vals))
        item = {"name": text(s.get("name"), f"Series {i + 1}")[:100], "values": vals}
        if safe_color(s.get("color")):
            item["color"] = s["color"]
        out.append(item)
    return out


def bar_chart(categories: Sequence[Any], series: Any, *, horizontal: bool = False, stacked: bool = False,
              value_name: str = "", colors_by_category: Sequence[str | None] | None = None) -> dict[str, Any]:
    """Bar chart data spec. series: ``[{"name", "values": [...], "color"?}]`` or ``{"name": [values]}``."""
    cats = [text(c)[:200] for c in categories]
    d: dict[str, Any] = {"categories": cats, "series": _series(series, len(cats)), "horizontal": bool(horizontal),
                         "stacked": bool(stacked), "value_name": text(value_name)[:100]}
    if colors_by_category:
        d["colors_by_category"] = [safe_color(c) for c in colors_by_category][:len(cats)]
    return d


def line_chart(x: Sequence[Any], series: Any, *, time_axis: bool | None = None, smooth: bool = False,
               area: bool = False, stacked: bool = False, value_name: str = "") -> dict[str, Any]:
    """Line chart data spec. ``x`` are categories or timestamps (``time_axis`` auto-detected)."""
    xs = list(x)
    if time_axis is None:
        time_axis = bool(xs) and all(isinstance(v, (datetime, date)) for v in xs)
    xv = [to_epoch_ms(v) for v in xs] if time_axis else [text(v)[:200] for v in xs]
    if time_axis and any(v is None for v in xv):
        raise VizError("time_axis requires parseable timestamps")
    return {"x": xv, "series": _series(series, len(xs)), "time_axis": bool(time_axis), "smooth": bool(smooth),
            "area": bool(area), "stacked": bool(stacked), "value_name": text(value_name)[:100]}


def pie_chart(items: Iterable[Any], *, donut: bool = True, max_slices: int = 8) -> dict[str, Any]:
    """Pie/donut spec. items: ``[{"name", "value", "color"?}]`` or ``{"name": value}``.
    Slices beyond ``max_slices`` fold into "Other"."""
    if isinstance(items, Mapping):
        items = [{"name": k, "value": v} for k, v in items.items()]
    rows = []
    for it in items:
        if not isinstance(it, Mapping):
            raise VizError("pie items must be mappings")
        v = number(it.get("value"))
        if v is None or v < 0:
            continue
        row = {"name": text(it.get("name"))[:200], "value": v}
        if safe_color(it.get("color")):
            row["color"] = it["color"]
        rows.append(row)
    if len(rows) > max_slices:
        rows.sort(key=lambda r: r["value"], reverse=True)
        other = sum(r["value"] for r in rows[max_slices - 1:])
        rows = rows[:max_slices - 1] + [{"name": "Other", "value": other, "color": "#8c959f"}]
    return {"items": rows, "donut": bool(donut)}


def severity_counts_chart(counts: Mapping[Any, Any], *, kind: str = "bar") -> dict[str, Any]:
    """Bar or pie spec of finding counts per severity, coloured with the shared severity palette."""
    from ._core import SEVERITY_COLORS
    agg = {s: 0.0 for s in SEVERITY_ORDER}
    for k, v in counts.items():
        s = normalize_severity(k)
        if s:
            agg[s] += number(v, 0.0) or 0.0
    order = list(reversed(SEVERITY_ORDER))
    if kind == "pie":
        return pie_chart([{"name": s.title(), "value": agg[s], "color": SEVERITY_COLORS[s]} for s in order if agg[s]])
    return bar_chart([s.title() for s in order], [{"name": "Findings", "values": [agg[s] for s in order]}],
                     colors_by_category=[SEVERITY_COLORS[s] for s in order])


def _single(kind: str, spec: dict[str, Any], title: str, theme: str, inline: bool, asset_base: str | None) -> str:
    return render_page(kind=kind, title=title, payload={"chart": spec}, libs=["echarts"], theme=theme, inline=inline,
                       asset_base=asset_base)


def build_bar_chart_html(categories, series, *, title="Bar chart", theme="auto", inline=True, asset_base=None,
                         **kwargs) -> str:
    return _single("bar", bar_chart(categories, series, **kwargs), title, theme, inline, asset_base)


def build_line_chart_html(x, series, *, title="Line chart", theme="auto", inline=True, asset_base=None,
                          **kwargs) -> str:
    return _single("line", line_chart(x, series, **kwargs), title, theme, inline, asset_base)


def build_pie_chart_html(items, *, title="Pie chart", theme="auto", inline=True, asset_base=None, **kwargs) -> str:
    return _single("pie", pie_chart(items, **kwargs), title, theme, inline, asset_base)
