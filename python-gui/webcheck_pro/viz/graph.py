"""Network graphs: knowledge graphs, organisation relationships, infrastructure topology."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from ._core import VizError, clean_value, number, render_page, safe_http_url, text

LAYOUTS = ("force", "hierarchical")
DIRECTIONS = ("LR", "RL", "UD", "DU")
SHAPES = ("dot", "ellipse", "box", "diamond", "square", "triangle", "triangleDown", "hexagon", "star", "circle",
          "database", "text")
_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
MAX_NODES = 20_000
MAX_EDGES = 60_000


def safe_color(value: Any) -> str | None:
    """Return *value* if it is a ``#rgb``/``#rrggbb``/``#rrggbbaa`` colour, else ``None``."""
    return value if isinstance(value, str) and _COLOR_RE.match(value) else None


def _details(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return clean_value(value)
    return {}


def normalize_graph(nodes: Iterable[Mapping[str, Any]], edges: Iterable[Mapping[str, Any]],
                    groups: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate/normalise graph input into the renderer's payload shape.

    Node: ``{"id", "label"?, "group"?, "color"?, "shape"?, "size"?, "value"?, "level"?, "url"?, "details"?}``
    Edge: ``{"source"|"from", "target"|"to", "label"?, "weight"?, "dashed"?, "arrows"?, "color"?, "details"?}``
    Groups: ``{group: {"label"?, "color"?, "shape"?, "size"?}}`` or ``{group: "#color"}``.
    Edges whose endpoints are unknown are dropped (counted in ``dropped_edges``); duplicate node ids merge.
    """
    out_nodes: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    for n in nodes:
        if not isinstance(n, Mapping):
            raise VizError("nodes must be mappings")
        nid = text(n.get("id"))
        if not nid:
            raise VizError("every node needs an 'id'")
        node: dict[str, Any] = {"id": nid, "label": text(n.get("label"), nid)[:300] or nid}
        if n.get("group") is not None:
            node["group"] = text(n["group"])[:100]
        if safe_color(n.get("color")):
            node["color"] = n["color"]
        if n.get("shape") in SHAPES:
            node["shape"] = n["shape"]
        for key in ("size", "value"):
            v = number(n.get(key))
            if v is not None:
                node[key] = max(1.0, min(200.0, v)) if key == "size" else v
        lvl = number(n.get("level"))
        if lvl is not None:
            node["level"] = int(lvl)
        url = safe_http_url(n.get("url"))
        if url:
            node["url"] = url
        det = _details(n.get("details"))
        if det:
            node["details"] = det
        if nid in index:
            prev = out_nodes[index[nid]]
            prev.setdefault("details", {}).update(node.pop("details", {}))
            prev.update({k: v for k, v in node.items() if k not in prev})
        else:
            index[nid] = len(out_nodes)
            out_nodes.append(node)
        if len(out_nodes) > MAX_NODES:
            raise VizError(f"too many nodes (> {MAX_NODES})")

    out_edges: list[dict[str, Any]] = []
    dropped = 0
    for i, e in enumerate(edges):
        if not isinstance(e, Mapping):
            raise VizError("edges must be mappings")
        src = text(e.get("source", e.get("from")))
        dst = text(e.get("target", e.get("to")))
        if src not in index or dst not in index:
            dropped += 1
            continue
        edge: dict[str, Any] = {"id": f"e{i}", "from": src, "to": dst}
        if e.get("label") is not None:
            edge["label"] = text(e["label"])[:200]
        w = number(e.get("weight"))
        if w is not None:
            edge["weight"] = w
        if e.get("dashed"):
            edge["dashed"] = True
        if e.get("arrows") is not None:
            edge["arrows"] = bool(e["arrows"])
        if safe_color(e.get("color")):
            edge["color"] = e["color"]
        det = _details(e.get("details"))
        if det:
            edge["details"] = det
        out_edges.append(edge)
        if len(out_edges) > MAX_EDGES:
            raise VizError(f"too many edges (> {MAX_EDGES})")

    out_groups: dict[str, dict[str, Any]] = {}
    for name, spec in (groups or {}).items():
        g: dict[str, Any] = {}
        if isinstance(spec, str):
            spec = {"color": spec}
        if isinstance(spec, Mapping):
            if spec.get("label") is not None:
                g["label"] = text(spec["label"])[:100]
            if safe_color(spec.get("color")):
                g["color"] = spec["color"]
            if spec.get("shape") in SHAPES:
                g["shape"] = spec["shape"]
            sz = number(spec.get("size"))
            if sz is not None:
                g["size"] = max(1.0, min(200.0, sz))
        out_groups[text(name)[:100]] = g
    return {"nodes": out_nodes, "edges": out_edges, "groups": out_groups, "dropped_edges": dropped}


def graph_payload(nodes, edges, *, groups=None, layout="force", direction="LR", physics=True, search=True,
                  legend=True, arrows=False, legend_title=None) -> dict[str, Any]:
    if layout not in LAYOUTS:
        raise VizError(f"layout must be one of {LAYOUTS}")
    if direction not in DIRECTIONS:
        raise VizError(f"direction must be one of {DIRECTIONS}")
    payload = normalize_graph(nodes, edges, groups)
    payload["options"] = {"layout": layout, "direction": direction, "physics": bool(physics), "search": bool(search),
                          "legend": bool(legend), "arrows": bool(arrows)}
    if legend_title:
        payload["options"]["legendTitle"] = text(legend_title)[:100]
    return payload


def build_graph_html(nodes: Iterable[Mapping[str, Any]], edges: Iterable[Mapping[str, Any]], *,
                     title: str = "Relationship graph", layout: str = "force", direction: str = "LR",
                     groups: Mapping[str, Any] | None = None, physics: bool = True, search: bool = True,
                     legend: bool = True, arrows: bool = False, legend_title: str | None = None,
                     theme: str = "auto", inline: bool = True, asset_base: str | None = None,
                     description: str | None = None) -> str:
    """Interactive network graph (vis-network) as a complete HTML document.

    Features: force or hierarchical layout, group colours/shapes, physics toggle, node search, clickable
    legend (show/hide groups), click-to-show details panel (``details`` dict, ``url``), PNG export,
    keyboard navigation.  See :func:`normalize_graph` for the node/edge shapes.
    """
    payload = graph_payload(nodes, edges, groups=groups, layout=layout, direction=direction, physics=physics,
                            search=search, legend=legend, arrows=arrows, legend_title=legend_title)
    return render_page(kind="graph", title=title, payload=payload, libs=["vis-network"], theme=theme,
                       inline=inline, asset_base=asset_base, description=description)


# ----------------------------------------------------------------------------------- topology

#: Node types for infrastructure topology: label, shape, colour (colour-blind-safe palette order).
TOPOLOGY_TYPES: dict[str, dict[str, Any]] = {
    "domain": {"label": "Domain", "shape": "diamond", "color": "#257de0", "size": 22},
    "subdomain": {"label": "Subdomain / host", "shape": "dot", "color": "#00b894", "size": 14},
    "ip": {"label": "IP address", "shape": "square", "color": "#f47230", "size": 12},
    "asn": {"label": "ASN / network", "shape": "hexagon", "color": "#6a4ce2", "size": 18},
    "port": {"label": "Open port / service", "shape": "triangle", "color": "#f2a600", "size": 10},
    "nameserver": {"label": "Name server", "shape": "box", "color": "#ee7fac", "size": 12},
    "mx": {"label": "Mail server", "shape": "box", "color": "#008a17", "size": 12},
    "certificate": {"label": "Certificate", "shape": "star", "color": "#ec4647", "size": 13},
    "cdn": {"label": "CDN / provider", "shape": "database", "color": "#8c959f", "size": 14},
    "other": {"label": "Other", "shape": "dot", "color": "#8c959f", "size": 10},
}
_TOPO_LEVEL = {"domain": 0, "nameserver": 1, "mx": 1, "subdomain": 1, "certificate": 1, "ip": 2, "cdn": 3,
               "asn": 3, "port": 3, "other": 2}


def topology_payload(hosts: Iterable[Mapping[str, Any]], links: Iterable[Mapping[str, Any]], *,
                     layout: str = "hierarchical", physics: bool | None = None) -> dict[str, Any]:
    nodes = []
    used: set[str] = set()
    for h in hosts:
        if not isinstance(h, Mapping):
            raise VizError("hosts must be mappings")
        t = text(h.get("type"), "other").lower()
        if t not in TOPOLOGY_TYPES:
            t = "other"
        used.add(t)
        node = dict(h)
        node["group"] = t
        node.setdefault("label", h.get("id"))
        if layout == "hierarchical" and "level" not in node:
            node["level"] = _TOPO_LEVEL[t]
        nodes.append(node)
    groups = {t: spec for t, spec in TOPOLOGY_TYPES.items() if t in used}
    phys = (layout != "hierarchical") if physics is None else physics
    return graph_payload(nodes, links, groups=groups, layout=layout, direction="LR", physics=phys,
                         arrows=True, legend_title="Asset types")


def build_topology_html(hosts: Iterable[Mapping[str, Any]], links: Iterable[Mapping[str, Any]], *,
                        title: str = "Infrastructure topology", layout: str = "hierarchical",
                        physics: bool | None = None, theme: str = "auto", inline: bool = True,
                        asset_base: str | None = None) -> str:
    """Authorised infrastructure topology (domain → subdomains → IPs → ASNs/ports).

    hosts: ``[{"id", "type": domain|subdomain|ip|asn|port|nameserver|mx|certificate|cdn|other,
    "label"?, "url"?, "details"?}]``; links: ``[{"source", "target", "label"?}]``.
    Shapes/colours per type (see :data:`TOPOLOGY_TYPES`); hierarchical left-to-right by default.
    """
    payload = topology_payload(hosts, links, layout=layout, physics=physics)
    return render_page(kind="graph", title=title, payload=payload, libs=["vis-network"], theme=theme,
                       inline=inline, asset_base=asset_base)
