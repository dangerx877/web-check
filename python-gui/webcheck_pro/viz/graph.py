"""Network graphs: knowledge graphs, organisation relationships, infrastructure topology."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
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
#: Graphs with more nodes than this are aggregated before rendering (see :func:`aggregate_graph`).  A canvas
#: force layout stays interactive to roughly this size; Maltego and Gephi also collapse beyond a few thousand.
DEFAULT_MAX_RENDER_NODES = 5_000
AGGREGATE_PREFIX = "\u2026agg:"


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


def aggregate_graph(payload: dict[str, Any], max_nodes: int = DEFAULT_MAX_RENDER_NODES, *,
                    examples: int = 25) -> dict[str, Any]:
    """Fold the least-connected nodes of a too-large graph into one summary node per group.

    The ``max_nodes`` best-connected nodes (by degree, ties in input order) stay as they are; every other
    node is replaced by a node ``"<n> more <group>"`` whose ``details`` list the count and the first
    ``examples`` labels.  Edges are re-pointed to the summary nodes, edges inside one summary node are
    dropped and parallel edges between the same pair are merged (``weight`` = number of merged links).
    Returns the payload unchanged when it is small enough; otherwise a new payload with
    ``aggregated = {"hidden_nodes", "summary_nodes", "max_nodes"}``.  Nothing is invented: every summary
    node only counts real input nodes.
    """
    nodes, edges = payload["nodes"], payload["edges"]
    if max_nodes is None or len(nodes) <= max_nodes:
        return payload
    if max_nodes < 1:
        raise VizError("max_nodes must be >= 1")
    groups = {n.get("group", "default") for n in nodes}
    keep_n = max(0, max_nodes - len(groups))
    degree: Counter[str] = Counter()
    for e in edges:
        degree[e["from"]] += 1
        degree[e["to"]] += 1
    order = {n["id"]: i for i, n in enumerate(nodes)}
    ranked = sorted(nodes, key=lambda n: (-degree[n["id"]], order[n["id"]]))
    kept = {n["id"] for n in ranked[:keep_n]}
    ids = set(order)

    def agg_id(group: str) -> str:
        nid = AGGREGATE_PREFIX + group
        while nid in ids:  # never collide with a real node id
            nid += "\u2026"
        return nid

    members: dict[str, list[dict[str, Any]]] = {}
    remap: dict[str, str] = {}
    for n in nodes:
        if n["id"] in kept:
            remap[n["id"]] = n["id"]
            continue
        g = n.get("group", "default")
        members.setdefault(g, []).append(n)
    group_specs = payload.get("groups") or {}
    agg_ids = {g: agg_id(g) for g in members}
    for g, ms in members.items():
        for m in ms:
            remap[m["id"]] = agg_ids[g]

    out_nodes = [n for n in nodes if n["id"] in kept]
    for g, ms in members.items():
        label = (group_specs.get(g) or {}).get("label") or g
        out_nodes.append({
            "id": agg_ids[g], "label": f"{len(ms):,} more {label}", "group": g, "aggregate": True,
            "size": max(16.0, min(60.0, 12.0 + len(ms) ** 0.5)),
            "details": {"Aggregated nodes": len(ms),
                        "Why": f"The graph has {len(nodes):,} nodes; the {keep_n:,} best-connected are shown "
                               "individually and the rest are summarised per type.",
                        "Examples": [m.get("label", m["id"]) for m in ms[:examples]]},
        })

    out_edges: list[dict[str, Any]] = []
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for e in edges:
        a, b = remap[e["from"]], remap[e["to"]]
        if a == e["from"] and b == e["to"]:
            out_edges.append(e)
            continue
        if a == b:
            continue
        key = (a, b)
        m = merged.get(key)
        if m is None:
            m = merged[key] = {"id": f"a{len(merged)}", "from": a, "to": b, "count": 0, "labels": Counter()}
        m["count"] += 1
        if e.get("label"):
            m["labels"][e["label"]] += 1
    for m in merged.values():
        edge: dict[str, Any] = {"id": m["id"], "from": m["from"], "to": m["to"], "dashed": True,
                                "weight": min(8.0, 1.0 + m["count"] ** 0.5),
                                "details": {"Merged links": m["count"]}}
        if m["labels"]:
            top = m["labels"].most_common(3)
            edge["details"]["Relationships"] = [f"{lbl} ({c})" for lbl, c in top]
            edge["label"] = top[0][0] if len(m["labels"]) == 1 else f"{m['count']} links"
        elif m["count"] > 1:
            edge["label"] = f"{m['count']} links"
        out_edges.append(edge)
    out = dict(payload)
    out["nodes"], out["edges"] = out_nodes, out_edges
    out["aggregated"] = {"hidden_nodes": sum(len(ms) for ms in members.values()), "summary_nodes": len(members),
                         "max_nodes": max_nodes}
    return out


def graph_payload(nodes, edges, *, groups=None, layout="force", direction="LR", physics=True, search=True,
                  legend=True, arrows=False, legend_title=None,
                  max_nodes: int | None = DEFAULT_MAX_RENDER_NODES) -> dict[str, Any]:
    if layout not in LAYOUTS:
        raise VizError(f"layout must be one of {LAYOUTS}")
    if direction not in DIRECTIONS:
        raise VizError(f"direction must be one of {DIRECTIONS}")
    payload = normalize_graph(nodes, edges, groups)
    if max_nodes is not None:
        payload = aggregate_graph(payload, int(max_nodes))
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
                     description: str | None = None, max_nodes: int | None = DEFAULT_MAX_RENDER_NODES) -> str:
    """Interactive network graph (vis-network) as a complete HTML document.

    Features: force or hierarchical layout, group colours/shapes, physics toggle, node search (label, id
    and detail values), clickable legend (show/hide groups), cluster-by-type, neighbourhood highlight,
    click-to-show details panel (``details`` dict, ``url``), PNG and SVG export, node/edge data tables
    with CSV export, keyboard navigation (``n``/``p`` step through nodes, Enter opens details).
    Graphs above ``max_nodes`` are summarised with :func:`aggregate_graph` (``None`` disables).
    See :func:`normalize_graph` for the node/edge shapes.
    """
    payload = graph_payload(nodes, edges, groups=groups, layout=layout, direction=direction, physics=physics,
                            search=search, legend=legend, arrows=arrows, legend_title=legend_title,
                            max_nodes=max_nodes)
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
_TOPO_LEVEL = {"domain": 0, "nameserver": 1, "mx": 1, "subdomain": 1, "certificate": 2, "ip": 2, "cdn": 3,
               "asn": 3, "port": 3, "other": 2}


def topology_payload(hosts: Iterable[Mapping[str, Any]], links: Iterable[Mapping[str, Any]], *,
                     layout: str = "hierarchical", physics: bool | None = None,
                     max_nodes: int | None = DEFAULT_MAX_RENDER_NODES) -> dict[str, Any]:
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
                         arrows=True, legend_title="Asset types", max_nodes=max_nodes)


def build_topology_html(hosts: Iterable[Mapping[str, Any]], links: Iterable[Mapping[str, Any]], *,
                        title: str = "Infrastructure topology", layout: str = "hierarchical",
                        physics: bool | None = None, theme: str = "auto", inline: bool = True,
                        asset_base: str | None = None, max_nodes: int | None = DEFAULT_MAX_RENDER_NODES) -> str:
    """Authorised infrastructure topology (domain → subdomains → IPs → ASNs/ports).

    hosts: ``[{"id", "type": domain|subdomain|ip|asn|port|nameserver|mx|certificate|cdn|other,
    "label"?, "url"?, "details"?}]``; links: ``[{"source", "target", "label"?}]``.
    Shapes/colours per type (see :data:`TOPOLOGY_TYPES`); hierarchical left-to-right by default.
    """
    payload = topology_payload(hosts, links, layout=layout, physics=physics, max_nodes=max_nodes)
    return render_page(kind="graph", title=title, payload=payload, libs=["vis-network"], theme=theme,
                       inline=inline, asset_base=asset_base)


# ------------------------------------------------------------------------- inventory -> topology

def _hostname(value: Any) -> str:
    return text(value).strip().rstrip(".").lower()[:253]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _cert_matches(pattern: str, host: str) -> bool:
    """RFC 6125 style: exact match, or ``*.example.com`` matching exactly one extra left-most label."""
    pattern = _hostname(pattern)
    if pattern == host:
        return True
    if pattern.startswith("*.") and "*" not in pattern[2:]:
        head, _, rest = host.partition(".")
        return bool(head) and rest == pattern[2:]
    return False


def topology_from_inventory(domain: str, *, hosts: Mapping[str, Iterable[str]] | None = None,
                            ip_asn: Mapping[str, Any] | None = None,
                            certificates: Iterable[Mapping[str, Any]] = (),
                            nameservers: Iterable[str] = (), mx: Iterable[str] = (),
                            ports: Mapping[str, Iterable[Any]] | None = None,
                            cnames: Mapping[str, str] | None = None
                            ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build ``(hosts, links)`` for :func:`build_topology_html` from discovered infrastructure.

    The infrastructure graph analysts expect (SpiderFoot / Maltego / amass ``viz``):
    domain → subdomains → IPs → ASNs, plus name servers, mail servers, CNAME targets, open ports and the
    TLS certificates that tie hosts together (one certificate shared by several hosts is a strong
    infrastructure link).

    :param hosts: ``{hostname: [ip, ...]}`` resolved records (A/AAAA).
    :param ip_asn: ``{ip: "AS64500 Example Net"}`` or ``{ip: {"asn": 64500, "name": "Example Net",
        "prefix": "192.0.2.0/24", "country": "GB"}}``.
    :param certificates: ``[{"id"|"fingerprint"|"serial", "names": [SAN...], "subject"?, "issuer"?,
        "not_after"?}]``; linked to every host in the graph that one of its names covers (wildcards cover
        exactly one label).
    :param nameservers / mx: host names; :param ports: ``{ip: [443, "22/ssh", ...]}``;
    :param cnames: ``{hostname: target}``.
    Only the facts passed in are drawn; nothing is looked up or guessed.
    """
    root = _hostname(domain)
    if not root:
        raise VizError("domain is required")
    nodes: dict[str, dict[str, Any]] = {}
    links: list[dict[str, Any]] = []
    seen_links: set[tuple[str, str, str]] = set()

    def host_type(name: str) -> str:
        if _is_ip(name):
            return "ip"
        if name == root:
            return "domain"
        return "subdomain" if name.endswith("." + root) else "other"

    def add(nid: str, typ: str, **extra: Any) -> str:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "type": typ, **extra}
        elif extra:
            nodes[nid].setdefault("details", {}).update(extra.get("details", {}))
        return nid

    def link(a: str, b: str, label: str = "") -> None:
        key = (a, b, label)
        if a != b and key not in seen_links:
            seen_links.add(key)
            links.append({"source": a, "target": b, **({"label": label} if label else {})})

    add(root, "domain")
    for h, ips in (hosts or {}).items():
        name = _hostname(h)
        if not name:
            continue
        add(name, host_type(name))
        if name != root and host_type(name) == "subdomain":
            link(root, name)
        for ip in ips or ():
            ip_s = text(ip).strip()
            if not _is_ip(ip_s):
                continue
            add(ip_s, "ip")
            link(name, ip_s, "AAAA" if ":" in ip_s else "A")
    for h, target in (cnames or {}).items():
        a, b = _hostname(h), _hostname(target)
        if not a or not b:
            continue
        add(a, host_type(a))
        if host_type(a) == "subdomain":
            link(root, a)
        add(b, host_type(b) if host_type(b) != "other" else "cdn")
        link(a, b, "CNAME")
    for ns in nameservers:
        n = _hostname(ns)
        if n:
            add(n, "nameserver")
            link(root, n, "NS")
    for m in mx:
        n = _hostname(m)
        if n:
            add(n, "mx")
            link(root, n, "MX")
    for ip, info in (ip_asn or {}).items():
        ip_s = text(ip).strip()
        if ip_s not in nodes or not info:
            continue
        if isinstance(info, Mapping):
            asn = text(info.get("asn")).upper().removeprefix("AS")
            if not asn:
                continue
            label = f"AS{asn}" + (f" {text(info.get('name'))[:80]}" if info.get("name") else "")
            det = {k: clean_value(info[k]) for k in ("prefix", "country", "registry") if info.get(k)}
        else:
            label = text(info)[:120]
            asn = label.split()[0].upper().removeprefix("AS")
            det = {}
        aid = add(f"AS{asn}", "asn", label=label, **({"details": det} if det else {}))
        link(ip_s, aid)
    for ip, plist in (ports or {}).items():
        ip_s = text(ip).strip()
        if ip_s not in nodes:
            continue
        for p in plist or ():
            ps = text(p)[:40]
            if ps:
                link(ip_s, add(f"{ip_s}:{ps}", "port", label=ps))
    targets = [n for n in nodes if nodes[n]["type"] in ("domain", "subdomain", "other", "cdn", "mx",
                                                          "nameserver")]
    for i, cert in enumerate(certificates):
        if not isinstance(cert, Mapping):
            raise VizError("certificates must be mappings")
        names = [_hostname(n) for n in (cert.get("names") or []) if _hostname(n)]
        cid = text(cert.get("id") or cert.get("fingerprint") or cert.get("serial")) or f"certificate-{i + 1}"
        covered = [t for t in targets if any(_cert_matches(p, t) for p in names)]
        if not covered:
            continue
        det = {k: clean_value(cert[k]) for k in ("subject", "issuer", "not_before", "not_after", "serial")
               if cert.get(k)}
        det["Names"] = names[:100]
        label = text(cert.get("subject") or (names[0] if names else cid))[:80]
        nid = add("cert:" + cid, "certificate", label="Cert: " + label,
                  details=det)
        for t in covered:
            link(t, nid, "TLS")
    return list(nodes.values()), links
