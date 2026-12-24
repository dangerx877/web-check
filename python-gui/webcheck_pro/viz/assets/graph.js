/* Graph renderer (vis-network): knowledge graphs, relationships, infrastructure topology.
 *
 * Analyst features modelled on Maltego / SpiderFoot graph views: type legend with show/hide, cluster by type,
 * neighbourhood highlight, search over labels, ids and detail values, node and edge data tables (CSV),
 * keyboard stepping through nodes, PNG and SVG export.  Large graphs (>600 nodes) switch to Barnes-Hut
 * physics with straight edges and freeze after stabilisation; above 5,000 nodes the Python side has already
 * summarised the least-connected nodes (graph.aggregate_graph). */
(function (global) {
  "use strict";
  var W = global.WCViz;
  var BIG = 600, HIGHLIGHT_MAX = 3000;

  function groupList(payload) {
    var seen = {}, out = [];
    Object.keys(payload.groups || {}).forEach(function (g) { if (!seen[g]) { seen[g] = 1; out.push(g); } });
    (payload.nodes || []).forEach(function (n) {
      var g = n.group || "default";
      if (!seen[g]) { seen[g] = 1; out.push(g); }
    });
    return out;
  }

  function nodeTooltip(n) {
    var rows = [];
    if (n.group) { rows.push((n.groupLabel || n.group)); }
    Object.keys(n.details || {}).slice(0, 5).forEach(function (k) {
      var v = n.details[k];
      if (v == null || typeof v === "object") { return; }
      rows.push(k + ": " + W.fmt(v).slice(0, 120));
    });
    return W.tooltipNode(n.label, rows);
  }

  function searchText(n) {
    var parts = [n.label, n.id];
    Object.keys(n.details || {}).forEach(function (k) {
      var v = n.details[k];
      if (v != null && typeof v !== "object") { parts.push(String(v)); }
      else if (Array.isArray(v)) { v.slice(0, 50).forEach(function (x) { if (x != null && typeof x !== "object") { parts.push(String(x)); } }); }
    });
    return parts.join("\n").toLowerCase();
  }

  /** Render a graph into `container`. Returns {network, nodes, edges, setGroupVisible, search, fit, ...}.
   * opts.standalone: the graph owns the page (status line, keyboard hints); false inside dashboards. */
  W.renderGraph = function (container, payload, opts) {
    opts = opts || {};
    var o = payload.options || {};
    if (typeof global.vis === "undefined") { W.empty(container, "Graph library unavailable."); return null; }
    if (!payload.nodes || !payload.nodes.length) { W.empty(container, "No nodes to display."); return null; }
    var standalone = !!opts.standalone;
    var say = function (msg) { if (standalone) { W.status(msg); } };
    var groups = groupList(payload);
    var explicit = {};
    groups.forEach(function (g) { var spec = (payload.groups || {})[g]; if (spec && spec.color) { explicit[g] = spec.color; } });
    var colors = W.categoryColors(groups, explicit);
    var text = W.css("--text"), surface = W.css("--surface"), muted = W.css("--muted"), border = W.css("--border");
    var big = payload.nodes.length > BIG;
    var motion = W.motion !== false;

    var nodeById = {}, degree = {};
    (payload.edges || []).forEach(function (e) { degree[e.from] = (degree[e.from] || 0) + 1; degree[e.to] = (degree[e.to] || 0) + 1; });
    var visNodes = payload.nodes.map(function (n) {
      nodeById[n.id] = n;
      var g = n.group || "default", spec = (payload.groups || {})[g] || {};
      var col = n.color || colors[g];
      n.groupLabel = spec.label || g;
      // Ring in a text-tinted step of the fill: keeps the mark's edge visible (WCAG 1.4.11) for the light
      // palette slots that sit below 3:1 on white.
      var ring = W.mixColor(col, text, 0.35);
      var fill = n.aggregate ? W.mixColor(col, surface, 0.55) : col;
      var node = {
        id: n.id, label: String(n.label).length > 48 ? String(n.label).slice(0, 47) + "\u2026" : n.label, group: undefined,
        shape: n.shape || spec.shape || "dot",
        size: n.size || spec.size || 14,
        color: {background: fill, border: ring, highlight: {background: fill, border: text}, hover: {background: fill, border: text}},
        borderWidth: n.aggregate ? 2.5 : 1.5, borderWidthSelected: 3,
        font: {color: text, size: 13, strokeWidth: 3, strokeColor: surface, face: "system-ui, Segoe UI, sans-serif"},
        title: nodeTooltip(n), _group: g, _search: searchText(n)
      };
      if (n.aggregate) { node.shapeProperties = {borderDashes: [5, 3]}; }
      if (n.value != null) { node.value = n.value; }
      if (n.level != null) { node.level = n.level; }
      return node;
    });
    var visEdges = (payload.edges || []).filter(function (e) { return nodeById[e.from] && nodeById[e.to]; }).map(function (e, i) {
      var edge = {
        id: e.id || ("e" + i), from: e.from, to: e.to, label: e.label || undefined,
        width: e.weight ? Math.max(1, Math.min(8, e.weight)) : 1.5,
        dashes: !!e.dashed,
        arrows: (e.arrows != null ? e.arrows : o.arrows) ? {to: {enabled: true, scaleFactor: 0.6}} : undefined,
        color: {color: e.color || border, highlight: W.css("--accent"), hover: W.css("--accent"), opacity: 0.9},
        font: {color: muted, size: 11, strokeWidth: 3, strokeColor: surface, align: "middle"}
      };
      var rows = [];
      if (e.label) { rows.push(e.label); }
      Object.keys(e.details || {}).slice(0, 4).forEach(function (k) {
        var v = e.details[k]; if (v != null && typeof v !== "object") { rows.push(k + ": " + W.fmt(v).slice(0, 120)); }
      });
      var fromN = nodeById[e.from], toN = nodeById[e.to];
      edge.title = W.tooltipNode(fromN.label + " \u2192 " + toN.label, rows);
      edge._raw = e;
      return edge;
    });
    var nodes = new vis.DataSet(visNodes), edges = new vis.DataSet(visEdges);
    var canvasHost = W.el("div", {class: "wc-canvas", tabindex: "0", role: "application",
      "aria-roledescription": "network graph",
      "aria-label": "Interactive graph with " + visNodes.length + " nodes and " + visEdges.length + " edges. " +
        "Arrow keys pan, plus and minus zoom, N and P step through nodes, Enter shows details" +
        (standalone ? ", or use the Table button for an accessible list." : ".")});
    container.appendChild(canvasHost);

    var hierarchical = o.layout === "hierarchical";
    var physicsOn = o.physics !== false;
    var options = {
      autoResize: true,
      layout: hierarchical ? {hierarchical: {enabled: true, direction: o.direction || "LR", sortMethod: "directed",
        levelSeparation: o.levelSeparation || 190, nodeSpacing: o.nodeSpacing || 90, shakeTowards: "roots"}} :
        {improvedLayout: !big, randomSeed: 7},
      physics: {
        enabled: physicsOn,
        // forceAtlas2Based gives the clearest clusters for small graphs; Barnes-Hut (O(n log n)) scales.
        solver: hierarchical ? "hierarchicalRepulsion" : (big ? "barnesHut" : "forceAtlas2Based"),
        forceAtlas2Based: {gravitationalConstant: -60, centralGravity: 0.01, springLength: 120, springConstant: 0.06, avoidOverlap: 0.4},
        barnesHut: {gravitationalConstant: -9000, centralGravity: 0.25, springLength: 130, springConstant: 0.03, damping: 0.3, avoidOverlap: 0.05},
        hierarchicalRepulsion: {nodeDistance: 130, avoidOverlap: 0.6},
        stabilization: {enabled: true, iterations: big ? (visNodes.length > 2500 ? 150 : 300) : 600, updateInterval: 25, fit: true},
        adaptiveTimestep: true, timestep: big ? 0.6 : 0.5
      },
      interaction: {hover: !big, tooltipDelay: 150, navigationButtons: false, keyboard: {enabled: true, bindToWindow: false},
        multiselect: true, hideEdgesOnDrag: big, hideEdgesOnZoom: visNodes.length > 2500},
      edges: {smooth: big ? false : hierarchical ? {type: "cubicBezier", forceDirection: o.direction === "UD" || o.direction === "DU" ? "vertical" : "horizontal", roundness: 0.5} : {type: "continuous"}},
      nodes: {scaling: {min: 10, max: 40, label: {drawThreshold: big ? 7 : 5}}}
    };
    var network = new vis.Network(canvasHost, {nodes: nodes, edges: edges}, options);
    var summary = visNodes.length + " nodes \u00b7 " + visEdges.length + " edges";
    if (payload.aggregated) {
      summary += " \u00b7 " + W.fmt(payload.aggregated.hidden_nodes) + " less-connected nodes summarised in " +
        payload.aggregated.summary_nodes + " dashed group node" + (payload.aggregated.summary_nodes === 1 ? "" : "s");
    }
    if (payload.dropped_edges) { summary += " \u00b7 " + payload.dropped_edges + " edges with unknown endpoints skipped"; }
    var inst;
    say(physicsOn ? "Laying out " + summary + "\u2026" : summary);
    network.on("stabilizationProgress", function (p) {
      if (p.total) { say("Laying out\u2026 " + Math.round(100 * p.iterations / p.total) + "%"); }
    });
    network.once("stabilizationIterationsDone", function () {
      if ((o.freezeAfterLayout || big) && inst) { inst.setPhysics(false); }
      say(summary);
    });
    var hidden = {};
    function setGroupVisible(g, visible) {
      hidden[g] = !visible;
      nodes.update(visNodes.filter(function (n) { return n._group === g; }).map(function (n) { return {id: n.id, hidden: !visible}; }));
    }

    // ---- details
    function showNode(id) {
      if (network.isCluster(id)) {
        var members = network.getNodesInCluster(id);
        W.showDetails(((nodeById[members[0]] || {}).groupLabel || "Node") + " cluster", {
          Nodes: members.length, Members: members.slice(0, 200).map(function (m) { return nodeById[m] ? nodeById[m].label : m; }),
          Hint: "Double-click the cluster to expand it."});
        return;
      }
      var n = nodeById[id]; if (!n) { return; }
      var f = {};
      if (n.groupLabel) { f.Type = n.groupLabel; }
      var url = W.safeUrl(n.url); if (url) { f.URL = url; }
      Object.keys(n.details || {}).forEach(function (k) { f[k] = n.details[k]; });
      var nb = network.getConnectedNodes(id).map(function (x) { return nodeById[x] ? nodeById[x].label : x; });
      if (nb.length) { f["Connected (" + nb.length + ")"] = nb.slice(0, 100); }
      W.showDetails(n.label, f);
    }

    // ---- neighbourhood highlight (Maltego-style "select neighbours"): dim everything else
    var highlighted = null;
    function highlight(id) {
      if (visNodes.length > HIGHLIGHT_MAX || network.isCluster(id) || !nodeById[id]) { return; }
      var keep = {}; keep[id] = 1;
      network.getConnectedNodes(id).forEach(function (x) { keep[x] = 1; });
      var faded = W.mixColor(border, surface, 0.4);
      nodes.update(visNodes.map(function (n) {
        return keep[n.id] ? {id: n.id, color: n.color, font: n.font} :
          {id: n.id, color: {background: faded, border: faded}, font: {color: faded, strokeWidth: 0}};
      }));
      edges.update(visEdges.map(function (e) {
        var on = e.from === id || e.to === id;
        return {id: e.id, color: {color: e.color.color, highlight: e.color.highlight, hover: e.color.hover, opacity: on ? 1 : 0.12},
          font: on ? e.font : {color: "rgba(0,0,0,0)", strokeWidth: 0}};
      }));
      highlighted = id;
    }
    function unhighlight() {
      if (highlighted == null) { return; }
      nodes.update(visNodes.map(function (n) { return {id: n.id, color: n.color, font: n.font}; }));
      edges.update(visEdges.map(function (e) { return {id: e.id, color: e.color, font: e.font}; }));
      highlighted = null;
    }

    network.on("click", function (p) {
      if (opts.onClick === false) { return; }
      if (p.nodes && p.nodes.length) { showNode(p.nodes[0]); highlight(p.nodes[0]); }
      else if (p.edges && p.edges.length) {
        unhighlight();
        var e = edges.get(p.edges[0]); if (!e) { return; }
        var f = {From: nodeById[e.from].label, To: nodeById[e.to].label};
        if (e._raw.label) { f.Relationship = e._raw.label; }
        Object.keys(e._raw.details || {}).forEach(function (k) { f[k] = e._raw.details[k]; });
        W.showDetails(e._raw.label || "Relationship", f);
      } else { unhighlight(); }
    });
    network.on("doubleClick", function (p) {
      if (p.nodes && p.nodes.length && network.isCluster(p.nodes[0])) { network.openCluster(p.nodes[0]); }
    });

    // ---- search over label, id and detail values
    function search(q) {
      q = (q || "").trim().toLowerCase();
      if (!q) { network.unselectAll(); unhighlight(); return 0; }
      // Label matches win; ids and detail values are searched only when no label matches.
      var hits = visNodes.filter(function (n) { return !hidden[n._group] && String(nodeById[n.id].label).toLowerCase().indexOf(q) >= 0; });
      if (!hits.length) { hits = visNodes.filter(function (n) { return !hidden[n._group] && n._search.indexOf(q) >= 0; }); }
      var top = {};  // when clustered, select the visible cluster that contains each hit
      hits.forEach(function (n) { var path = network.findNode(n.id); top[path.length ? path[0] : n.id] = 1; });
      network.selectNodes(Object.keys(top));
      var anim = motion ? {duration: 400} : false;
      var shown = Object.keys(top);
      if (hits.length === 1) { network.focus(shown[0], {scale: 1.3, animation: anim}); showNode(hits[0].id); }
      else if (hits.length) { network.fit({nodes: shown, animation: anim}); }
      return hits.length;
    }

    // ---- keyboard: step through visible nodes (vis-network itself only pans/zooms)
    var cursor = -1;
    function visibleOrder() {
      return visNodes.filter(function (n) { return !hidden[n._group]; })
        .sort(function (a, b) { return (degree[b.id] || 0) - (degree[a.id] || 0) || String(a.label).localeCompare(String(b.label)); });
    }
    function step(delta) {
      var order = visibleOrder(); if (!order.length) { return; }
      cursor = (cursor + delta + order.length) % order.length;
      var n = order[cursor];
      var target = network.findNode(n.id); var shown = target.length ? target[0] : n.id;  // a cluster when folded
      network.selectNodes([shown]);
      network.focus(shown, {scale: Math.max(network.getScale(), 0.9), animation: motion ? {duration: 250} : false});
      var raw = nodeById[n.id];
      W.status("Node " + (cursor + 1) + " of " + order.length + ": " + raw.label + " (" + raw.groupLabel + ", " +
        (degree[n.id] || 0) + " connection" + ((degree[n.id] || 0) === 1 ? "" : "s") + ")");
    }
    canvasHost.addEventListener("keydown", function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey) { return; }
      var k = e.key;
      if (k === "n" || k === "N" || k === "]") { e.preventDefault(); step(1); }
      else if (k === "p" || k === "P" || k === "[") { e.preventDefault(); step(-1); }
      else if (k === "Enter" || k === " ") {
        var sel = network.getSelectedNodes();
        if (sel.length) { e.preventDefault(); showNode(sel[0]); highlight(sel[0]); }
      } else if (k === "0") { e.preventDefault(); network.fit({animation: motion ? {duration: 300} : false}); }
    });

    // ---- cluster by type
    var clustered = false;
    function clusterByType(on) {
      clustered = !!on;
      if (on) {
        unhighlight();
        groups.forEach(function (g) {
          var count = visNodes.filter(function (n) { return n._group === g && !hidden[g]; }).length;
          if (count < 2) { return; }
          var spec = (payload.groups || {})[g] || {}, col = colors[g];
          network.cluster({
            joinCondition: function (n) { return n._group === g && !hidden[g]; },
            clusterNodeProperties: {id: "cluster:" + g, label: (spec.label || g) + " (" + count + ")", _group: g,
              shape: spec.shape || "dot", size: Math.min(60, 18 + Math.sqrt(count) * 2.5), borderWidth: 3,
              color: {background: col, border: W.mixColor(col, text, 0.35)},
              font: {color: text, size: 14, strokeWidth: 3, strokeColor: surface, face: "system-ui, Segoe UI, sans-serif"},
              title: W.tooltipNode((spec.label || g) + " (" + count + ")", ["Double-click to expand"])},
            clusterEdgeProperties: {dashes: true}
          });
        });
      } else {
        groups.forEach(function (g) { var id = "cluster:" + g; if (network.isCluster(id)) { network.openCluster(id); } });
      }
      network.fit({animation: motion ? {duration: 300} : false});
    }

    // ---- data tables (text alternative)
    function dataTables() {
      var wrap = W.el("div", {class: "wc-table-wrap"});
      var nodeCols = ["Label", "Type", "Connections", "URL"];
      var nodeRows = payload.nodes.map(function (n) { return [n.label, n.groupLabel, degree[n.id] || 0, n.url || ""]; });
      var edgeCols = ["From", "To", "Relationship"];
      var edgeRows = visEdges.map(function (e) { return [nodeById[e.from].label, nodeById[e.to].label, e._raw.label || ""]; });
      wrap.appendChild(W.el("div", {class: "wc-table-tools"}, [
        W.button("Nodes CSV", function () { W.downloadText(W.toCsv(nodeCols, nodeRows), "text/csv;charset=utf-8", W.fileName("nodes.csv")); }),
        W.button("Edges CSV", function () { W.downloadText(W.toCsv(edgeCols, edgeRows), "text/csv;charset=utf-8", W.fileName("edges.csv")); })]));
      wrap.appendChild(W.tableEl(nodeCols, nodeRows, {caption: "Nodes (" + nodeRows.length + ")", visibleCaption: true, limit: 2000}));
      wrap.appendChild(W.tableEl(edgeCols, edgeRows, {caption: "Edges (" + edgeRows.length + ")", visibleCaption: true, limit: 2000}));
      return wrap;
    }

    // ---- SVG export (vector, built from the current layout; vis-network itself only draws to canvas)
    function toSvg() {
      var body = network.body, pos = network.getPositions(), esc = W.escapeHtml;
      var ids = body.nodeIndices.filter(function (id) { return pos[id] && !(body.nodes[id].options.hidden); });
      if (!ids.length) { return null; }
      var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      ids.forEach(function (id) {
        var p = pos[id], r = (body.nodes[id].options.size || 14) + 4;
        minX = Math.min(minX, p.x - r - 120); maxX = Math.max(maxX, p.x + r + 120);
        minY = Math.min(minY, p.y - r); maxY = Math.max(maxY, p.y + r + 22);
      });
      var w = Math.ceil(maxX - minX + 40), h = Math.ceil(maxY - minY + 40), ox = 20 - minX, oy = 20 - minY;
      var out = ['<svg xmlns="http://www.w3.org/2000/svg" width="' + w + '" height="' + h + '" viewBox="0 0 ' + w + ' ' + h +
        '" font-family="system-ui, Segoe UI, sans-serif" role="img"><title>' + esc(W.data && W.data.title || "Graph") + '</title>',
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">' +
        '<path d="M0,0L10,5L0,10z" fill="' + esc(border) + '"/></marker></defs>',
        '<rect width="100%" height="100%" fill="' + esc(surface) + '"/>'];
      body.edgeIndices.forEach(function (id) {
        var e = body.edges[id]; if (!e || e.options.hidden || !pos[e.fromId] || !pos[e.toId]) { return; }
        if (ids.indexOf(e.fromId) < 0 || ids.indexOf(e.toId) < 0) { return; }
        var a = pos[e.fromId], b = pos[e.toId], col = (e.options.color && e.options.color.color) || border;
        var arrow = e.options.arrows && e.options.arrows.to && e.options.arrows.to.enabled;
        var rb = (body.nodes[e.toId].options.size || 14) + 2, dx = b.x - a.x, dy = b.y - a.y, len = Math.sqrt(dx * dx + dy * dy) || 1;
        var bx = arrow ? b.x - dx / len * rb : b.x, by = arrow ? b.y - dy / len * rb : b.y;
        out.push('<line x1="' + (a.x + ox).toFixed(1) + '" y1="' + (a.y + oy).toFixed(1) + '" x2="' + (bx + ox).toFixed(1) + '" y2="' + (by + oy).toFixed(1) +
          '" stroke="' + esc(col) + '" stroke-width="' + (e.options.width || 1.5) + '"' + (e.options.dashes ? ' stroke-dasharray="5 4"' : '') +
          (arrow ? ' marker-end="url(#arrow)"' : '') + '/>');
        if (e.options.label) {
          out.push('<text x="' + ((a.x + b.x) / 2 + ox).toFixed(1) + '" y="' + ((a.y + b.y) / 2 + oy - 3).toFixed(1) +
            '" font-size="10" text-anchor="middle" fill="' + esc(muted) + '">' + esc(e.options.label) + '</text>');
        }
      });
      ids.forEach(function (id) {
        var n = body.nodes[id], op = n.options, p = pos[id], x = p.x + ox, y = p.y + oy, r = op.size || 14;
        var fill = (op.color && op.color.background) || colors.default || "#888", stroke = (op.color && op.color.border) || fill;
        var st = ' fill="' + esc(fill) + '" stroke="' + esc(stroke) + '" stroke-width="' + (op.borderWidth || 1.5) + '"';
        var shape = op.shape, shapeSvg;
        function poly(pts) { return '<polygon points="' + pts.map(function (q) { return (x + q[0] * r).toFixed(1) + "," + (y + q[1] * r).toFixed(1); }).join(" ") + '"' + st + '/>'; }
        if (shape === "square" || shape === "box" || shape === "database") { shapeSvg = '<rect x="' + (x - r) + '" y="' + (y - r * 0.75) + '" width="' + 2 * r + '" height="' + 1.5 * r + '" rx="3"' + st + '/>'; }
        else if (shape === "diamond") { shapeSvg = poly([[0, -1.2], [1.2, 0], [0, 1.2], [-1.2, 0]]); }
        else if (shape === "triangle") { shapeSvg = poly([[0, -1.1], [1, 0.8], [-1, 0.8]]); }
        else if (shape === "triangleDown") { shapeSvg = poly([[0, 1.1], [1, -0.8], [-1, -0.8]]); }
        else if (shape === "hexagon") { shapeSvg = poly([[1, 0], [0.5, 0.87], [-0.5, 0.87], [-1, 0], [-0.5, -0.87], [0.5, -0.87]]); }
        else if (shape === "star") {
          var pts = []; for (var i = 0; i < 10; i++) { var ang = Math.PI / 5 * i - Math.PI / 2, rr = i % 2 ? 0.5 : 1.15; pts.push([Math.cos(ang) * rr, Math.sin(ang) * rr]); }
          shapeSvg = poly(pts);
        } else { shapeSvg = '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + r + '"' + st + '/>'; }
        var raw = nodeById[id], label = op.label != null ? String(op.label) : "";
        out.push('<g><title>' + esc(raw ? raw.label : label) + '</title>' + shapeSvg +
          '<text x="' + x.toFixed(1) + '" y="' + (y + r + 14).toFixed(1) + '" font-size="12" text-anchor="middle" fill="' + esc(text) +
          '" stroke="' + esc(surface) + '" stroke-width="3" paint-order="stroke">' + esc(label) + '</text></g>');
      });
      out.push("</svg>");
      return out.join("\n");
    }

    inst = {network: network, nodes: nodes, edges: edges, setGroupVisible: setGroupVisible, search: search,
      fit: function () { network.fit({animation: motion ? {duration: 300} : false}); },
      resize: function () { network.redraw(); }, groups: groups, colors: colors, step: step, highlight: highlight,
      unhighlight: unhighlight, clusterByType: clusterByType, isClustered: function () { return clustered; },
      dataTables: dataTables, toSvg: toSvg, summary: summary,
      setPhysics: function (on) { network.setOptions({physics: {enabled: !!on}}); if (inst.onPhysics) { inst.onPhysics(!!on); } }};

    if (o.legend !== false && groups.length > 1) {
      var legend = W.el("div", {class: "wc-legend", role: "group", "aria-label": "Legend: toggle node types"});
      legend.appendChild(W.el("div", {class: "wc-legend-title", text: o.legendTitle || "Legend"}));
      var ul = W.el("ul");
      groups.forEach(function (g) {
        var spec = (payload.groups || {})[g] || {};
        var count = visNodes.filter(function (n) { return n._group === g; }).length;
        if (!count) { return; }
        var b = W.el("button", {type: "button", "aria-pressed": "true", title: "Show/hide " + (spec.label || g)}, [
          W.el("span", {class: "wc-swatch round", style: "background:" + colors[g], "aria-hidden": "true"}),
          (spec.label || g) + " (" + count + ")"]);
        b.onclick = function () {
          var vis_ = b.getAttribute("aria-pressed") !== "true";
          b.setAttribute("aria-pressed", vis_ ? "true" : "false");
          if (clustered && network.isCluster("cluster:" + g)) { network.openCluster("cluster:" + g); }
          setGroupVisible(g, vis_);
        };
        ul.appendChild(W.el("li", null, [b]));
      });
      if (payload.aggregated) {
        ul.appendChild(W.el("li", {style: "display:flex;align-items:center;gap:6px;padding:2px 4px"}, [
          W.el("span", {class: "wc-swatch dashed", style: "color:" + muted, "aria-hidden": "true"}),
          W.el("span", {class: "wc-legend-label", text: "Summary of less-connected nodes"})]));
      }
      legend.appendChild(ul);
      container.appendChild(legend);
    }
    W.instances.push(inst);
    return inst;
  };

  W.renderers.graph = function (main, payload) {
    var o = payload.options || {};
    var inst = W.renderGraph(main, payload, {standalone: true});
    if (!inst) { return; }
    W.graph = inst;
    var tb = W.toolbar();
    if (o.search !== false) {
      var input = W.el("input", {class: "wc-input", type: "search", placeholder: "Search nodes\u2026",
        "aria-label": "Search nodes by name, id or detail"});
      input.onkeydown = function (e) {
        if (e.key === "Enter") { var n = inst.search(input.value); W.status(n + " matching node" + (n === 1 ? "" : "s")); }
      };
      tb.appendChild(input);
    }
    var phys = W.button("Physics", function () {
      inst.setPhysics(phys.getAttribute("aria-pressed") !== "true");
    }, {pressed: o.physics !== false, title: "Toggle physics simulation"});
    inst.onPhysics = function (on) { phys.setAttribute("aria-pressed", on ? "true" : "false"); };
    tb.appendChild(phys);
    if (inst.groups.length > 1) {
      var cl = W.button("Cluster", function () {
        var on = cl.getAttribute("aria-pressed") !== "true";
        cl.setAttribute("aria-pressed", on ? "true" : "false");
        inst.clusterByType(on);
      }, {pressed: false, title: "Group nodes of the same type into clusters (double-click a cluster to expand)"});
      tb.appendChild(cl);
    }
    tb.appendChild(W.button("Fit", inst.fit, {title: "Fit graph to view"}));
    W.tableToggle(main, inst.dataTables, {title: "Show nodes and edges as tables"});
    tb.appendChild(W.button("PNG", function () {
      var c = main.querySelector("canvas"); if (c) { W.exportCanvas(c); }
    }, {title: "Export as PNG image"}));
    tb.appendChild(W.button("SVG", function () {
      var svg = inst.toSvg(); if (svg) { W.downloadText(svg, "image/svg+xml", W.fileName("svg")); }
    }, {title: "Export as SVG vector image"}));
  };
})(window);
