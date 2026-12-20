/* Graph renderer (vis-network): knowledge graphs, relationships, infrastructure topology. */
(function (global) {
  "use strict";
  var W = global.WCViz;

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

  /** Render a graph into `container`. Returns {network, nodes, edges, setGroupVisible, search, fit}. */
  W.renderGraph = function (container, payload, opts) {
    opts = opts || {};
    var o = payload.options || {};
    if (typeof global.vis === "undefined") { W.empty(container, "Graph library unavailable."); return null; }
    if (!payload.nodes || !payload.nodes.length) { W.empty(container, "No nodes to display."); return null; }
    var groups = groupList(payload);
    var explicit = {};
    groups.forEach(function (g) { var spec = (payload.groups || {})[g]; if (spec && spec.color) { explicit[g] = spec.color; } });
    var colors = W.categoryColors(groups, explicit);
    var text = W.css("--text"), surface = W.css("--surface"), muted = W.css("--muted"), border = W.css("--border");
    var big = payload.nodes.length > 600;

    var nodeById = {};
    var visNodes = payload.nodes.map(function (n) {
      nodeById[n.id] = n;
      var g = n.group || "default", spec = (payload.groups || {})[g] || {};
      var col = n.color || colors[g];
      n.groupLabel = spec.label || g;
      var node = {
        id: n.id, label: String(n.label).length > 48 ? String(n.label).slice(0, 47) + "\u2026" : n.label, group: undefined,
        shape: n.shape || spec.shape || "dot",
        size: n.size || spec.size || 14,
        color: {background: col, border: col, highlight: {background: col, border: text}, hover: {background: col, border: text}},
        borderWidth: 2, borderWidthSelected: 3,
        font: {color: text, size: 13, strokeWidth: 3, strokeColor: surface, face: "system-ui, Segoe UI, sans-serif"},
        title: nodeTooltip(n), _group: g
      };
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
      "aria-label": "Interactive graph with " + visNodes.length + " nodes and " + visEdges.length +
        " edges. Use arrow keys to pan, plus and minus to zoom."});
    container.appendChild(canvasHost);

    var hierarchical = o.layout === "hierarchical";
    var options = {
      autoResize: true,
      layout: hierarchical ? {hierarchical: {enabled: true, direction: o.direction || "LR", sortMethod: "directed",
        levelSeparation: o.levelSeparation || 190, nodeSpacing: o.nodeSpacing || 90, shakeTowards: "roots"}} :
        {improvedLayout: !big, randomSeed: 7},
      physics: {
        enabled: o.physics !== false,
        solver: hierarchical ? "hierarchicalRepulsion" : "forceAtlas2Based",
        forceAtlas2Based: {gravitationalConstant: -60, centralGravity: 0.01, springLength: 120, springConstant: 0.06, avoidOverlap: 0.4},
        hierarchicalRepulsion: {nodeDistance: 130, avoidOverlap: 0.6},
        stabilization: {enabled: true, iterations: big ? 250 : 600, fit: true}
      },
      interaction: {hover: true, tooltipDelay: 150, navigationButtons: false, keyboard: {enabled: true, bindToWindow: false},
        multiselect: true, hideEdgesOnDrag: big},
      edges: {smooth: hierarchical ? {type: "cubicBezier", forceDirection: o.direction === "UD" || o.direction === "DU" ? "vertical" : "horizontal", roundness: 0.5} : {type: "continuous"}},
      nodes: {scaling: {min: 10, max: 40}}
    };
    var network = new vis.Network(canvasHost, {nodes: nodes, edges: edges}, options);
    network.once("stabilizationIterationsDone", function () {
      if (o.freezeAfterLayout) { network.setOptions({physics: {enabled: false}}); }
      W.status(visNodes.length + " nodes \u00b7 " + visEdges.length + " edges");
    });
    var hidden = {};
    function setGroupVisible(g, visible) {
      hidden[g] = !visible;
      nodes.update(visNodes.filter(function (n) { return n._group === g; }).map(function (n) { return {id: n.id, hidden: !visible}; }));
    }
    function showNode(id) {
      var n = nodeById[id]; if (!n) { return; }
      var f = {};
      if (n.groupLabel) { f.Type = n.groupLabel; }
      var url = W.safeUrl(n.url); if (url) { f.URL = url; }
      Object.keys(n.details || {}).forEach(function (k) { f[k] = n.details[k]; });
      var nb = network.getConnectedNodes(id).map(function (x) { return nodeById[x] ? nodeById[x].label : x; });
      if (nb.length) { f["Connected (" + nb.length + ")"] = nb.slice(0, 100); }
      W.showDetails(n.label, f);
    }
    network.on("click", function (p) {
      if (opts.onClick === false) { return; }
      if (p.nodes && p.nodes.length) { showNode(p.nodes[0]); }
      else if (p.edges && p.edges.length) {
        var e = edges.get(p.edges[0]); if (!e) { return; }
        var f = {From: nodeById[e.from].label, To: nodeById[e.to].label};
        if (e._raw.label) { f.Relationship = e._raw.label; }
        Object.keys(e._raw.details || {}).forEach(function (k) { f[k] = e._raw.details[k]; });
        W.showDetails(e._raw.label || "Relationship", f);
      }
    });
    function search(q) {
      q = (q || "").trim().toLowerCase();
      if (!q) { network.unselectAll(); return 0; }
      var hits = visNodes.filter(function (n) { return !hidden[n._group] && String(n.label).toLowerCase().indexOf(q) >= 0; });
      network.selectNodes(hits.map(function (n) { return n.id; }));
      if (hits.length === 1) { network.focus(hits[0].id, {scale: 1.3, animation: {duration: 400}}); showNode(hits[0].id); }
      else if (hits.length) { network.fit({nodes: hits.map(function (n) { return n.id; }), animation: {duration: 400}}); }
      return hits.length;
    }
    var inst = {network: network, nodes: nodes, edges: edges, setGroupVisible: setGroupVisible, search: search,
      fit: function () { network.fit({animation: {duration: 300}}); },
      resize: function () { network.redraw(); }, groups: groups, colors: colors};

    if (o.legend !== false && groups.length > 1) {
      var legend = W.el("div", {class: "wc-legend", role: "group", "aria-label": "Legend: toggle node types"});
      legend.appendChild(W.el("div", {class: "wc-legend-title", text: o.legendTitle || "Legend"}));
      var ul = W.el("ul");
      groups.forEach(function (g) {
        var spec = (payload.groups || {})[g] || {};
        var count = visNodes.filter(function (n) { return n._group === g; }).length;
        if (!count) { return; }
        var b = W.el("button", {type: "button", "aria-pressed": "true", title: "Show/hide " + (spec.label || g)}, [
          W.el("span", {class: "wc-swatch round", style: "background:" + colors[g]}),
          (spec.label || g) + " (" + count + ")"]);
        b.onclick = function () {
          var vis_ = b.getAttribute("aria-pressed") !== "true";
          b.setAttribute("aria-pressed", vis_ ? "true" : "false");
          setGroupVisible(g, vis_);
        };
        ul.appendChild(W.el("li", null, [b]));
      });
      legend.appendChild(ul);
      container.appendChild(legend);
    }
    W.instances.push(inst);
    return inst;
  };

  W.renderers.graph = function (main, payload) {
    var o = payload.options || {};
    var inst = W.renderGraph(main, payload);
    if (!inst) { return; }
    W.graph = inst;
    var tb = W.toolbar();
    if (o.search !== false) {
      var input = W.el("input", {class: "wc-input", type: "search", placeholder: "Search nodes\u2026", "aria-label": "Search nodes"});
      input.onkeydown = function (e) {
        if (e.key === "Enter") { var n = inst.search(input.value); W.status(n + " matching node" + (n === 1 ? "" : "s")); }
      };
      tb.appendChild(input);
    }
    var phys = W.button("Physics", function () {
      var on = phys.getAttribute("aria-pressed") !== "true";
      phys.setAttribute("aria-pressed", on ? "true" : "false");
      inst.network.setOptions({physics: {enabled: on}});
    }, {pressed: o.physics !== false, title: "Toggle physics simulation"});
    tb.appendChild(phys);
    tb.appendChild(W.button("Fit", inst.fit, {title: "Fit graph to view"}));
    tb.appendChild(W.button("PNG", function () {
      var c = main.querySelector("canvas"); if (c) { W.exportCanvas(c); }
    }, {title: "Export as PNG image"}));
  };
})(window);
