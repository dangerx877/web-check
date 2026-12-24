/* Configurable dashboard grid: kpi, bar, line, pie, table, heatmap, timeline, graph widgets. */
(function (global) {
  "use strict";
  var W = global.WCViz;

  function chartWidget(body, option) {
    var chart = W.initChart(body);
    if (chart) { chart.setOption(option); }
    return chart;
  }

  var builders = {
    kpi: function (body, d) {
      var v = W.el("div", {class: "wc-kpi-value"}, [d.value == null ? "\u2013" : W.fmt(d.value)]);
      if (d.unit) { v.appendChild(W.el("span", {class: "wc-kpi-unit", text: d.unit})); }
      body.appendChild(v);
      if (d.label) { body.appendChild(W.el("div", {class: "wc-kpi-label", text: d.label})); }
      if (typeof d.delta === "number") {
        var up = d.delta >= 0;
        var good = d.higher_is_better === false ? !up : up;
        body.appendChild(W.el("div", {class: "wc-kpi-delta " + (good ? "up" : "down"),
          text: (up ? "\u25b2 +" : "\u25bc ") + W.fmt(d.delta) + (d.delta_label ? " " + d.delta_label : "")}));
      }
      if (d.severity) {
        body.appendChild(W.el("div", {class: "wc-kpi-bar", style: "background:" + W.sevColor(d.severity), "aria-hidden": "true"}));
        body.appendChild(W.el("span", {class: "wc-visually-hidden", text: "Severity " + d.severity}));
      }
    },
    bar: function (body, d) { return chartWidget(body, W.barOption(d, true)); },
    line: function (body, d) { return chartWidget(body, W.lineOption(d, true)); },
    pie: function (body, d) { return chartWidget(body, W.pieOption(d, true)); },
    heatmap: function (body, d) { return chartWidget(body, W.heatmapOption(d, true)); },
    timeline: function (body, d) {
      var chart = chartWidget(body, W.timelineOption(d, true));
      if (chart) {
        chart.on("click", function (p) {
          var e = (d.events || [])[p.data && p.data._i]; if (!e) { return; }
          var f = {Start: new Date(e.start).toISOString()};
          ["category", "severity", "description"].forEach(function (k) { if (e[k] != null) { f[k] = e[k]; } });
          var url = W.safeUrl(e.url); if (url) { f.URL = url; }
          W.showDetails(e.title, f);
        });
      }
      return chart;
    },
    table: function (body, d) {
      body.classList.add("wc-scroll");
      var t = W.table(d.columns || [], d.rows || [], {severityColumn: d.severity_column, limit: 2000});
      t.style.position = "static"; t.style.inset = "auto";
      body.appendChild(t);
    },
    graph: function (body, d) {
      var inst = W.renderGraph(body, d, {standalone: false});
      return inst;
    }
  };

  /** Data behind a chart widget as [columns, rows, severityColumn] for its table view. */
  var tables = {
    bar: function (d) { return W.chartTable("bar", d); },
    line: function (d) { return W.chartTable("line", d); },
    pie: function (d) { return W.chartTable("pie", d); },
    heatmap: function (d) {
      return [[d.y_name || ""].concat(d.x_labels || []), (d.y_labels || []).map(function (y, i) {
        return [y].concat(((d.matrix || [])[i] || []).map(function (v) { return v == null ? "" : v; }));
      })];
    },
    timeline: function (d) {
      return [["Start", "Title", "Category", "Severity"], (d.events || []).map(function (e) {
        return [new Date(e.start).toISOString(), e.title, e.category || "", e.severity || ""];
      }), 3];
    },
    graph: function (d) {
      var label = {}; (d.nodes || []).forEach(function (n) { label[n.id] = n.label; });
      return [["From", "To", "Relationship"], (d.edges || []).map(function (e) { return [label[e.from], label[e.to], e.label || ""]; })];
    }
  };

  W.renderers.dashboard = function (main, payload) {
    var widgets = payload.widgets || [];
    if (!widgets.length) { W.empty(main, "This dashboard has no widgets."); return; }
    var cols = payload.columns || 12;
    var grid = W.el("div", {class: "wc-dash", role: "region", "aria-label": "Dashboard"});
    grid.style.gridTemplateColumns = "repeat(" + cols + ", minmax(0, 1fr))";
    grid.style.setProperty("--row-h", (payload.row_height || 260) + "px");
    main.appendChild(grid);
    W.widgets = {};
    widgets.forEach(function (w) {
      var card = W.el("section", {class: "wc-widget " + w.type, "aria-label": w.title || w.type, "data-widget-id": w.id});
      var cs = Math.max(1, Math.min(cols, w.colspan || 4)), rs = Math.max(1, w.rowspan || 1);
      card.style.gridColumn = (w.col ? w.col + " / " : "") + "span " + cs;
      card.style.gridRow = (w.row ? w.row + " / " : "") + "span " + rs;
      if (w.type === "kpi") { card.style.minHeight = "0"; }
      var head = W.el("div", {class: "wc-widget-head"});
      head.appendChild(W.el("h2", {text: w.title || ""}));
      card.appendChild(head);
      var body = W.el("div", {class: "wc-widget-body"});
      card.appendChild(body);
      if (tables[w.type]) {
        // Per-widget text alternative: swap the chart for its data table.
        W.tableToggle(body, function () {
          var cr = tables[w.type](w.data || {});
          return W.table(cr[0], cr[1], {caption: w.title || w.type, severityColumn: cr[2], csv: false, limit: 500});
        }, {into: head, title: "Show " + (w.title || w.type) + " as a table", focus: false});
      }
      grid.appendChild(card);
      var b = builders[w.type];
      try {
        W.widgets[w.id] = b ? b(body, w.data || {}) || true : null;
        if (!b) { W.empty(body, "Unsupported widget type."); }
      } catch (e) {
        W.errors.push(String(e && e.message));
        W.empty(body, "Widget failed: " + (e && e.message));
      }
    });
    W.toolbar().appendChild(W.button("Print / PDF", function () { global.print(); }, {title: "Print or save as PDF"}));
    W.status(widgets.length + " widgets");
  };
})(window);
