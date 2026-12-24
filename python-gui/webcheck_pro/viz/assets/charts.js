/* ECharts renderers: ownership tree, timeline, heatmap, bar/line/pie.
 * ECharts renders tooltip strings as HTML, so every formatter returns W.tooltipHtml(...) (escaped). */
(function (global) {
  "use strict";
  var W = global.WCViz;

  W.baseChartOption = function () {
    var text = W.css("--text"), muted = W.css("--muted"), grid = W.css("--grid"), border = W.css("--border");
    return {
      backgroundColor: "transparent",
      color: W.palette(),
      textStyle: {color: text, fontFamily: "system-ui, Segoe UI, Roboto, sans-serif"},
      tooltip: {backgroundColor: W.css("--raised"), borderColor: border, textStyle: {color: text, fontSize: 12},
        extraCssText: "box-shadow:0 4px 12px rgba(0,0,0,.25);border-radius:6px;", confine: true},
      _axis: {axisLine: {lineStyle: {color: border}}, axisTick: {lineStyle: {color: border}},
        axisLabel: {color: muted}, splitLine: {lineStyle: {color: grid}}, nameTextStyle: {color: muted}},
      // ECharts aria: generated text description of the data (bar/line/pie) and optional decal patterns
      // so series stay distinguishable without colour (colour-vision deficiency, greyscale print).
      aria: {enabled: true, label: {enabled: true}, decal: {show: !!W.patterns}},
      animation: W.motion !== false,
      animationDuration: 400
    };
  };
  function axis(base, extra) {
    var a = JSON.parse(JSON.stringify(base._axis));
    Object.keys(extra || {}).forEach(function (k) { a[k] = extra[k]; });
    return a;
  }

  W.initChart = function (container) {
    if (typeof global.echarts === "undefined") { W.empty(container, "Chart library unavailable."); return null; }
    var host = W.el("div", {class: "wc-canvas", role: "img", tabindex: "0"});
    container.appendChild(host);
    var chart = global.echarts.init(host, null, {renderer: "canvas"});
    var b = W.baseChartOption();
    chart.setOption({aria: b.aria, animation: b.animation});  // the per-chart option builders omit these
    W.instances.push(chart);
    return chart;
  };
  /** Set our own accessible name on a chart host (ECharts' generated description is kept for bar/line/pie). */
  W.labelChart = function (chart, label) {
    chart.setOption({aria: {label: {enabled: false}}});
    chart.getDom().setAttribute("aria-label", label);
  };
  W.exportChart = function (chart) {
    W.download(chart.getDataURL({type: "png", pixelRatio: 2, backgroundColor: W.css("--surface")}), W.fileName("png"));
  };
  /** Vector export: re-render the current option with the SVG renderer off-screen. */
  W.chartSvg = function (chart) {
    var dom = chart.getDom(), host = W.el("div", {style: "position:absolute;left:-10000px;top:0;width:" + dom.clientWidth + "px;height:" + dom.clientHeight + "px"});
    document.body.appendChild(host);
    try {
      var svgChart = global.echarts.init(host, null, {renderer: "svg", width: dom.clientWidth || 800, height: dom.clientHeight || 500});
      var opt = chart.getOption();
      opt.animation = false;
      opt.backgroundColor = W.css("--surface");
      svgChart.setOption(opt);
      var svg = svgChart.renderToSVGString();
      svgChart.dispose();
      return svg;
    } finally { host.remove(); }
  };
  function addExport(chart) {
    W.toolbar().appendChild(W.button("PNG", function () { W.exportChart(chart); }, {title: "Export as PNG image"}));
    W.toolbar().appendChild(W.button("SVG", function () {
      W.downloadText(W.chartSvg(chart), "image/svg+xml", W.fileName("svg"));
    }, {title: "Export as SVG vector image"}));
  }
  /** Toggle decal patterns (secondary, non-colour encoding of series). */
  function addPatterns(chart) {
    var b = W.button("Patterns", function () {
      W.patterns = b.getAttribute("aria-pressed") !== "true";
      b.setAttribute("aria-pressed", W.patterns ? "true" : "false");
      chart.setOption({aria: {enabled: true, decal: {show: W.patterns}}});
    }, {pressed: !!W.patterns, title: "Fill series with patterns as well as colours"});
    W.toolbar().appendChild(b);
  }

  /** Toggle between chart and an accessible data table. columnsRows() -> [columns, rows, severityColumn]. */
  function addTableToggle(main, columnsRows) {
    W.tableToggle(main, function () {
      var cr = columnsRows();
      return W.table(cr[0], cr[1], {caption: "Data table: " + ((W.data && W.data.title) || ""), severityColumn: cr[2]});
    });
  }

  // ------------------------------------------------------------------------------ ownership tree
  function toTreeData(n, depth) {
    var name = String(n.name == null ? "" : n.name);
    var pct = typeof n.percentage === "number" ? n.percentage : null;
    var out = {name: name, value: pct, _raw: n,
      label: {formatter: pct != null ? name + "  " + (Math.round(pct * 100) / 100) + "%" : name}};
    if (n.children && n.children.length) {
      out.children = n.children.map(function (c) { return toTreeData(c, depth + 1); });
      if (depth >= 3 && n.children.length > 20) { out.collapsed = true; }
    }
    return out;
  }
  W.renderers.tree = function (main, payload) {
    if (!payload.root) { W.empty(main, "No ownership data."); return; }
    var chart = W.initChart(main); if (!chart) { return; }
    var base = W.baseChartOption(), o = payload.options || {};
    var orient = o.orient || "LR";
    var data = toTreeData(payload.root, 0);
    var accent = W.css("--c1"), text = W.css("--text"), surface = W.css("--surface");
    var count = 0; (function walk(n) { count++; (n.children || []).forEach(walk); })(payload.root);
    chart.setOption({
      backgroundColor: base.backgroundColor, textStyle: base.textStyle,
      tooltip: Object.assign({}, base.tooltip, {trigger: "item", formatter: function (p) {
        var r = (p.data && p.data._raw) || {}, rows = [];
        if (typeof r.percentage === "number") { rows.push("Ownership: " + r.percentage + "%"); }
        if (r.type) { rows.push("Type: " + r.type); }
        if (r.jurisdiction) { rows.push("Jurisdiction: " + r.jurisdiction); }
        if (r.source) { rows.push("Source: " + r.source); }
        return W.tooltipHtml(r.name, rows);
      }}),
      series: [{
        type: "tree", data: [data], orient: orient, top: "4%", bottom: "4%",
        left: orient === "LR" ? "16%" : "4%", right: orient === "LR" ? "22%" : "4%",
        symbol: "circle", symbolSize: function (v) { return v == null ? 11 : 8 + Math.sqrt(Math.max(0, Math.min(100, v))) * 1.4; },
        initialTreeDepth: o.initialDepth != null ? o.initialDepth : -1, roam: true, expandAndCollapse: true,
        itemStyle: {color: accent, borderColor: accent, borderWidth: 2},
        lineStyle: {color: W.css("--border"), width: 1.5, curveness: 0.5},
        label: {position: orient === "LR" ? "left" : "top", verticalAlign: "middle", align: orient === "LR" ? "right" : "center",
          color: text, fontSize: 12, textBorderColor: surface, textBorderWidth: 3, width: 260, overflow: "truncate"},
        leaves: {label: {position: orient === "LR" ? "right" : "bottom", align: orient === "LR" ? "left" : "center"}},
        emphasis: {focus: "descendant"}, animationDurationUpdate: 500
      }]
    });
    W.labelChart(chart, "Ownership tree with " + count + " entities. Use the Table button for an accessible list.");
    chart.on("click", function (p) {
      var r = p.data && p.data._raw; if (!r) { return; }
      var f = {};
      if (typeof r.percentage === "number") { f["Ownership %"] = r.percentage; }
      ["type", "jurisdiction", "source", "as_of"].forEach(function (k) { if (r[k] != null) { f[k] = r[k]; } });
      var url = W.safeUrl(r.url); if (url) { f.URL = url; }
      Object.keys(r.details || {}).forEach(function (k) { f[k] = r.details[k]; });
      if (r.children && r.children.length) { f["Direct holdings"] = r.children.length; }
      W.showDetails(r.name, f);
    });
    W.chart = chart;
    W.toolbar().appendChild(W.button("Reset view", function () {
      chart.dispatchAction({type: "restore"}); chart.setOption({series: [{zoom: 1, center: null}]});
    }));
    addTableToggle(main, function () {
      var rows = [];
      (function walk(n, path, depth) {
        var name = String(n.name == null ? "" : n.name), p = path ? path + " › " + name : name;
        rows.push([depth, name, typeof n.percentage === "number" ? n.percentage : "", path || "", n.jurisdiction || "",
          n.type || "", n.source || ""]);
        (n.children || []).forEach(function (c) { walk(c, p, depth + 1); });
      })(payload.root, "", 0);
      return [["Level", "Entity", "Ownership %", "Owned via", "Jurisdiction", "Type", "Source"], rows];
    });
    addExport(chart);
  };

  // ---------------------------------------------------------------------------------- timeline
  W.timelineOption = function (payload, compact) {
    var base = W.baseChartOption();
    var events = payload.events || [];
    var cats = payload.categories && payload.categories.length ? payload.categories : [];
    if (!cats.length) { events.forEach(function (e) { var c = e.category || "Events"; if (cats.indexOf(c) < 0) { cats.push(c); } }); }
    var colors = W.categoryColors(cats, payload.colors || {});
    var points = [], ranges = [];
    var anySev = events.some(function (e) { return !!e.severity; });
    events.forEach(function (e, i) {
      var c = cats.indexOf(e.category || "Events");
      var color = e.severity ? W.sevColor(e.severity) : colors[e.category || "Events"];
      if (e.end != null && e.end > e.start) { ranges.push({value: [c, e.start, e.end, i], itemStyle: {color: color}, _i: i}); }
      else {
        var pt = {value: [e.start, c, i], itemStyle: {color: color, borderColor: W.css("--surface"), borderWidth: 1.5}, _i: i};
        if (e.severity) {
          // Shape repeats the severity (high/medium differ by colour alone only for full colour vision).
          pt.symbol = W.SEV_SYMBOLS[e.severity] || "circle";
          if (e.severity === "info") { pt.itemStyle = {color: color, borderColor: color, borderWidth: 2}; }
          if (e.severity === "critical") { pt.symbolSize = compact ? 13 : 16; }
        } else if (anySev) { pt.symbol = "pin"; pt.symbolSize = compact ? 14 : 17; }
        points.push(pt);
      }
    });
    function tip(p) {
      var e = events[p.data._i]; if (!e) { return ""; }
      var rows = [new Date(e.start).toISOString().replace("T", " ").replace(/\.000Z$|:00\.000Z$/, "Z")];
      if (e.end) { rows[0] += " \u2192 " + new Date(e.end).toISOString().slice(0, 16).replace("T", " "); }
      if (e.category) { rows.push(e.category); }
      if (e.severity) { rows.push("Severity: " + e.severity); }
      if (e.description) { rows.push(String(e.description).slice(0, 200)); }
      return W.tooltipHtml(e.title, rows);
    }
    var leftPad = Math.min(180, 20 + Math.max.apply(null, cats.map(function (c) { return String(c).length; }).concat([4])) * 7);
    return {
      backgroundColor: base.backgroundColor, textStyle: base.textStyle,
      tooltip: Object.assign({}, base.tooltip, {trigger: "item", formatter: tip}),
      grid: {left: leftPad, right: 24, top: compact ? 10 : 48, bottom: compact ? 50 : 70},
      toolbox: compact ? undefined : {right: 16, top: 4, iconStyle: {borderColor: W.css("--muted")},
        feature: {dataZoom: {yAxisIndex: "none", title: {zoom: "Zoom", back: "Undo zoom"}},
          brush: {type: ["lineX", "clear"], title: {lineX: "Select range", clear: "Clear selection"}},
          restore: {title: "Reset"}}},
      brush: compact ? undefined : {xAxisIndex: 0, brushLink: "all", throttleType: "debounce", throttleDelay: 200,
        brushStyle: {color: "rgba(47,129,247,0.12)", borderColor: W.css("--accent")}, outOfBrush: {colorAlpha: 0.25}},
      xAxis: axis(base, {type: "time", splitLine: {show: true, lineStyle: {color: W.css("--grid")}}}),
      yAxis: axis(base, {type: "category", data: cats, inverse: true, splitLine: {show: true, lineStyle: {color: W.css("--grid")}},
        axisLabel: {color: W.css("--text"), width: leftPad - 16, overflow: "truncate"}}),
      dataZoom: [{type: "inside", xAxisIndex: 0, filterMode: "weakFilter"},
        {type: "slider", xAxisIndex: 0, filterMode: "weakFilter", height: 20, bottom: compact ? 8 : 18,
          borderColor: W.css("--border"), textStyle: {color: W.css("--muted")}, fillerColor: "rgba(47,129,247,0.15)",
          dataBackground: {lineStyle: {color: W.css("--border")}, areaStyle: {color: W.css("--grid")}}}],
      series: [
        {type: "scatter", name: "events", symbolSize: compact ? 10 : 13, data: points, encode: {x: 0, y: 1},
          emphasis: {scale: 1.5}},
        {type: "custom", name: "ranges", data: ranges, encode: {x: [1, 2], y: 0},
          renderItem: function (params, api) {
            var y = api.value(0), s = api.coord([api.value(1), y]), e = api.coord([api.value(2), y]);
            var h = api.size([0, 1])[1] * 0.38;
            var rect = global.echarts.graphic.clipRectByRect({x: s[0], y: s[1] - h / 2, width: Math.max(2, e[0] - s[0]), height: h},
              {x: params.coordSys.x, y: params.coordSys.y, width: params.coordSys.width, height: params.coordSys.height});
            return rect && {type: "rect", shape: Object.assign(rect, {r: 3}), style: api.style()};
          }}
      ]
    };
  };
  W.renderers.timeline = function (main, payload) {
    var events = payload.events || [];
    if (!events.length) { W.empty(main, "No events to display."); return; }
    var chart = W.initChart(main); if (!chart) { return; }
    var topt = W.timelineOption(payload, false);
    var seriesData = [topt.series[0].data, topt.series[1].data];
    chart.setOption(topt);
    var first = new Date(events[0].start).toISOString().slice(0, 10), last = new Date(events[events.length - 1].start).toISOString().slice(0, 10);
    W.labelChart(chart, "Timeline of " + events.length + " events from " + first + " to " + last + " in " + topt.yAxis.data.length +
      " lanes. Use the Table button for an accessible list.");
    (function () {
      var items = [], cats = topt.yAxis.data, colors = W.categoryColors(cats, payload.colors || {});
      cats.forEach(function (c) {
        if (events.some(function (e) { return (e.category || "Events") === c && !e.severity; })) {
          items.push({label: c, color: colors[c], round: true});
        }
      });
      W.SEVERITIES.slice().reverse().forEach(function (s) {
        if (events.some(function (e) { return e.severity === s; })) {
          items.push({label: "Severity: " + s, color: W.sevColor(s), shape: W.SEV_SWATCH[s]});
        }
      });
      if (items.length > 1) {
        var lg = W.legendBox(main, "Legend", items);
        if (lg) { lg.classList.add("wc-legend-strip"); }
      }
    })();
    function eventFields(e) {
      var f = {Start: new Date(e.start).toISOString()};
      if (e.end) { f.End = new Date(e.end).toISOString(); }
      ["category", "severity", "description", "source"].forEach(function (k) { if (e[k] != null) { f[k] = e[k]; } });
      var url = W.safeUrl(e.url); if (url) { f.URL = url; }
      Object.keys(e.details || {}).forEach(function (k) { f[k] = e.details[k]; });
      return f;
    }
    chart.on("click", function (p) { var e = events[p.data && p.data._i]; if (e) { W.showDetails(e.title, eventFields(e)); } });
    chart.on("brushSelected", function (p) {
      var b = p.batch && p.batch[0]; if (!b) { return; }
      var idx = []; b.selected.forEach(function (s) {
        var sd = seriesData[s.seriesIndex] || [];
        s.dataIndex.forEach(function (d) { if (sd[d]) { idx.push(sd[d]._i); } });
      });
      if (!b.areas || !b.areas.length) { W.status(""); return; }
      W.status(idx.length + " event(s) in selected range");
      if (idx.length) {
        var ul = W.el("ul");
        idx.sort(function (a, c) { return events[a].start - events[c].start; }).slice(0, 300).forEach(function (i) {
          var e = events[i];
          var li = W.el("li", null, [W.el("button", {class: "wc-btn", type: "button", style: "margin:2px 0;text-align:left",
            text: new Date(e.start).toISOString().slice(0, 10) + " \u2013 " + e.title,
            onclick: function () { W.showDetails(e.title, eventFields(e)); }})]);
          ul.appendChild(li);
        });
        W.showDetails(idx.length + " selected events", ul);
      }
    });
    W.chart = chart;
    addTableToggle(main, function () {
      return [["Start", "End", "Title", "Category", "Severity", "Description"], events.map(function (e) {
        return [new Date(e.start).toISOString(), e.end ? new Date(e.end).toISOString() : "", e.title, e.category || "",
          e.severity || "", e.description || ""];
      }), 4];
    });
    addExport(chart);
  };

  // ----------------------------------------------------------------------------------- heatmap
  W.heatmapOption = function (payload, compact) {
    var base = W.baseChartOption();
    var xs = payload.x_labels || [], ys = payload.y_labels || [], m = payload.matrix || [];
    var data = [], min = Infinity, max = -Infinity;
    for (var yi = 0; yi < ys.length; yi++) {
      for (var xi = 0; xi < xs.length; xi++) {
        var v = (m[yi] || [])[xi];
        if (typeof v !== "number") { continue; }
        data.push([xi, yi, v]); if (v < min) { min = v; } if (v > max) { max = v; }
      }
    }
    if (!data.length) { min = 0; max = 1; }
    var vr = payload.value_range || [];
    if (typeof vr[0] === "number") { min = vr[0]; }
    if (typeof vr[1] === "number") { max = vr[1]; }
    if (max <= min) { max = min + 1; }
    var sevAxis = null;
    if (payload.scheme === "severity") {
      var isSev = function (labels) { return labels.length && labels.every(function (l) { return W.SEVERITIES.indexOf(String(l).toLowerCase()) >= 0; }); };
      sevAxis = isSev(xs) ? "x" : isSev(ys) ? "y" : "none";
    }
    var colors = sevAxis === "none" ? [W.css("--surface2"), W.sevColor("critical")] :
      [W.css("--seq0"), W.css("--seq1"), W.css("--seq2"), W.css("--seq3"), W.css("--seq4")];
    var dark = W.isDark(), textCol = W.css("--text");
    function labelFor(fill) { return W.readableText(fill); }  // WCAG contrast, not a luma guess
    var sevMode = sevAxis === "x" || sevAxis === "y";
    var surf = W.css("--surface2");
    data = data.map(function (d) {
      var t = Math.max(0, Math.min(1, (d[2] - min) / (max - min)));
      if (sevMode) {
        // Per-severity hue, intensity by value (colour carries the severity, labels carry the number).
        var sev = String(sevAxis === "x" ? xs[d[0]] : ys[d[1]]).toLowerCase();
        var fill = d[2] > 0 ? W.mixColor(surf, W.sevColor(sev), 0.25 + 0.75 * t) : W.mixColor(surf, surf, 0);
        return {value: d, itemStyle: {color: fill}, label: {color: labelFor(fill)}};
      }
      var ramp = colors.length === 2 ? colors : [colors[0], colors[colors.length - 1]];
      var approx = colors.length === 5 ? W.mixColor(colors[Math.min(3, Math.floor(t * 4))], colors[Math.min(4, Math.floor(t * 4) + 1)], (t * 4) % 1) : W.mixColor(ramp[0], ramp[1], t);
      return {value: d, label: {color: labelFor(approx)}};
    });
    var showLabels = xs.length * ys.length <= 400;
    var maxY = Math.max.apply(null, ys.map(function (s) { return String(s).length; }).concat([3]));
    return {
      backgroundColor: base.backgroundColor, textStyle: base.textStyle,
      tooltip: Object.assign({}, base.tooltip, {position: "top", formatter: function (p) {
        return W.tooltipHtml(String(ys[p.value[1]]) + " \u00d7 " + String(xs[p.value[0]]),
          [(payload.value_name || "Value") + ": " + W.fmt(p.value[2])]);
      }}),
      grid: {left: Math.min(220, 16 + maxY * 7), right: compact ? 10 : 30, top: compact ? 8 : 20,
        bottom: (compact ? 30 : 56) + (xs.length > 8 ? 40 : 0) + ((sevAxis === "x" || sevAxis === "y") ? 0 : 30),
        containLabel: false},
      xAxis: axis(base, {type: "category", data: xs, name: compact ? "" : (payload.x_name || ""), nameLocation: "middle", nameGap: xs.length > 8 ? 62 : 30,
        splitArea: {show: false}, axisLabel: {color: W.css("--muted"), rotate: xs.length > 8 ? 40 : 0, interval: 0, width: 90, overflow: "truncate"}}),
      yAxis: axis(base, {type: "category", data: ys, inverse: true,
        axisLabel: {color: W.css("--text"), interval: 0, width: 200, overflow: "truncate"}}),
      visualMap: {show: !sevMode, min: min, max: max, calculable: true, orient: "horizontal", left: "center", bottom: 0,
        seriesIndex: sevMode ? [] : 0,
        itemHeight: compact ? 100 : 160, itemWidth: 12, textStyle: {color: W.css("--muted")},
        inRange: {color: colors}, precision: Number.isInteger(min) && Number.isInteger(max) ? 0 : 2},
      series: [{type: "heatmap", data: data,
        label: {show: showLabels, fontSize: 12, fontWeight: 600,
          formatter: function (p) { return p.value[2] === 0 ? "" : W.fmt(p.value[2]); }},
        itemStyle: {borderColor: W.css("--surface"), borderWidth: 2, borderRadius: 3},
        emphasis: {itemStyle: {borderColor: W.css("--text"), borderWidth: 2}}}]
    };
  };
  W.renderers.heatmap = function (main, payload) {
    if (!(payload.x_labels || []).length || !(payload.y_labels || []).length) { W.empty(main, "No data to display."); return; }
    var chart = W.initChart(main); if (!chart) { return; }
    chart.setOption(W.heatmapOption(payload, false));
    W.labelChart(chart, "Heatmap of " + payload.y_labels.length + " rows by " + payload.x_labels.length +
      " columns. Use the Table button for the values.");
    chart.on("click", function (p) {
      var xs = payload.x_labels, ys = payload.y_labels, f = {};
      f[payload.y_name || "Row"] = ys[p.value[1]]; f[payload.x_name || "Column"] = xs[p.value[0]];
      f[payload.value_name || "Value"] = p.value[2];
      var cell = ((payload.cell_details || [])[p.value[1]] || [])[p.value[0]];
      if (cell) { Object.keys(cell).forEach(function (k) { f[k] = cell[k]; }); }
      W.showDetails(String(ys[p.value[1]]) + " \u00d7 " + String(xs[p.value[0]]), f);
    });
    W.chart = chart;
    addTableToggle(main, function () {
      var cols = [payload.y_name || ""].concat(payload.x_labels);
      return [cols, payload.y_labels.map(function (y, i) { return [y].concat((payload.matrix[i] || []).map(function (v) { return v == null ? "" : v; })); })];
    });
    addExport(chart);
  };

  // ---------------------------------------------------------------------------- bar/line/pie
  W.barOption = function (d, compact) {
    var base = W.baseChartOption();
    var horizontal = !!d.horizontal;
    var cats = d.categories || [];
    var series = (d.series || []).map(function (s, i) {
      return {type: "bar", name: s.name || ("Series " + (i + 1)), data: s.values || [], stack: d.stacked ? "total" : undefined,
        barMaxWidth: 36, itemStyle: {borderRadius: d.stacked ? 0 : (horizontal ? [0, 4, 4, 0] : [4, 4, 0, 0]),
          color: s.color || undefined, borderColor: W.css("--surface"), borderWidth: d.stacked ? 1 : 0},
        emphasis: {focus: "series"}};
    });
    if (d.colors_by_category) {
      series.forEach(function (s) {
        s.data = s.data.map(function (v, j) { var c = d.colors_by_category[j]; return c ? {value: v, itemStyle: {color: c}} : v; });
      });
    }
    var catAxis = axis(base, {type: "category", data: cats, axisLabel: {color: W.css("--muted"), interval: horizontal ? 0 : "auto",
      width: horizontal ? 140 : 90, overflow: "truncate", rotate: !horizontal && cats.length > 10 ? 35 : 0}, inverse: horizontal});
    var valAxis = axis(base, {type: "value", name: d.value_name || "", nameTextStyle: {color: W.css("--muted")}});
    return {
      backgroundColor: base.backgroundColor, textStyle: base.textStyle, color: base.color,
      tooltip: Object.assign({}, base.tooltip, {trigger: "axis", axisPointer: {type: "shadow"}, formatter: function (ps) {
        return W.tooltipHtml(ps[0] ? ps[0].name : "", ps.map(function (p) { return p.seriesName + ": " + W.fmt(p.value && p.value.value != null ? p.value.value : p.value); }));
      }}),
      legend: series.length > 1 ? {top: 0, textStyle: {color: W.css("--text")}, type: "scroll"} : undefined,
      grid: {left: 12, right: 18, top: series.length > 1 ? 30 : 14, bottom: 8, containLabel: true},
      xAxis: horizontal ? valAxis : catAxis, yAxis: horizontal ? catAxis : valAxis,
      series: series
    };
  };
  W.lineOption = function (d, compact) {
    var base = W.baseChartOption();
    var time = !!d.time_axis;
    var series = (d.series || []).map(function (s, i) {
      var vals = s.values || [];
      var data = time ? vals.map(function (v, j) { return [d.x[j], v]; }) : vals;
      return {type: "line", name: s.name || ("Series " + (i + 1)), data: data, smooth: !!d.smooth, showSymbol: vals.length <= 60,
        symbolSize: 7, lineStyle: {width: 2}, areaStyle: d.area ? {opacity: 0.12} : undefined, stack: d.stacked ? "total" : undefined,
        color: s.color || undefined, emphasis: {focus: "series"}};
    });
    return {
      backgroundColor: base.backgroundColor, textStyle: base.textStyle, color: base.color,
      tooltip: Object.assign({}, base.tooltip, {trigger: "axis", formatter: function (ps) {
        var head = ps[0] ? (time ? new Date(ps[0].value[0]).toISOString().slice(0, 10) : ps[0].name) : "";
        return W.tooltipHtml(head, ps.map(function (p) { return p.seriesName + ": " + W.fmt(time ? p.value[1] : p.value); }));
      }}),
      legend: series.length > 1 ? {top: 0, textStyle: {color: W.css("--text")}, type: "scroll"} : undefined,
      grid: {left: 12, right: 18, top: series.length > 1 ? 30 : 14, bottom: time && !compact ? 40 : 8, containLabel: true},
      xAxis: time ? axis(base, {type: "time"}) : axis(base, {type: "category", data: d.x || [], boundaryGap: false}),
      yAxis: axis(base, {type: "value", name: d.value_name || ""}),
      dataZoom: time && !compact ? [{type: "inside"}, {type: "slider", height: 18, bottom: 6, borderColor: W.css("--border"),
        textStyle: {color: W.css("--muted")}}] : undefined,
      series: series
    };
  };
  W.pieOption = function (d, compact) {
    var base = W.baseChartOption();
    var items = (d.items || []).map(function (it) {
      var o = {name: it.name, value: it.value};
      if (it.color) { o.itemStyle = {color: it.color}; }
      return o;
    });
    return {
      backgroundColor: base.backgroundColor, textStyle: base.textStyle, color: base.color,
      tooltip: Object.assign({}, base.tooltip, {trigger: "item", formatter: function (p) {
        return W.tooltipHtml(p.name, [W.fmt(p.value) + " (" + p.percent + "%)"]);
      }}),
      legend: {type: "scroll", orient: compact ? "horizontal" : "vertical", right: compact ? "center" : 10, left: compact ? "center" : undefined,
        top: compact ? undefined : "middle", bottom: compact ? 0 : undefined, textStyle: {color: W.css("--text")},
        formatter: function (n) { return String(n).length > 28 ? String(n).slice(0, 27) + "\u2026" : n; }},
      series: [{type: "pie", radius: d.donut === false ? ["0%", compact ? "62%" : "72%"] : (compact ? ["40%", "64%"] : ["48%", "74%"]), center: compact ? ["50%", "45%"] : ["40%", "52%"], data: items,
        avoidLabelOverlap: true, itemStyle: {borderColor: W.css("--surface"), borderWidth: 2, borderRadius: 4},
        label: {show: !compact && items.length <= 8, color: W.css("--text"), formatter: "{d}%"},
        emphasis: {label: {show: true, fontWeight: "bold"}}}]
    };
  };

  function simpleChart(kind) {
    return function (main, payload) {
      var d = payload.chart || {};
      var chart = W.initChart(main); if (!chart) { return; }
      var opt = kind === "bar" ? W.barOption(d) : kind === "line" ? W.lineOption(d) : W.pieOption(d);
      chart.setOption(opt);
      W.chart = chart;
      addTableToggle(main, function () { return W.chartTable(kind, d); });
      addPatterns(chart);
      addExport(chart);
    };
  }
  W.chartTable = function (kind, d) {
    if (kind === "pie") { return [["Name", "Value"], (d.items || []).map(function (i) { return [i.name, i.value]; })]; }
    var xs = kind === "bar" ? (d.categories || []) : (d.x || []);
    var series = d.series || [];
    return [[""].concat(series.map(function (s) { return s.name || ""; })), xs.map(function (x, j) {
      var label = kind === "line" && d.time_axis ? new Date(x).toISOString().slice(0, 10) : x;
      return [label].concat(series.map(function (s) { var v = (s.values || [])[j]; return v == null ? "" : v; }));
    })];
  };
  W.renderers.bar = simpleChart("bar");
  W.renderers.line = simpleChart("line");
  W.renderers.pie = simpleChart("pie");
})(window);
