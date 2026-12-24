/* WebCheck Pro visualisations – shared runtime.
 * All data is untrusted: DOM is built exclusively with textContent / setAttribute on safe attributes,
 * and only http(s) URLs become links. */
(function (global) {
  "use strict";
  var W = global.WCViz = global.WCViz || {};
  W.renderers = W.renderers || {};
  W.errors = [];
  W.instances = [];
  global.addEventListener("error", function (e) { W.errors.push(String(e && e.message)); });

  W.readJSON = function (id) {
    var node = document.getElementById(id);
    if (!node) { return null; }
    return JSON.parse(node.textContent || "null");
  };

  W.escapeHtml = function (value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  };

  W.safeUrl = function (value) {
    if (typeof value !== "string" || value.length > 4096) { return null; }
    try {
      var u = new URL(value.trim());
      if ((u.protocol === "http:" || u.protocol === "https:") && !u.username && !u.password) { return u.href; }
    } catch (e) { /* not a URL */ }
    return null;
  };

  /** el("div", {class: "x", "aria-label": "y"}, [children or strings]) – strings become text nodes. */
  W.el = function (tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v == null || v === false) { return; }
        if (k === "text") { node.textContent = String(v); }
        else if (k === "class") { node.className = v; }
        else if (k === "onclick" || k === "oninput" || k === "onchange" || k === "onkeydown") { node[k] = v; }
        else if (k === "style") { node.setAttribute("style", v); }
        else if (k === "href") { var s = W.safeUrl(v); if (s) { node.setAttribute("href", s); } }
        else if (/^(on|src|srcdoc|formaction|xlink)/i.test(k)) { /* never from data */ }
        else { node.setAttribute(k, v === true ? "" : String(v)); }
      });
    }
    (children || []).forEach(function (c) {
      if (c == null) { return; }
      node.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    });
    return node;
  };

  W.css = function (name, fallback) {
    var v = getComputedStyle(document.documentElement).getPropertyValue(name);
    return (v && v.trim()) || fallback || "";
  };

  W.isDark = function () {
    var t = document.documentElement.getAttribute("data-theme");
    if (t === "dark") { return true; }
    if (t === "light") { return false; }
    return !!(global.matchMedia && global.matchMedia("(prefers-color-scheme: dark)").matches);
  };

  W.palette = function () {
    var out = [];
    for (var i = 1; i <= 8; i++) { out.push(W.css("--c" + i)); }
    return out;
  };
  W.otherColor = function () { return W.css("--c-other", "#8c959f"); };
  W.sevColor = function (sev) { return W.css("--sev-" + sev, W.css("--sev-info")); };
  W.SEVERITIES = ["info", "low", "medium", "high", "critical"];
  /** Redundant (non-colour) severity encoding: orange "high" and yellow "medium" are nearly identical for
   * deuteranopes, so every severity mark also gets its own shape (ECharts symbol names). */
  W.SEV_SYMBOLS = {critical: "triangle", high: "diamond", medium: "rect", low: "circle", info: "emptyCircle"};
  /** Legend swatch class for each severity shape (see .wc-swatch.* in base.css). */
  W.SEV_SWATCH = {critical: "triangle", high: "diamond", medium: "square", low: "round", info: "ring"};

  /** True when the user asked the OS to minimise motion: animations are switched off. */
  W.reducedMotion = function () {
    return !!(global.matchMedia && global.matchMedia("(prefers-reduced-motion: reduce)").matches);
  };

  /** Stable category -> colour assignment (fixed order; >8 categories fold into "other" grey). */
  W.categoryColors = function (categories, explicit) {
    var pal = W.palette(), map = {}, i = 0;
    categories.forEach(function (c) {
      if (explicit && explicit[c]) { map[c] = explicit[c]; return; }
      map[c] = i < pal.length ? pal[i] : W.otherColor();
      i++;
    });
    return map;
  };

  function hexRgb(h) {
    h = String(h).trim().replace("#", "");
    if (h.length === 3) { h = h.split("").map(function (c) { return c + c; }).join(""); }
    var n = parseInt(h.slice(0, 6), 16);
    return isNaN(n) ? [128, 128, 128] : [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  function channel(c) { c = c / 255; return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4); }
  function parseColor(c) {
    var m = /^rgba?\((\d+)\s*,\s*(\d+)\s*,\s*(\d+)/.exec(String(c).trim());
    if (m) { return [+m[1], +m[2], +m[3]]; }
    m = /^color\(srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)/.exec(String(c).trim());  // computed color-mix()
    return m ? [m[1] * 255, m[2] * 255, m[3] * 255] : hexRgb(c);
  }
  /** WCAG 2.x relative luminance of a #hex or rgb() colour. */
  W.luminance = function (c) {
    var x = parseColor(c);
    return 0.2126 * channel(x[0]) + 0.7152 * channel(x[1]) + 0.0722 * channel(x[2]);
  };
  /** WCAG 2.x contrast ratio (1..21) between two colours. */
  W.contrast = function (a, b) {
    var x = W.luminance(a), y = W.luminance(b);
    return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
  };
  /** Near-black or white, whichever has the higher contrast on `bg` (text on coloured fills). */
  W.readableText = function (bg) {
    return W.contrast(bg, "#ffffff") >= W.contrast(bg, "#111418") ? "#ffffff" : "#111418";
  };

  /** Linear mix of two hex colours (t=0 -> a, t=1 -> b). */
  W.mixColor = function (a, b, t) {
    var x = hexRgb(a), y = hexRgb(b);
    return "rgb(" + [0, 1, 2].map(function (i) { return Math.round(x[i] + (y[i] - x[i]) * t); }).join(",") + ")";
  };
  /** Static legend overlay: items [{label, color, round}]. */
  W.legendBox = function (container, title, items) {
    if (!items.length) { return null; }
    var box = W.el("div", {class: "wc-legend", role: "group", "aria-label": title});
    box.appendChild(W.el("div", {class: "wc-legend-title", text: title}));
    var ul = W.el("ul");
    items.forEach(function (it) {
      ul.appendChild(W.el("li", {style: "display:flex;align-items:center;gap:6px;padding:2px 4px"}, [
        W.el("span", {class: "wc-swatch" + (it.round ? " round" : "") + (it.diamond ? " diamond" : "") + (it.shape ? " " + it.shape : ""),
          style: "background:" + it.color + ";color:" + it.color, "aria-hidden": "true"}), W.el("span", {class: "wc-legend-label", text: it.label, title: it.label})]));
    });
    box.appendChild(ul);
    container.appendChild(box);
    return box;
  };

  W.fmt = function (v) {
    if (typeof v === "number") {
      if (Math.abs(v) >= 1000 && Number.isFinite(v)) { return v.toLocaleString(); }
      return String(Math.round(v * 1000) / 1000);
    }
    if (v == null) { return ""; }
    if (typeof v === "object") { return JSON.stringify(v); }
    return String(v);
  };

  /** Value -> DOM node: links for http(s) URLs, nested lists for arrays. */
  W.valueNode = function (v) {
    if (Array.isArray(v)) {
      var ul = W.el("ul");
      v.slice(0, 200).forEach(function (x) { ul.appendChild(W.el("li", null, [W.valueNode(x)])); });
      return ul;
    }
    if (v && typeof v === "object") {
      return W.detailsList(v);
    }
    var url = W.safeUrl(v);
    if (url) { return W.el("a", {href: url, target: "_blank", rel: "noopener noreferrer"}, [String(v)]); }
    return document.createTextNode(W.fmt(v));
  };

  W.detailsList = function (obj) {
    var dl = W.el("dl");
    Object.keys(obj || {}).slice(0, 200).forEach(function (k) {
      var v = obj[k];
      if (v == null || v === "") { return; }
      dl.appendChild(W.el("dt", {text: k}));
      dl.appendChild(W.el("dd", null, [W.valueNode(v)]));
    });
    return dl;
  };

  W.showDetails = function (title, fields) {
    var aside = document.getElementById("wc-details");
    aside.textContent = "";
    var close = W.el("button", {class: "wc-btn wc-close", "aria-label": "Close details", text: "\u00d7",
      onclick: function () { W.hideDetails(); }});
    aside.appendChild(close);
    aside.appendChild(W.el("h2", {text: title == null ? "" : String(title)}));
    if (fields instanceof Node) { aside.appendChild(fields); } else { aside.appendChild(W.detailsList(fields)); }
    aside.hidden = false;
    W.resizeAll();
  };
  W.hideDetails = function () {
    var aside = document.getElementById("wc-details");
    aside.hidden = true; aside.textContent = "";
    W.resizeAll();
  };

  /** Small tooltip DOM element (vis-network & Leaflet accept elements -> never parsed as HTML). */
  W.tooltipNode = function (title, rows) {
    var box = W.el("div", {class: "wc-tooltip"});
    box.appendChild(W.el("b", {text: title}));
    (rows || []).slice(0, 8).forEach(function (r) {
      box.appendChild(W.el("div", {class: "wc-tt-row", text: r}));
    });
    return box;
  };

  /** Tooltip HTML string for echarts (which renders strings as HTML) – every value escaped. */
  W.tooltipHtml = function (title, rows) {
    var s = "<div class=\"wc-tooltip\"><b>" + W.escapeHtml(title) + "</b>";
    (rows || []).slice(0, 10).forEach(function (r) { s += "<div class=\"wc-tt-row\">" + W.escapeHtml(r) + "</div>"; });
    return s + "</div>";
  };

  W.status = function (msg) { var s = document.getElementById("wc-status"); if (s) { s.textContent = msg || ""; } };

  W.button = function (label, onclick, opts) {
    opts = opts || {};
    var b = W.el("button", {class: "wc-btn", type: "button", text: label, title: opts.title || label,
      "aria-label": opts.aria || opts.title || label, onclick: onclick});
    if (opts.pressed != null) { b.setAttribute("aria-pressed", opts.pressed ? "true" : "false"); }
    return b;
  };
  W.toolbar = function () { return document.getElementById("wc-toolbar"); };

  W.download = function (dataUrl, filename) {
    var a = W.el("a", {download: filename});
    a.href = dataUrl;  // data:/blob: URL produced locally from a canvas
    document.body.appendChild(a); a.click(); a.remove();
  };
  W.fileName = function (ext) {
    var base = (W.data && W.data.title || "visualisation").replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80);
    return (base || "visualisation") + "." + ext;
  };
  /** Download generated text (SVG, CSV, JSON) through a local blob: URL. */
  W.downloadText = function (content, mime, filename) {
    var url = URL.createObjectURL(new Blob([content], {type: mime}));
    W.download(url, filename);
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  };
  /** One CSV cell (RFC 4180 quoting).  Cells that a spreadsheet would run as a formula (leading =, +, -, @,
   * tab or CR; OWASP "CSV injection") are prefixed with an apostrophe, unless they are plain numbers. */
  W.csvCell = function (v) {
    var s = v == null ? "" : (typeof v === "object" ? JSON.stringify(v) : String(v));
    if (/^[=+\-@\t\r]/.test(s) && !/^[+-]?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(s)) { s = "'" + s; }
    return /[",\r\n]/.test(s) ? "\"" + s.replace(/"/g, "\"\"") + "\"" : s;
  };
  W.toCsv = function (columns, rows) {
    return [columns].concat(rows).map(function (r) { return r.map(W.csvCell).join(","); }).join("\r\n") + "\r\n";
  };
  /** Copy a canvas onto an opaque background and download it as PNG. */
  W.exportCanvas = function (canvas) {
    var c = document.createElement("canvas");
    c.width = canvas.width; c.height = canvas.height;
    var ctx = c.getContext("2d");
    ctx.fillStyle = W.css("--surface", "#fff"); ctx.fillRect(0, 0, c.width, c.height);
    ctx.drawImage(canvas, 0, 0);
    W.download(c.toDataURL("image/png"), W.fileName("png"));
  };

  W.empty = function (container, msg) {
    container.appendChild(W.el("div", {class: "wc-empty", text: msg || "No data to display."}));
  };

  /** Severity badge: tinted fill + coloured border + text in the normal text colour (WCAG AA in both
   * themes; a solid fill with white text fails 4.5:1 for low/medium/high). */
  W.sevBadge = function (sev) {
    var s = String(sev).toLowerCase();
    return W.el("span", {class: "wc-sev wc-sev-" + s, text: String(sev)});
  };

  /** Sortable table from columns + rows (all cells as text).  Returns a scrolling wrapper; pass
   * `opts.bare` to get just the <table> (several tables in one wrapper). */
  W.table = function (columns, rows, opts) {
    opts = opts || {};
    var table = W.tableEl(columns, rows, opts);
    if (opts.bare) { return table; }
    var wrap = W.el("div", {class: "wc-table-wrap"});
    if (opts.csv !== false) {
      wrap.appendChild(W.el("div", {class: "wc-table-tools"}, [W.button("CSV", function () {
        W.downloadText(W.toCsv(columns, rows), "text/csv;charset=utf-8", W.fileName("csv"));
      }, {title: "Download this table as CSV"})]));
    }
    wrap.appendChild(table);
    return wrap;
  };
  W.tableEl = function (columns, rows, opts) {
    opts = opts || {};
    var table = W.el("table", {class: "wc-table"});
    if (opts.caption) { table.appendChild(W.el("caption", {class: opts.visibleCaption ? "wc-caption" : "wc-visually-hidden", text: opts.caption})); }
    var thead = W.el("thead"), tr = W.el("tr"), tbody = W.el("tbody");
    var state = {col: -1, asc: true};
    function fill(data) {
      tbody.textContent = "";
      data.slice(0, opts.limit || 5000).forEach(function (row) {
        var r = W.el("tr");
        columns.forEach(function (_c, i) {
          var v = row[i];
          var td = W.el("td", {class: typeof v === "number" ? "num" : null});
          if (opts.severityColumn === i && typeof v === "string" && W.SEVERITIES.indexOf(v.toLowerCase()) >= 0) {
            td.appendChild(W.sevBadge(v));
          } else { td.appendChild(W.valueNode(v)); }
          r.appendChild(td);
        });
        tbody.appendChild(r);
      });
    }
    columns.forEach(function (c, i) {
      var th = W.el("th", {scope: "col", tabindex: "0", "aria-sort": "none", text: c});
      function sort() {
        state.asc = state.col === i ? !state.asc : true; state.col = i;
        Array.prototype.forEach.call(tr.children, function (x) { x.setAttribute("aria-sort", "none"); });
        th.setAttribute("aria-sort", state.asc ? "ascending" : "descending");
        var sorted = rows.slice().sort(function (a, b) {
          var x = a[i], y = b[i];
          if (typeof x === "number" && typeof y === "number") { return state.asc ? x - y : y - x; }
          x = W.fmt(x).toLowerCase(); y = W.fmt(y).toLowerCase();
          return state.asc ? x.localeCompare(y) : y.localeCompare(x);
        });
        fill(sorted);
      }
      th.onclick = sort;
      th.onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); sort(); } };
      tr.appendChild(th);
    });
    thead.appendChild(tr); table.appendChild(thead); table.appendChild(tbody);
    fill(rows);
    if (rows.length > (opts.limit || 5000)) {
      table.appendChild(W.el("tfoot", null, [W.el("tr", null, [W.el("td", {colspan: String(columns.length),
        text: "Showing " + (opts.limit || 5000) + " of " + rows.length + " rows (CSV contains all rows)."})])]));
    }
    return table;
  };

  /** Toolbar toggle that overlays `main` with a data table (text alternative for every chart).
   * `build()` returns the table node (built lazily). */
  W.tableToggle = function (main, build, opts) {
    opts = opts || {};
    var btn = W.button(opts.label || "Table", function () {
      var on = btn.getAttribute("aria-pressed") !== "true";
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      var existing = main.querySelector(":scope > .wc-table-wrap");
      if (existing) { existing.remove(); }
      if (on) {
        var t = build();
        main.appendChild(t);
        var first = t.querySelector("th"); if (first && opts.focus !== false) { first.focus(); }
      }
    }, {pressed: false, title: opts.title || "Show the data as a table"});
    (opts.into || W.toolbar()).appendChild(btn);
    return btn;
  };

  W.resizeAll = function () {
    W.instances.forEach(function (inst) {
      try { if (inst.resize) { inst.resize(); } } catch (e) { /* ignore */ }
    });
  };

  W.applyTheme = function (theme) {
    if (theme === "dark" || theme === "light") { document.documentElement.setAttribute("data-theme", theme); }
    else { document.documentElement.removeAttribute("data-theme"); }
  };

  W.boot = function () {
    var data = W.data = W.readJSON("wcviz-data") || {};
    W.applyTheme(data.theme);
    W.motion = !W.reducedMotion();
    document.getElementById("wc-title").textContent = data.title || "";
    var main = document.getElementById("wc-main");
    if (data.description) { main.setAttribute("aria-description", data.description); }
    var renderer = W.renderers[data.kind];
    if (!renderer) { W.empty(main, "Unknown visualisation type."); return; }
    try {
      renderer(main, data.payload || {}, data);
    } catch (e) {
      W.errors.push(String(e && e.message));
      main.textContent = "";
      W.empty(main, "Could not render visualisation: " + (e && e.message));
      if (global.console) { console.error(e); }
    }
    var t;
    global.addEventListener("resize", function () { clearTimeout(t); t = setTimeout(W.resizeAll, 80); });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") { W.hideDetails(); } });
    if (data.theme === "auto" && global.matchMedia) {
      // Canvas-based charts read colours at render time: re-render when the OS theme flips.
      var mq = global.matchMedia("(prefers-color-scheme: dark)");
      var onChange = function () { global.location.reload(); };
      if (mq.addEventListener) { mq.addEventListener("change", onChange); } else if (mq.addListener) { mq.addListener(onChange); }
    }
    W.ready = true;
  };
})(window);
