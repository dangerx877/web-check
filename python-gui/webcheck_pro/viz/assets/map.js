/* Map renderer (Leaflet + markercluster) with an offline Natural Earth base layer. */
(function (global) {
  "use strict";
  var W = global.WCViz;

  W.renderers.map = function (main, payload) {
    if (typeof global.L === "undefined") { W.empty(main, "Map library unavailable."); return; }
    var o = payload.options || {};
    var points = payload.points || [];
    var host = W.el("div", {class: "wc-canvas", role: "region", tabindex: "0",
      "aria-label": "Map with " + points.length + " locations. Use arrow keys to pan, plus and minus to zoom."});
    main.appendChild(host);
    var map = L.map(host, {worldCopyJump: true, minZoom: 1, maxZoom: o.max_zoom || 18, zoomControl: true,
      keyboard: true, preferCanvas: points.length > 2000, attributionControl: true});
    map.attributionControl.setPrefix(false);
    W.map = map;
    W.instances.push({resize: function () { map.invalidateSize(); }});

    // Offline base layer: Natural Earth 110m countries (public domain).
    var countries = W.readJSON("wcviz-basemap");
    var offline = L.layerGroup();
    if (countries) {
      var land = W.css("--map-land"), stroke = W.css("--border");
      L.geoJSON(countries, {interactive: false, style: function () {
        return {color: stroke, weight: 0.8, fillColor: land, fillOpacity: 1};
      }}).addTo(offline);
      offline.getAttribution = function () { return "Natural Earth (public domain)"; };
    }
    var bases = {};
    var online = null;
    if (o.tile_url) {
      online = L.tileLayer(o.tile_url, {maxZoom: o.max_zoom || 19, attribution: o.tile_attribution || "",
        subdomains: o.tile_subdomains || "abc", crossOrigin: false, referrerPolicy: "no-referrer"});
      bases[o.tile_name || "Online map"] = online;
    }
    bases["Offline outline"] = offline;
    var useOffline = !online || o.offline;
    (useOffline ? offline : online).addTo(map);
    if (online) {
      var loaded = 0, failed = 0, switched = false;
      online.on("tileload", function () { loaded++; });
      online.on("tileerror", function () {
        failed++;
        if (!switched && loaded === 0 && failed >= 4 && map.hasLayer(online)) {
          switched = true;
          map.removeLayer(online); offline.addTo(map);
          var note = W.el("div", {class: "wc-notice", role: "status", text: "Map tiles unavailable \u2013 showing offline outline"});
          main.appendChild(note); setTimeout(function () { note.remove(); }, 6000);
        }
      });
    }

    var cats = [];
    points.forEach(function (p) { var c = p.category || "Location"; if (cats.indexOf(c) < 0) { cats.push(c); } });
    var colors = W.categoryColors(cats, payload.colors || {});
    var useCluster = o.clusters !== false && typeof L.markerClusterGroup === "function";
    var accent = W.css("--c1");
    var overlays = {}, groups = {};
    cats.forEach(function (c) {
      groups[c] = useCluster ? L.markerClusterGroup({showCoverageOnHover: false, maxClusterRadius: 50, chunkedLoading: true,
        iconCreateFunction: function (cl) {
          var n = cl.getChildCount(), size = n < 10 ? 32 : n < 100 ? 38 : 46;
          var div = document.createElement("div");
          div.className = "wc-cluster";
          div.style.width = div.style.height = size + "px";
          div.style.background = colors[c] || accent;
          div.textContent = String(n);
          return L.divIcon({html: div, className: "", iconSize: [size, size]});
        }}) : L.layerGroup();
      groups[c].addTo(map);
      overlays[c] = groups[c];
    });
    var bounds = [];
    var sevUsed = {};
    points.forEach(function (p) {
      var c = p.category || "Location";
      var col = p.severity ? W.sevColor(p.severity) : colors[c];
      if (p.severity) { sevUsed[p.severity] = 1; }
      var m = L.circleMarker([p.lat, p.lon], {radius: p.radius || 8, color: W.css("--surface"), weight: 2,
        fillColor: col, fillOpacity: 0.92, keyboard: true});
      var rows = [c];
      if (p.severity) { rows.push("Severity: " + p.severity); }
      if (p.address) { rows.push(p.address); }
      m.bindTooltip(W.tooltipNode(p.label, rows), {direction: "top", offset: [0, -6]});
      if (o.popups !== false) {
        var box = W.el("div", {class: "wc-tooltip"});
        box.appendChild(W.el("b", {text: p.label}));
        var f = {Category: c, Coordinates: p.lat.toFixed(5) + ", " + p.lon.toFixed(5)};
        if (p.severity) { f.Severity = p.severity; }
        if (p.address) { f.Address = p.address; }
        var url = W.safeUrl(p.url); if (url) { f.URL = url; }
        Object.keys(p.details || {}).forEach(function (k) { f[k] = p.details[k]; });
        box.appendChild(W.detailsList(f));
        m.bindPopup(box, {maxWidth: 360});
      }
      m.addTo(groups[c]);
      bounds.push([p.lat, p.lon]);
    });
    if (bounds.length === 1) { map.setView(bounds[0], o.zoom || 10); }
    else if (bounds.length) { map.fitBounds(bounds, {padding: [30, 30], maxZoom: o.zoom || 12}); }
    else { map.setView([20, 0], 2); }
    var overlayLabels = {};
    cats.forEach(function (c) {
      var span = document.createElement("span");
      var sw = W.el("span", {class: "wc-swatch round", style: "display:inline-block;vertical-align:middle;margin-right:4px;background:" + colors[c]});
      span.appendChild(sw); span.appendChild(document.createTextNode(c));
      // Leaflet's layer control inserts names with innerHTML: pass serialised, escaped markup only.
      overlayLabels[span.outerHTML] = overlays[c];
    });
    L.control.layers(bases, overlayLabels, {collapsed: false, position: "topright"}).addTo(map);
    L.control.scale({imperial: false}).addTo(map);
    // Severity colours override category colours on markers: say so in a legend (was missing).
    var sevItems = W.SEVERITIES.slice().reverse().filter(function (s) { return sevUsed[s]; }).map(function (s) {
      return {label: s, color: W.sevColor(s), round: true};
    });
    if (sevItems.length) { W.legendBox(main, "Marker colour = severity", sevItems).classList.add("wc-legend-map"); }
    W.status(points.length + " location" + (points.length === 1 ? "" : "s") + (payload.skipped ? " \u00b7 " + payload.skipped + " without valid coordinates skipped" : ""));
    W.toolbar().appendChild(W.button("Fit", function () {
      if (bounds.length) { map.fitBounds(bounds, {padding: [30, 30]}); }
    }, {title: "Zoom to all locations"}));
    // Text alternative: every location as a sortable table (with CSV export).
    W.tableToggle(main, function () {
      return W.table(["Location", "Category", "Severity", "Latitude", "Longitude", "Address", "URL"], points.map(function (p) {
        return [p.label, p.category || "Location", p.severity || "", p.lat, p.lon, p.address || "", p.url || ""];
      }), {caption: "Locations", severityColumn: 2});
    }, {title: "Show locations as a table"});
  };
})(window);
