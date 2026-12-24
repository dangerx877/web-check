# 15 – Visualisations (`webcheck_pro/viz/`)

## Tools and references studied
- Maltego graph views (entity type legend, "select neighbours", collapse/expand of entity groups, large-graph
  guidance), product documentation at docs.maltego.com.
- SpiderFoot web UI graph (sigma.js graph of entities, type filtering) – github.com/smicallef/spiderfoot (MIT).
- OpenCTI dashboards (widget grid, per-widget tables/lists) – github.com/OpenCTI-Platform/opencti.
- vis-network documentation for physics solvers, stabilisation, clustering (`network.cluster`,
  `openCluster`, `findNode`) and `hideEdgesOnZoom` – visjs.github.io/vis-network.
- ECharts `aria` component (generated descriptions, decal patterns) and SVG renderer `renderToSVGString`.
- WCAG 2.2 (1.4.3 text contrast, 1.4.11 non-text contrast, 1.1.1 text alternatives, 2.1.1 keyboard);
  OWASP "CSV Injection"; RFC 6125 wildcard matching; RFC 4180 CSV.
- The bundled data-viz palette validator (run on our palettes, see findings).

No code or data was copied from those projects.

## Findings
| # | Severity | Finding | Status |
|---|----------|---------|--------|
| 1 | High | Severity colours: `high` (#f0883e) vs `medium` (#d29922) ΔE 1.5 for deuteranopes and 7.0 for normal vision (validator FAIL). Timeline and map encoded severity by colour only. | Improved: timeline marks now use a shape per severity (triangle/diamond/square/circle/ring) with a matching legend; map got a severity legend and severity in tooltips/popups; badges carry a shaped dot plus text. Hues kept for desktop-GUI consistency. |
| 2 | High | Severity badges: white text on low/medium/high fills = 3.75 / 2.52 / 2.53:1 (fails AA). | Fixed: tinted badge, coloured border + shape dot, text in `--text` (≥4.5:1, tested in-browser). |
| 3 | Medium | Dark theme: white on pressed buttons 3.75:1; KPI "up" green 3.22:1 on white; light link on `--raised` 4.45:1; control borders 1.4:1 (1.4.11). | Fixed: `--accent-strong`, `--good`, `--link`, `--control-border` tokens; unit test checks every pair in both themes. |
| 4 | Medium | Heatmap cell label colour used a luma guess, not WCAG contrast. | Fixed (`W.readableText`). |
| 5 | Medium | No text alternative for graphs, ownership tree, map or dashboard chart widgets. | Fixed: Table views (nodes + edges, tree with path, locations, per-widget tables) with CSV export. |
| 6 | Medium | Graph keyboard access only panned/zoomed; nodes unreachable without a mouse. | Fixed: `N`/`P` (`]`/`[`) step through nodes (by degree), announced via the status live region; `Enter` opens details; `0` fits. |
| 7 | Medium | Graphs >600 nodes used forceAtlas2 + smooth edges; no aggregation above thousands of nodes. | Fixed: Barnes-Hut, straight edges, label draw threshold, `hideEdgesOnZoom` >2,500, progress status, physics frozen after stabilisation; Python `aggregate_graph` folds the least-connected nodes beyond `max_nodes` (default 5,000) into per-type summary nodes with counts/examples and merged weighted edges. 6,543-node test graph renders and freezes in the headless test. |
| 8 | Low | Dashboard graph widget overwrote the page status line; topology (physics off) never showed a status. | Fixed. |
| 9 | Low | Only PNG export. | Added SVG export for graphs (built from layout) and ECharts charts (SVG renderer off-screen); map remains without export. |
| 10 | Low | Search only matched labels. | Labels first; falls back to ids and detail values. |
| 11 | Low | No neighbourhood focus / grouping. | Click highlights the 1-hop neighbourhood (≤3,000 nodes); Cluster toggle groups nodes by type (double-click expands). |
| 12 | Low | No helper to build the domain → subdomain → IP → ASN → certificate graph. | Added `topology_from_inventory` (A/AAAA, CNAME, NS, MX, ASN, ports, certificates linked by SAN with RFC 6125 wildcard rules; only facts passed in). |
| 13 | Low | ECharts `aria` not enabled; no reduced-motion or forced-colours support. | Enabled aria descriptions + optional decal "Patterns" toggle; `prefers-reduced-motion` disables animations; `forced-colors` rules. |
| 14 | Info | Light categorical slots 2–5 are below 3:1 on white (validator WARN). | Mitigated: node rings in a text-tinted step, labels on every node, table views (relief rule). |

CSP unchanged (hash-only scripts, `connect-src 'none'`); downloads use local `blob:` URLs. CSV cells starting
with `= + - @ TAB CR` (except plain numbers) get a leading apostrophe.

## Changes
- `viz/graph.py`: `aggregate_graph`, `DEFAULT_MAX_RENDER_NODES`, `max_nodes` on graph/topology builders,
  `topology_from_inventory`, certificate level 2.
- `viz/assets/graph.js` (rewritten), `charts.js`, `map.js`, `dashboard.js`, `common.js`, `base.css`.
- `viz/__init__.py`: new exports.

## Tests
- `tests/viz/test_viz_improvements.py` (17 tests): aggregation, id collisions, inventory topology and
  wildcard matching, WCAG contrast of theme tokens (both themes), CSP, and Playwright checks via
  `tests/viz/browser_features.js` (keyboard stepping, tables, SVG/CSV downloads, CSV-injection guard,
  clustering, 6.5k-node aggregation + freeze, ECharts aria label, dashboard widget tables, badge contrast).
- All 126 tests in `tests/viz` pass; screenshots reviewed before and after.

## Follow-ups (not done)
- Map export (PNG/SVG) and a severity/density heat layer for the map.
- Consider re-stepping `SEVERITY_COLORS` (shared with the desktop GUI) to a CVD-separable set; needs GUI agreement.
- Time-slider filtering of the graph by first/last-seen dates; graph "expand neighbours" on demand.
- Big graphs with one dominant type still render as a dense blob; a degree-based or community aggregation
  option (e.g. per-parent "N more subdomains") would read better.

## Suggested shared-doc updates
- ARCHITECTURE/README viz section: mention `max_nodes` aggregation, `topology_from_inventory`, Table/CSV/SVG
  buttons and keyboard shortcuts (N/P/Enter/0).

## Issues outside my area
- None found.

## Dependencies
- None added.
