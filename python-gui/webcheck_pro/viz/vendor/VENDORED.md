# Vendored third-party assets

These files are shipped with WebCheck Pro so visualisations work fully offline (no CDN at runtime).
Only the minified distribution files and their licence texts are included. Source maps were removed
(the trailing `//# sourceMappingURL=` comment line was deleted; no other modification).

| Library | Version | Licence | Source (npm tarball) | Files |
|---|---|---|---|---|
| vis-network | 10.3.7 | Apache-2.0 OR MIT (dual) | `https://registry.npmjs.org/vis-network/-/vis-network-10.3.7.tgz` | `vis-network/vis-network.min.js` (from `standalone/umd/`), `LICENSE-APACHE-2.0`, `LICENSE-MIT` |
| echarts (Apache ECharts) | 6.1.0 | Apache-2.0 | `https://registry.npmjs.org/echarts/-/echarts-6.1.0.tgz` | `echarts/echarts.min.js` (from `dist/`), `LICENSE`, `NOTICE` |
| leaflet | 1.9.4 | BSD-2-Clause | `https://registry.npmjs.org/leaflet/-/leaflet-1.9.4.tgz` | `leaflet/leaflet.js`, `leaflet/leaflet.css`, `LICENSE` |
| leaflet.markercluster | 2.0.0 | MIT | `https://registry.npmjs.org/leaflet.markercluster/-/leaflet.markercluster-2.0.0.tgz` | `leaflet.markercluster-global.js` (the no-modules build for Leaflet 1.9's global `L`), `MarkerCluster.Default.css`; `MIT-LICENCE.txt` from the v2.0.0 git tag (the npm tarball has none) |
| Natural Earth 1:110m Admin 0 – Countries | master (5.x) | Public domain | `https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson` | `naturalearth/ne_110m_countries.geojson`, `LICENSE.md` |

The Natural Earth GeoJSON was reduced from 839 KB to ~174 KB: all properties except `name` (from `NAME`)
and `iso_a3` (from `ISO_A3`) were dropped, coordinates rounded to 2 decimals (~1 km) and consecutive
duplicate points removed. It is used as the offline map base layer ("Made with Natural Earth").

Leaflet's CSS references to `images/*.png` are replaced with `none` at render time (markers are drawn as
vector circles; the layer control is always expanded), so no image files are vendored.

## SHA-256 of the shipped files

```
0b565208802a60ae95e082132e7334620c50681cf1e50ba7ff5500ef23a7a034  vis-network/vis-network.min.js
b66b25aeb4df84e33199dc21694014d336d222cbd9deb0e5a7c14bd6aa0d0fd0  echarts/echarts.min.js
dc71f8a6880bc3ca1bd9fa8dc5f1af48c702dc510b0a78240a07c5feed7ce935  leaflet/leaflet.js
17f941c46bbac5b03137dd6817752630119d1302daef5cc7d2daa7b72e82ae3e  leaflet.markercluster/leaflet.markercluster-global.js
2bc8e7266cc80f5e81c2752c3e554b383213ceb04e05ec994a6f00fb695e4577  naturalearth/ne_110m_countries.geojson
```

## Updating

1. `npm pack <lib>@<version>` in an empty directory; extract; copy only the files listed above.
2. Delete the `//# sourceMappingURL=` line; update this table and the hashes.
3. Run `python -m pytest tests/viz` (includes headless-browser rendering and CSP checks).

Packaging note: these files (and `../assets/*`) must be included as package data
(`[tool.setuptools.package-data] "webcheck_pro.viz" = ["assets/*", "vendor/*/*", "vendor/*.md"]`) and in
the PyInstaller spec (`datas`).
