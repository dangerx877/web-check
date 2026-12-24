"""Geographic map of business locations / server geolocation (Leaflet)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from ._core import (VizError, clean_value, normalize_severity, number, render_page, safe_http_url, text,
                    tile_csp_source)
from .graph import safe_color

#: Default online tile layer.  OpenStreetMap's tile usage policy applies (fair use, attribution required,
#: no bulk download); configure your own tile server for heavy use.
DEFAULT_TILE_URL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
DEFAULT_TILE_ATTRIBUTION = "\u00a9 OpenStreetMap contributors"
MAX_POINTS = 50_000


def normalize_points(points: Iterable[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Point: ``{"lat", "lon"|"lng", "label", "category"?, "severity"?, "address"?, "url"?, "details"?}``.
    Points with missing/out-of-range coordinates are skipped and counted."""
    out: list[dict[str, Any]] = []
    skipped = 0
    for p in points:
        if not isinstance(p, Mapping):
            raise VizError("points must be mappings")
        lat = number(p.get("lat", p.get("latitude")))
        lon = number(p.get("lon", p.get("lng", p.get("longitude"))))
        if lat is None or lon is None or not (-90 <= lat <= 90) or not (-180 <= lon <= 180):
            skipped += 1
            continue
        pt: dict[str, Any] = {"lat": lat, "lon": lon,
                              "label": text(p.get("label", p.get("name")), f"{lat:.4f}, {lon:.4f}")[:300]}
        if p.get("category") is not None:
            pt["category"] = text(p["category"])[:100]
        sev = normalize_severity(p.get("severity"))
        if sev:
            pt["severity"] = sev
        if p.get("address") is not None:
            pt["address"] = text(p["address"])[:500]
        url = safe_http_url(p.get("url"))
        if url:
            pt["url"] = url
        r = number(p.get("radius"))
        if r is not None:
            pt["radius"] = max(3.0, min(30.0, r))
        if isinstance(p.get("details"), Mapping) and p["details"]:
            pt["details"] = clean_value(p["details"])
        out.append(pt)
        if len(out) > MAX_POINTS:
            raise VizError(f"too many points (> {MAX_POINTS})")
    return out, skipped


def map_payload(points, *, clusters=True, popups=True, tile_url=DEFAULT_TILE_URL,
                tile_attribution=DEFAULT_TILE_ATTRIBUTION, tile_subdomains="abc", offline=False, zoom=None,
                colors=None, max_zoom=19) -> tuple[dict[str, Any], list[str]]:
    pts, skipped = normalize_points(points)
    hosts: list[str] = []
    src = tile_csp_source(tile_url) if tile_url else None
    if src:
        hosts.append(src)
    if not isinstance(tile_subdomains, str) or not tile_subdomains.isalnum():
        raise VizError("tile_subdomains must be alphanumeric, e.g. 'abc'")
    opts: dict[str, Any] = {"clusters": bool(clusters), "popups": bool(popups), "offline": bool(offline) or not tile_url,
                            "max_zoom": int(max(1, min(22, max_zoom)))}
    if tile_url:
        opts.update({"tile_url": tile_url, "tile_attribution": text(tile_attribution)[:300],
                     "tile_subdomains": tile_subdomains})
    if zoom is not None:
        opts["zoom"] = int(max(1, min(22, zoom)))
    payload: dict[str, Any] = {"points": pts, "skipped": skipped, "options": opts}
    if colors:
        payload["colors"] = {text(k)[:100]: v for k, v in colors.items() if safe_color(v)}
    return payload, hosts


def build_map_html(points: Iterable[Mapping[str, Any]], *, title: str = "Locations", clusters: bool = True,
                   popups: bool = True, tile_url: str | None = DEFAULT_TILE_URL,
                   tile_attribution: str = DEFAULT_TILE_ATTRIBUTION, tile_subdomains: str = "abc",
                   offline: bool = False, zoom: int | None = None, colors: Mapping[str, str] | None = None,
                   theme: str = "auto", inline: bool = True, asset_base: str | None = None) -> str:
    """Interactive map with category layers, marker clustering, tooltips and popups.

    Online tiles come from ``tile_url`` (default OpenStreetMap; its host is added to the CSP ``img-src``);
    an offline Natural Earth countries outline is always embedded and used when ``offline=True``,
    ``tile_url=None``, or automatically when tiles fail to load.
    """
    payload, hosts = map_payload(points, clusters=clusters, popups=popups, tile_url=tile_url,
                                 tile_attribution=tile_attribution, tile_subdomains=tile_subdomains,
                                 offline=offline, zoom=zoom, colors=colors)
    return render_page(kind="map", title=title, payload=payload, libs=["leaflet"], theme=theme, inline=inline,
                       asset_base=asset_base, img_hosts=hosts, basemap=True)
