"""Shared page builder for the visualisations.

Security model (all data is treated as hostile):

* Data is embedded **only** as JSON inside ``<script type="application/json">`` blocks, with ``<``,
  ``>``, ``&`` and U+2028/U+2029 escaped, then read with ``JSON.parse`` in the page.  No data value is
  ever interpolated into HTML or JavaScript source on the Python side (the page title is HTML-escaped).
* A strict Content-Security-Policy is emitted per document: ``default-src 'none'``; scripts are allowed
  only by the SHA-256 hash of each inline script (no ``'unsafe-inline'``/``'unsafe-eval'`` for scripts);
  ``connect-src 'none'``; images only from ``data:``/``blob:`` and explicitly configured tile hosts.
* The JavaScript side builds every DOM node from data with ``textContent`` and only turns ``http``/
  ``https`` URLs into links.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import html
import json
import math
import re
from collections.abc import Iterable, Mapping
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PKG_DIR = Path(__file__).resolve().parent
VENDOR_DIR = PKG_DIR / "vendor"
ASSETS_DIR = PKG_DIR / "assets"

THEMES = ("dark", "light", "auto")

#: Severity colours shared with the desktop GUI.
SEVERITY_COLORS: dict[str, str] = {
    "info": "#6e7781",
    "low": "#2f81f7",
    "medium": "#d29922",
    "high": "#f0883e",
    "critical": "#da3633",
}
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

#: Colour-vision-deficiency validated categorical palette (fixed order, never cycled past 8:
#: further categories fold into a neutral grey).
CATEGORICAL_LIGHT = ("#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647")
CATEGORICAL_DARK = ("#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263")

# Vendored libraries: served inline (default) or by relative/absolute URL.
LIB_SCRIPTS: dict[str, tuple[str, ...]] = {
    "vis-network": ("vis-network/vis-network.min.js",),
    "echarts": ("echarts/echarts.min.js",),
    "leaflet": ("leaflet/leaflet.js", "leaflet.markercluster/leaflet.markercluster.js"),
}
LIB_STYLES: dict[str, tuple[str, ...]] = {
    "leaflet": ("leaflet/leaflet.css", "leaflet.markercluster/MarkerCluster.css",
                "leaflet.markercluster/MarkerCluster.Default.css"),
}
BASEMAP_FILE = "naturalearth/ne_110m_countries.geojson"

_HOST_RE = re.compile(r"^(\*\.)?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*(:\d{1,5})?$")
MAX_STRING = 20_000  # characters per string value; longer values are truncated


class VizError(ValueError):
    """Raised for invalid visualisation input."""


# --------------------------------------------------------------------------------------------- data

def clean_value(value: Any, *, depth: int = 0) -> Any:
    """Convert arbitrary Python data into JSON-safe primitives (bounded, NaN-free)."""
    if depth > 12:
        if isinstance(value, Mapping):
            return f"{{… {len(value)} keys}}"
        if isinstance(value, (list, tuple, set, frozenset)):
            return f"[… {len(value)} items]"
        return value[:MAX_STRING] if isinstance(value, str) else type(value).__name__
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) < 2**53 else str(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return value[:MAX_STRING]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(k)[:500]: clean_value(v, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)) or (
            isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray))):
        return [clean_value(v, depth=depth + 1) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:MAX_STRING]).decode("utf-8", "replace")
    if hasattr(value, "value") and isinstance(getattr(value, "value"), (str, int)):  # enums
        return clean_value(value.value, depth=depth + 1)
    return str(value)[:MAX_STRING]


def text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if hasattr(value, "value") and isinstance(getattr(value, "value"), (str, int)) and not isinstance(value, (str, int)):
        value = value.value
    return str(value)[:MAX_STRING]


def number(value: Any, default: float | None = None) -> float | None:
    if isinstance(value, bool):
        return float(value)
    try:
        f = float(value)
    except (TypeError, ValueError):
        return default
    return f if math.isfinite(f) else default


def json_for_script(obj: Any) -> str:
    """Serialise *obj* for embedding inside ``<script type="application/json">``.

    ``ensure_ascii`` escapes U+2028/U+2029 and every other non-ASCII character; ``<``, ``>`` and ``&``
    become ``\\u003c``/``\\u003e``/``\\u0026`` so neither ``</script>`` nor ``<!--`` can appear.
    """
    s = json.dumps(clean_value(obj), ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    return (s.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def normalize_severity(value: Any) -> str | None:
    """Map severity names / numbers / CVSS scores to one of :data:`SEVERITY_ORDER`."""
    if value is None:
        return None
    if hasattr(value, "name") and not isinstance(value, str):  # enum (e.g. core.models.Severity)
        name = str(getattr(value, "name")).lower()
        if name in SEVERITY_COLORS:
            return name
        value = getattr(value, "value", value)
    if isinstance(value, str):
        v = value.strip().lower()
        aliases = {"informational": "info", "none": "info", "moderate": "medium", "important": "high",
                   "severe": "critical", "warning": "medium", "warn": "medium"}
        v = aliases.get(v, v)
        if v in SEVERITY_COLORS:
            return v
        f = number(v)
        if f is None:
            return None
        value = f
    f = number(value)
    if f is None:
        return None
    if isinstance(value, int) and 0 <= value <= 4:
        return SEVERITY_ORDER[value]
    # CVSS-style score
    if f >= 9.0:
        return "critical"
    if f >= 7.0:
        return "high"
    if f >= 4.0:
        return "medium"
    if f > 0.0:
        return "low"
    return "info"


def safe_http_url(value: Any) -> str | None:
    """Return *value* if it is an absolute http(s) URL without credentials, else ``None``."""
    if not isinstance(value, str) or len(value) > 4096:
        return None
    v = value.strip()
    try:
        parts = urlsplit(v)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc or parts.username or parts.password:
        return None
    if any(ord(c) < 0x21 for c in v):
        return None
    return v


# ---------------------------------------------------------------------------------------- assets

@functools.lru_cache(maxsize=None)
def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def vendor_text(rel: str) -> str:
    return _read(VENDOR_DIR / rel)


def asset_text(name: str) -> str:
    return _read(ASSETS_DIR / name)


@functools.lru_cache(maxsize=None)
def _leaflet_css_clean(rel: str) -> str:
    # Strip image references (we only use vector markers; avoids blocked-image noise under CSP).
    css = vendor_text(rel)
    return re.sub(r"url\((?!data:)[^)]*\)", "none", css)


def _script_safe(code: str) -> str:
    """Make arbitrary (trusted) JS safe to place between ``<script>`` tags."""
    return re.sub(r"</(script)", r"<\\/\1", code, flags=re.IGNORECASE).replace("<!--", "<\\!--")


def sha256_source(code: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(code.encode("utf-8")).digest()).decode("ascii") + "'"


def tile_csp_source(tile_url: str | None) -> str | None:
    """CSP host-source for a Leaflet tile template URL (``https://{s}.tile.example/{z}/{x}/{y}.png``)."""
    if not tile_url:
        return None
    parts = urlsplit(tile_url.replace("{s}", "a").replace("{z}", "0").replace("{x}", "0").replace("{y}", "0")
                     .replace("{r}", ""))
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise VizError(f"tile_url must be an http(s) URL template: {tile_url!r}")
    host = urlsplit(tile_url).netloc.split("@")[-1]
    host = host.replace("{s}.", "*.").replace("{s}", "*")
    if not _HOST_RE.match(host):
        raise VizError(f"unsupported tile host: {host!r}")
    return f"{parts.scheme}://{host}"


def resolve_theme(theme: str) -> str:
    theme = (theme or "auto").lower()
    if theme not in THEMES:
        raise VizError(f"theme must be one of {THEMES}")
    return theme


# ------------------------------------------------------------------------------------------ page

def render_page(*, kind: str, title: str, payload: Mapping[str, Any], libs: Iterable[str] = (),
                theme: str = "auto", inline: bool = True, asset_base: str | None = None,
                img_hosts: Iterable[str] = (), extra_json: Mapping[str, Any] | None = None,
                basemap: bool = False, description: str | None = None) -> str:
    """Assemble a complete, self-contained HTML document.

    :param kind: renderer name registered by the page scripts (``graph``, ``tree``, ``map``...).
    :param payload: JSON-serialisable data for the renderer (embedded safely).
    :param libs: vendored libraries required (keys of :data:`LIB_SCRIPTS`).
    :param inline: inline the vendored libraries (single offline file).  With ``inline=False`` they
        are referenced from *asset_base* (default: the ``file://`` URI of the vendor directory).
    :param img_hosts: extra CSP ``img-src`` sources (map tile hosts).
    """
    theme = resolve_theme(theme)
    libs = [lib for lib in dict.fromkeys(libs)]
    for lib in libs:
        if lib not in LIB_SCRIPTS:
            raise VizError(f"unknown library {lib!r}")
    title_s = text(title, "Visualisation")[:300]

    data = {"kind": kind, "title": title_s, "theme": theme, "description": text(description)[:2000] or None,
            "payload": payload}
    json_blocks = [("wcviz-data", json_for_script(data))]
    if basemap:
        json_blocks.append(("wcviz-basemap", json_for_script(json.loads(vendor_text(BASEMAP_FILE)))))
    for key, value in (extra_json or {}).items():
        json_blocks.append((f"wcviz-{key}", json_for_script(value)))

    script_hashes: list[str] = []
    script_tags: list[str] = []
    script_src_extra: list[str] = []

    def add_inline(code: str) -> None:
        code = _script_safe(code)
        script_hashes.append(sha256_source(code))
        script_tags.append(f"<script>{code}</script>")

    if inline:
        for lib in libs:
            for rel in LIB_SCRIPTS[lib]:
                add_inline(vendor_text(rel))
    else:
        base = asset_base if asset_base is not None else VENDOR_DIR.as_uri()
        base = base.rstrip("/") + "/"
        parts = urlsplit(base)
        if parts.scheme in ("http", "https"):
            src = f"{parts.scheme}://{parts.netloc}"
            if not _HOST_RE.match(parts.netloc):
                raise VizError("invalid asset_base host")
            script_src_extra.append(src)
        elif parts.scheme == "file":
            script_src_extra.append("file:")
        else:  # relative path, resolved against the document
            script_src_extra.append("'self'")
        # Subresource Integrity only works for CORS-enabled (http/https) loads, not file: URLs.
        use_sri = parts.scheme in ("http", "https")
        for lib in libs:
            for rel in LIB_SCRIPTS[lib]:
                attrs = ""
                if use_sri:
                    hash_ = hashlib.sha384((VENDOR_DIR / rel).read_bytes()).digest()
                    attrs = ' crossorigin="anonymous" integrity="sha384-' + base64.b64encode(hash_).decode("ascii") + '"'
                script_tags.append(f'<script src="{html.escape(base + rel, quote=True)}"{attrs}></script>')
    for name in ("common.js", "graph.js", "charts.js", "map.js", "dashboard.js"):
        add_inline(asset_text(name))
    add_inline("WCViz.boot();")

    styles = []
    for lib in libs:
        for rel in LIB_STYLES.get(lib, ()):
            styles.append(_leaflet_css_clean(rel))
    styles.append(asset_text("base.css"))  # last, so theme overrides win

    img_src = ["data:", "blob:"]
    for h in img_hosts:
        if h and h not in img_src:
            img_src.append(h)
    csp = "; ".join([
        "default-src 'none'",
        "script-src " + " ".join(script_hashes + script_src_extra),
        "style-src 'unsafe-inline'",
        "img-src " + " ".join(img_src),
        "font-src data:",
        "connect-src 'none'",
        "frame-src 'none'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
    ])
    data_theme = "" if theme == "auto" else f' data-theme="{theme}"'
    head = (
        "<!DOCTYPE html>\n"
        f'<html lang="en"{data_theme}>\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{html.escape(csp, quote=True)}">\n'
        '<meta name="referrer" content="no-referrer">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="generator" content="WebCheck Pro viz">\n'
        f"<title>{html.escape(title_s)}</title>\n"
        + "".join(f"<style>{s}</style>\n" for s in styles)
        + "</head>\n"
    )
    body = (
        f'<body class="wcviz wcviz-{html.escape(kind, quote=True)}">\n'
        '<div class="wc-app">\n'
        '<header class="wc-header"><h1 class="wc-title" id="wc-title"></h1>'
        '<div class="wc-toolbar" id="wc-toolbar" role="toolbar" aria-label="Visualisation controls"></div>'
        '</header>\n'
        '<div class="wc-body"><main class="wc-main" id="wc-main" aria-label="Visualisation"></main>'
        '<aside class="wc-details" id="wc-details" aria-live="polite" aria-label="Details" hidden></aside>'
        '</div>\n<div class="wc-status" id="wc-status" role="status"></div>\n</div>\n'
        + "".join(f'<script type="application/json" id="{bid}">{js}</script>\n' for bid, js in json_blocks)
        + "\n".join(script_tags)
        + "\n</body>\n</html>\n"
    )
    return head + body


def extract_csp(html_doc: str) -> str | None:
    """Return the CSP string of a generated document (helper for tests / API consumers)."""
    m = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)"', html_doc)
    return html.unescape(m.group(1)) if m else None


def inline_scripts(html_doc: str) -> list[str]:
    """Bodies of executable inline ``<script>`` elements (no ``type``/``src``)."""
    return re.findall(r"<script>(.*?)</script>", html_doc, flags=re.DOTALL)
