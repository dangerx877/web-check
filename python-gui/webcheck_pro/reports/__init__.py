"""Report exporters: JSON, self-contained HTML and Markdown.

All functions accept a ScanReport or the dict produced by ScanReport.to_dict().
"""

from __future__ import annotations

import os
from typing import Any

from .html_report import render_html
from .json_report import MAX_JSON_BYTES, load_json, to_json
from .markdown_report import render_markdown

FORMATS = {"json": ".json", "html": ".html", "md": ".md"}
_EXT_ALIASES = {".json": "json", ".html": "html", ".htm": "html", ".md": "md", ".markdown": "md"}


def format_from_path(path: str | os.PathLike, default: str = "json") -> str:
    ext = os.path.splitext(str(path))[1].lower()
    return _EXT_ALIASES.get(ext, default)


def render(report: Any, fmt: str) -> str:
    fmt = (fmt or "").lower().lstrip(".")
    if fmt in ("markdown",):
        fmt = "md"
    if fmt in ("htm",):
        fmt = "html"
    if fmt == "json":
        return to_json(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "md":
        return render_markdown(report)
    raise ValueError(f"Unknown report format {fmt!r}; choose from {list(FORMATS)}")


def export(report: Any, path: str | os.PathLike, fmt: str | None = None) -> str:
    """Write the report to path in fmt (json|html|md; inferred from extension if None). Returns path."""
    fmt = fmt or format_from_path(path)
    content = render(report, fmt)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    return str(path)


__all__ = ["export", "render", "render_html", "render_markdown", "to_json", "load_json", "format_from_path",
           "FORMATS", "MAX_JSON_BYTES"]
