"""Shared export primitives: columns, value normalisation, safety helpers (CSV/formula injection,
control characters, filenames, content types)."""

from __future__ import annotations

import datetime as _dt
import decimal
import enum
import json
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from itertools import chain, islice
from typing import Any, Iterable, Iterator, Mapping, Sequence

GENERATOR = "WebCheck Pro"
TABLE_SCHEMA = "webcheck-pro/table@1"
REPORT_SCHEMA = "webcheck-pro/report@1"

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_COLORS = {"CRITICAL": "#da3633", "HIGH": "#f0883e", "MEDIUM": "#d29922", "LOW": "#2f81f7", "INFO": "#6e7781"}
SEV_ALIASES = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH", "NONE": "INFO", "INFORMATIONAL": "INFO", "NOTE": "INFO",
               "UNKNOWN": "INFO", "WARNING": "MEDIUM", "ERROR": "HIGH"}

CONTENT_TYPES = {
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
    "jsonl": "application/x-ndjson",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pdf": "application/pdf",
    "html": "text/html; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
    "sarif": "application/sarif+json",
    "stix": "application/stix+json;version=2.1",
    "vex": "application/vnd.cyclonedx+json",
    "defectdojo": "application/json",
}
EXTENSIONS = {"csv": ".csv", "json": ".json", "jsonl": ".jsonl", "xlsx": ".xlsx", "pdf": ".pdf", "html": ".html",
              "md": ".md", "sarif": ".sarif", "stix": ".stix.json", "vex": ".vex.cdx.json",
              "defectdojo": ".defectdojo.json"}
INTERCHANGE_FORMATS = ("sarif", "stix", "vex", "defectdojo")
TABLE_FORMATS = ("csv", "json", "xlsx", "pdf")
_FMT_ALIASES = {"excel": "xlsx", "xls": "xlsx", "markdown": "md", "htm": "html", "ndjson": "jsonl",
                "sarif-json": "sarif", "stix2": "stix", "stix21": "stix", "cyclonedx-vex": "vex", "cdx-vex": "vex",
                "dojo": "defectdojo", "defect-dojo": "defectdojo"}

COLUMN_TYPES = ("auto", "str", "int", "float", "bool", "datetime", "date", "url", "severity", "json")


def norm_format(fmt: str) -> str:
    f = (fmt or "").strip().lower().lstrip(".")
    return _FMT_ALIASES.get(f, f)


def version() -> str:
    try:
        from .. import __version__
        return __version__
    except Exception:  # noqa: BLE001
        return "0"


def now_utc() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


@dataclass
class Column:
    """A table column. ``type`` drives Excel cell typing and formatting (``severity`` adds colours)."""
    key: str
    title: str = ""
    type: str = "auto"
    width: int | None = None          # characters (Excel) / relative weight (PDF)

    def __post_init__(self) -> None:
        if self.type not in COLUMN_TYPES:
            raise ValueError(f"unknown column type {self.type!r}; choose from {COLUMN_TYPES}")
        if not self.title:
            self.title = self.key.replace("_", " ").strip().capitalize() or self.key

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "title": self.title, "type": self.type}


def as_column(c: "Column | str | Mapping[str, Any]") -> Column:
    if isinstance(c, Column):
        return c
    if isinstance(c, str):
        return Column(c, type="severity" if c.lower() == "severity" else "auto")
    if isinstance(c, Mapping):
        return Column(str(c["key"]), str(c.get("title") or ""), str(c.get("type") or "auto"), c.get("width"))
    raise TypeError(f"column must be Column, str or mapping, not {type(c).__name__}")


def resolve_columns(columns: Sequence[Any] | None, rows: Iterable[Mapping[str, Any]],
                    sample: int = 200) -> tuple[list[Column], Iterator[Mapping[str, Any]]]:
    """Return (columns, rows iterator). Without explicit columns the keys of the first ``sample`` rows
    are used (first-seen order) – the sampled rows are re-chained so generators are not consumed."""
    it = iter(rows)
    if columns:
        return [as_column(c) for c in columns], it
    head = list(islice(it, sample))
    keys: dict[str, None] = {}
    for r in head:
        if not isinstance(r, Mapping):
            raise TypeError("rows must be mappings (dicts)")
        for k in r:
            keys.setdefault(str(k), None)
    return [as_column(k) for k in keys], chain(head, it)


# ------------------------------------------------------------ normalising --
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def strip_controls(s: str, keep_newlines: bool = True) -> str:
    """Remove C0/C1 controls (except tab/newline) and bidi/zero-width format characters."""
    s = _CTRL_RE.sub("", s)
    if not keep_newlines:
        s = s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return s


def norm_severity(v: Any) -> str:
    s = str(v or "").strip().upper()
    s = SEV_ALIASES.get(s, s)
    return s if s in SEVERITIES else ("INFO" if not s else s)


def to_text(v: Any) -> str:
    """Flatten any value to display text (lists joined with '; ', dicts as compact JSON)."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, enum.Enum):
        return str(v.name if not isinstance(v.value, str) else v.value)
    if isinstance(v, (_dt.datetime, _dt.date, _dt.time)):
        return v.isoformat()
    if isinstance(v, (list, tuple, set, frozenset)):
        return "; ".join(to_text(x) for x in v)
    if isinstance(v, Mapping):
        return json.dumps(v, ensure_ascii=False, default=str, sort_keys=True)
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return str(v)


def json_default(v: Any) -> Any:
    if isinstance(v, (_dt.datetime, _dt.date, _dt.time)):
        return v.isoformat()
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, enum.Enum):
        return v.value
    if isinstance(v, (set, frozenset)):
        return sorted(v, key=str)
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    if hasattr(v, "to_dict"):
        return v.to_dict()
    return str(v)


def to_jsonable(v: Any) -> Any:
    return json.loads(json.dumps(v, default=json_default, ensure_ascii=False))


# OWASP "CSV Injection": = + - @ TAB CR start a formula in Excel/LibreOffice/Google Sheets. The fullwidth
# forms (U+FF1D/FF0B/FF0D/FF20) are included because spreadsheet apps in CJK locales normalise them to the
# ASCII characters on entry; "\n" is included because some importers strip a leading line feed.
CSV_DANGEROUS_PREFIX = ("=", "+", "-", "@", "\t", "\r", "\n", "\uff1d", "\uff0b", "\uff0d", "\uff20")


def csv_safe(s: str) -> str:
    """Neutralise spreadsheet formula injection (OWASP): prefix dangerous leading chars with '.

    Leading spaces are looked through (`` =1+1`` is also prefixed): some importers trim cells."""
    if s and s.lstrip(" ").startswith(CSV_DANGEROUS_PREFIX):
        return "'" + s
    return s


# ------------------------------------------------------------- filenames --
_WIN_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}


def safe_filename(name: str, ext: str = "", default: str = "export", max_len: int = 100) -> str:
    """Filename safe on Windows/macOS/Linux: no separators, controls, reserved device names,
    trailing dots/spaces; ``ext`` (with or without dot) appended once."""
    name = unicodedata.normalize("NFC", str(name or ""))
    name = strip_controls(name, keep_newlines=False)
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", name)
    name = name.replace("..", "")
    name = re.sub(r"\s+", " ", name)
    name = re.sub(r"_+", "_", name).strip(" ._")
    ext = ("." + ext.lstrip(".")) if ext else ""
    if ext and name.lower().endswith(ext.lower()):
        name = name[: -len(ext)].rstrip(" .")
    if not name or name.split(".")[0].lower() in _WIN_RESERVED:
        name = (default + "_" + name) if name else default
    name = name[: max(1, max_len - len(ext))].rstrip(" .") or default
    return name + ext


def content_disposition(filename: str, disposition: str = "attachment") -> str:
    """RFC 6266 header value with an ASCII fallback and an RFC 5987 UTF-8 ``filename*``."""
    fn = safe_filename(filename)
    ascii_fn = unicodedata.normalize("NFKD", fn).encode("ascii", "ignore").decode("ascii")
    ascii_fn = re.sub(r'[^A-Za-z0-9._ ()\[\]-]', "_", ascii_fn).strip() or "download"
    quoted = urllib.parse.quote(fn, safe="")
    return f'{disposition}; filename="{ascii_fn}"; filename*=UTF-8\'\'{quoted}'


@dataclass
class TableSpec:
    """One table of a multi-table export (Excel sheet / PDF section / JSON entry)."""
    title: str
    rows: Iterable[Mapping[str, Any]]
    columns: Sequence[Any] | None = None
    text: str = ""                                   # optional paragraph before the table (PDF)


@dataclass
class ReportDocument:
    """Normalised report used by the xlsx/pdf/csv writers (built by the adapters in :mod:`.reports`)."""
    title: str
    kind: str = "generic"
    subtitle: str = ""                               # e.g. the target URL
    generated_at: _dt.datetime = field(default_factory=now_utc)
    summary: dict[str, Any] = field(default_factory=dict)          # key/value facts (cover page)
    severity_counts: dict[str, int] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    tables: list[TableSpec] = field(default_factory=list)
    source: Any = None                               # original report dict (JSON export)
    primary_table: int = 0                           # table exported for CSV
    language: str = "en"                             # BCP 47 tag of the report text (PDF /Lang, HTML lang)
