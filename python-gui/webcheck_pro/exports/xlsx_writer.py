"""Excel (.xlsx) writer built on openpyxl's streaming (write-only) mode.

* typed cells (numbers, booleans, dates; tz-aware datetimes converted to UTC),
* bold/filled header row, autofilter, frozen header, column widths from the data,
* severity colouring through conditional formatting,
* several sheets + a metadata sheet; tables longer than Excel's 1,048,576 rows continue on extra sheets,
* cell text capped at 32,767 UTF-16 units; integers beyond 2**53 written as text (no lost digits),
* **formula-injection protection**: text is always written as a string cell (never a formula), and
  characters that are illegal in XML are removed.
"""

from __future__ import annotations

import datetime as _dt
import re
from itertools import chain, islice
from typing import IO, Any, Iterable, Mapping, Sequence

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from .common import (GENERATOR, SEV_COLORS, Column, TableSpec, norm_severity, now_utc, resolve_columns,
                     strip_controls, to_text, version)

MAX_CELL_CHARS = 32767
MAX_ROWS = 1_048_575            # data rows per sheet (Excel limit 1,048,576 incl. header)
MAX_EXACT_INT = 2 ** 53          # Excel stores IEEE doubles: larger integers lose digits
_ILLEGAL_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_SHEET_BAD = re.compile(r"[\[\]:*?/\\]")
HEADER_FILL = PatternFill("solid", start_color="1F2937", end_color="1F2937")
HEADER_FONT = Font(bold=True, color="FFFFFF")
_SEV_FILL_TEXT = {"CRITICAL": ("FFDADA", "9C0006"), "HIGH": ("FFE4CC", "9C4400"), "MEDIUM": ("FFF2CC", "7F6000"),
                  "LOW": ("DCEBFF", "0B4F9C"), "INFO": ("EEEEEE", "404040")}


def sheet_title(name: str, used: set[str]) -> str:
    base = _SHEET_BAD.sub("_", strip_controls(str(name or "Sheet"), keep_newlines=False)).strip("'") or "Sheet"
    base = base[:31]
    title, i = base, 2
    while title.lower() in used:
        suffix = f" ({i})"
        title = base[: 31 - len(suffix)] + suffix
        i += 1
    used.add(title.lower())
    return title


def _utf16_len(s: str) -> int:
    return len(s) + sum(1 for ch in s if ord(ch) > 0xFFFF)


def _clean_str(s: str) -> str:
    """XML-safe cell text within Excel's 32,767-character limit. Excel counts UTF-16 code units, so an
    emoji or a rare CJK ideograph outside the BMP counts twice."""
    s = _ILLEGAL_XML.sub("", strip_controls(s))
    if len(s) > MAX_CELL_CHARS // 2 and _utf16_len(s) > MAX_CELL_CHARS:
        marker = "… [truncated]"
        budget = MAX_CELL_CHARS - len(marker)
        out, used = [], 0
        for ch in s:
            used += 2 if ord(ch) > 0xFFFF else 1
            if used > budget:
                break
            out.append(ch)
        s = "".join(out) + marker
    return s


def _cell(ws: Any, value: Any, col: Column) -> WriteOnlyCell:
    v = value
    if col.type == "severity" and v is not None:
        v = norm_severity(v)
    if isinstance(v, bool) or (col.type == "bool" and isinstance(v, bool)):
        return WriteOnlyCell(ws, v)
    if isinstance(v, (int, float)) and col.type not in ("str", "url", "json"):
        if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
            v = str(v)
        elif isinstance(v, int) and abs(v) >= MAX_EXACT_INT:
            v = str(v)                  # e.g. 64-bit IDs, serial numbers: keep every digit as text
        else:
            return WriteOnlyCell(ws, v)
    if isinstance(v, _dt.datetime) and col.type not in ("str",):
        if v.tzinfo is not None:
            v = v.astimezone(_dt.timezone.utc).replace(tzinfo=None)
        c = WriteOnlyCell(ws, v)
        c.number_format = "yyyy-mm-dd hh:mm:ss"
        return c
    if isinstance(v, _dt.date) and col.type not in ("str",):
        c = WriteOnlyCell(ws, v)
        c.number_format = "yyyy-mm-dd"
        return c
    # CR/CRLF -> LF: openpyxl versions differ in how they store a bare CR, so normalise ourselves
    text = _clean_str(to_text(v)).replace("\r\n", "\n").replace("\r", "\n")
    c = WriteOnlyCell(ws, text)
    c.data_type = "s"           # never a formula, whatever the text starts with
    if "\n" in text:
        c.alignment = Alignment(wrap_text=True, vertical="top")
    return c


def _width(v: Any) -> int:
    if v is None:
        return 0
    if isinstance(v, _dt.datetime):
        return 19
    s = to_text(v)
    return max((len(line) for line in s.splitlines()), default=0)


def _start_sheet(wb: Workbook, title: str, cols: list[Column], sample: list[Mapping[str, Any]], used: set[str]) -> Any:
    ws = wb.create_sheet(sheet_title(title, used))
    for i, c in enumerate(cols, start=1):
        w = c.width or min(60, max(8, len(c.title) + 2, *(min(60, _width(r.get(c.key)) + 2) for r in sample)))
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"
    header = []
    for c in cols:
        hc = WriteOnlyCell(ws, _clean_str(c.title))
        hc.data_type = "s"
        hc.font, hc.fill = HEADER_FONT, HEADER_FILL
        hc.alignment = Alignment(vertical="center")
        header.append(hc)
    ws.append(header)
    return ws


def _finish_sheet(ws: Any, cols: list[Column], n: int) -> None:
    if not cols:
        return
    last = get_column_letter(len(cols))
    ws.auto_filter.ref = f"A1:{last}{max(1, n + 1)}"
    for i, c in enumerate(cols, start=1):
        if c.type == "severity":
            letter = get_column_letter(i)
            rng = f"{letter}2:{letter}{max(2, n + 1)}"
            for sev, (bg, fg) in _SEV_FILL_TEXT.items():
                ws.conditional_formatting.add(rng, CellIsRule(
                    operator="equal", formula=[f'"{sev}"'], fill=PatternFill("solid", start_color=bg, end_color=bg),
                    font=Font(color=fg, bold=sev in ("CRITICAL", "HIGH"))))


def write_sheet(wb: Workbook, title: str, rows: Iterable[Mapping[str, Any]], columns: Sequence[Any] | None,
                used: set[str]) -> int:
    """Write one table. Excel holds at most 1,048,576 rows per sheet (header included): longer tables
    continue on further sheets named ``<title> (2)``, ``<title> (3)``... instead of being cut off."""
    cols, it = resolve_columns(columns, rows)
    sample = list(islice(it, 300))
    per_sheet = max(1, MAX_ROWS)
    ws = _start_sheet(wb, title, cols, sample, used)
    total = n = 0
    part = 1
    for row in chain(sample, it):
        if n >= per_sheet:
            _finish_sheet(ws, cols, n)
            part += 1
            ws = _start_sheet(wb, f"{title[:24]} ({part})", cols, sample, used)
            n = 0
        ws.append([_cell(ws, row.get(c.key), c) for c in cols])
        n += 1
        total += 1
    _finish_sheet(ws, cols, n)
    return total


def write_metadata_sheet(wb: Workbook, title: str, metadata: Mapping[str, Any] | None, used: set[str],
                         summary: Mapping[str, Any] | None = None) -> None:
    rows = [{"key": "Title", "value": title}, {"key": "Generator", "value": GENERATOR},
            {"key": "Version", "value": version()},
            {"key": "Generated at (UTC)", "value": now_utc().replace(tzinfo=None)}]
    for k, v in (summary or {}).items():
        rows.append({"key": str(k), "value": v})
    for k, v in (metadata or {}).items():
        rows.append({"key": str(k), "value": v})
    write_sheet(wb, "Metadata", rows, [Column("key", "Field", width=28), Column("value", "Value", width=80)], used)


def write_xlsx(tables: Sequence[TableSpec], out: IO[bytes], *, title: str = "", metadata: Mapping[str, Any] | None = None,
               summary: Mapping[str, Any] | None = None, metadata_sheet: bool = True) -> int:
    wb = Workbook(write_only=True)
    wb.properties.creator = GENERATOR
    wb.properties.title = _clean_str(title)[:200]
    used: set[str] = set()
    total = 0
    for t in tables:
        total += write_sheet(wb, t.title, t.rows, t.columns, used)
    if metadata_sheet or not tables:
        write_metadata_sheet(wb, title, metadata, used, summary)
    wb.save(out)
    return total


def colour_for(sev: str) -> str:
    return SEV_COLORS.get(norm_severity(sev), "#6e7781")
