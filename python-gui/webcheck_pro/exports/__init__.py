"""Exports: CSV, JSON, Excel and PDF for any tabular or report data.

    from webcheck_pro.exports import export_table, export_report, Column

    export_table(rows, ["name", Column("severity", type="severity")], "out.xlsx", "xlsx", title="Findings")
    pdf_bytes = export_report(scan_report_dict, "pdf")          # dest=None -> bytes
    export_report(crawl_report, "csv", dest=stream, kind="crawl")

* ``dest``: a path (written atomically), a binary stream, or ``None`` (returns ``bytes``).
* CSV: UTF-8, RFC 4180 quoting, optional BOM (``bom=True``) so Excel on Windows detects UTF-8,
  spreadsheet formula-injection protection (cells starting with ``= + - @ TAB CR`` get a ``'`` prefix).
* Excel: typed cells, styled header, autofilter, frozen header row, widths, severity colours, metadata sheet;
  text is never written as a formula.
* PDF: cover page, contents, severity chart, wrapped tables, page X of Y, Unicode-safe, markup escaped.
* JSON: stable envelope (``schema``, ``generator``, ``version``, ``generated_at``...).

Scanner reports also support ``html`` and ``md`` through the existing :mod:`webcheck_pro.reports` module.

Interchange formats for scan and vulnerability reports (:mod:`.sarif`, :mod:`.stix`, :mod:`.vex`,
:mod:`.defectdojo`): ``sarif`` (SARIF 2.1.0), ``stix`` (STIX 2.1 bundle of infrastructure observables and
vulnerabilities), ``vex`` (CycloneDX 1.6 VEX, vulnerability reports only) and ``defectdojo`` (DefectDojo
Generic Findings Import).
Large tables stream for CSV/JSON (:func:`iter_table`) and Excel (write-only mode); PDF tables are capped
(``max_rows``) with a note pointing to the other formats.
"""

from __future__ import annotations

import io
import json
from typing import IO, Any, Iterable, Iterator, Mapping, Sequence

from .common import (CONTENT_TYPES, EXTENSIONS, GENERATOR, INTERCHANGE_FORMATS, REPORT_SCHEMA, TABLE_FORMATS, Column, ReportDocument,
                     TableSpec, content_disposition, csv_safe, json_default, norm_format, now_utc, safe_filename,
                     version)
from .reports import detect_kind, register_adapter, to_document
from .writers import iter_csv, iter_json_table, open_dest, write_csv, write_json_table

REPORT_FORMATS = ("csv", "json", "xlsx", "pdf", "html", "md", "sarif", "stix", "vex", "defectdojo")

__all__ = ["Column", "TableSpec", "ReportDocument", "export_table", "export_tables", "export_report", "iter_table",
           "render_report", "to_document", "detect_kind", "register_adapter", "safe_filename", "content_disposition",
           "csv_safe", "CONTENT_TYPES", "EXTENSIONS", "TABLE_FORMATS", "REPORT_FORMATS", "INTERCHANGE_FORMATS",
           "interchange_document", "norm_format"]


def _finish(dest: Any, out: Any) -> bytes | None:
    return out.getvalue() if dest is None else None


def export_table(rows: Iterable[Mapping[str, Any]], columns: Sequence[Column | str] | None = None,
                 dest: Any = None, fmt: str = "csv", *, title: str = "", metadata: Mapping[str, Any] | None = None,
                 bom: bool = False, max_pdf_rows: int = 5000) -> bytes | None:
    """Export one table. ``rows`` may be any iterable (generators stream for csv/json/xlsx)."""
    fmt = norm_format(fmt)
    if fmt not in TABLE_FORMATS:
        raise ValueError(f"unsupported table format {fmt!r}; choose from {TABLE_FORMATS}")
    with open_dest(dest) as out:
        if fmt == "csv":
            write_csv(rows, columns, out, bom=bom)
        elif fmt == "json":
            write_json_table(rows, columns, out, title=title, metadata=metadata)
        elif fmt == "xlsx":
            from .xlsx_writer import write_xlsx
            write_xlsx([TableSpec(title or "Data", rows, columns)], out, title=title, metadata=metadata)
        else:
            from .pdf_writer import write_pdf
            doc = ReportDocument(title=title or "Export", metadata=dict(metadata or {}),
                                 tables=[TableSpec(title or "Data", rows, columns)])
            write_pdf(doc, out, max_rows=max_pdf_rows, toc=False)
        return _finish(dest, out)


def export_tables(tables: Sequence[TableSpec], dest: Any = None, fmt: str = "xlsx", *, title: str = "",
                  metadata: Mapping[str, Any] | None = None, summary: Mapping[str, Any] | None = None,
                  severity_counts: Mapping[str, int] | None = None, bom: bool = False) -> bytes | None:
    """Export several tables: Excel sheets, PDF sections, a JSON document with ``tables``; CSV writes
    the first table only."""
    fmt = norm_format(fmt)
    doc = ReportDocument(title=title or "Export", summary=dict(summary or {}), metadata=dict(metadata or {}),
                         tables=list(tables), severity_counts=dict(severity_counts) if severity_counts else None)
    return _write_document(doc, dest, fmt, bom=bom)


def _document_json(doc: ReportDocument, out: IO[bytes]) -> None:
    from .common import resolve_columns
    tables = []
    for t in doc.tables:
        cols, it = resolve_columns(t.columns, t.rows)
        tables.append({"title": t.title, "columns": [c.to_dict() for c in cols],
                       "rows": [{c.key: r.get(c.key) for c in cols} for r in it]})
    env = {"schema": REPORT_SCHEMA, "generator": GENERATOR, "version": version(),
           "generated_at": doc.generated_at.isoformat(), "kind": doc.kind, "title": doc.title,
           "subtitle": doc.subtitle, "metadata": doc.metadata, "summary": doc.summary,
           "severity_counts": doc.severity_counts, "tables": tables}
    if doc.source is not None:
        env["report"] = doc.source
    out.write(json.dumps(env, ensure_ascii=False, default=json_default, indent=2).encode("utf-8"))


def _write_document(doc: ReportDocument, dest: Any, fmt: str, *, bom: bool = False, max_pdf_rows: int = 5000) -> bytes | None:
    with open_dest(dest) as out:
        if fmt == "csv":
            if doc.tables:
                t = doc.tables[min(doc.primary_table, len(doc.tables) - 1)]
                write_csv(t.rows, t.columns, out, bom=bom)
            else:
                write_csv([{"field": k, "value": v} for k, v in doc.summary.items()], ["field", "value"], out, bom=bom)
        elif fmt == "json":
            _document_json(doc, out)
        elif fmt == "xlsx":
            from .xlsx_writer import write_xlsx
            tables = list(doc.tables)
            if doc.severity_counts is not None:
                tables.insert(0, TableSpec("Summary", [{"severity": k, "count": v} for k, v in doc.severity_counts.items()],
                                           [Column("severity", type="severity", width=14), Column("count", type="int")]))
            write_xlsx(tables, out, title=doc.title, metadata=doc.metadata, summary=doc.summary)
        elif fmt == "pdf":
            from .pdf_writer import write_pdf
            write_pdf(doc, out, max_rows=max_pdf_rows)
        else:
            raise ValueError(f"unsupported format {fmt!r}")
        return _finish(dest, out)


def export_report(report: Any, fmt: str, dest: Any = None, *, kind: str | None = None, title: str | None = None,
                  metadata: Mapping[str, Any] | None = None, bom: bool = False, max_pdf_rows: int = 5000) -> bytes | None:
    """Export a report dict (scan / crawl / vuln / research / generic; auto-detected unless ``kind``).
    ``html``/``md`` are available for scanner reports (rendered by :mod:`webcheck_pro.reports`)."""
    fmt = norm_format(fmt)
    if fmt not in REPORT_FORMATS:
        raise ValueError(f"unsupported report format {fmt!r}; choose from {REPORT_FORMATS}")
    if fmt in INTERCHANGE_FORMATS:
        data = interchange_document(report, fmt, kind=kind)
        with open_dest(dest) as out:
            out.write(json.dumps(data, ensure_ascii=False, indent=2, default=json_default).encode("utf-8"))
            return _finish(dest, out)
    if fmt in ("html", "md"):
        k = kind or (detect_kind(report) if isinstance(report, Mapping) else "scan")
        if k != "scan":
            raise ValueError(f"{fmt} is only available for scanner reports (use pdf/xlsx/csv/json)")
        from .. import reports as scan_reports
        text = scan_reports.render(report, fmt)
        with open_dest(dest) as out:
            out.write(text.encode("utf-8"))
            return _finish(dest, out)
    doc = to_document(report, kind, title=title, metadata=metadata)
    return _write_document(doc, dest, fmt, bom=bom, max_pdf_rows=max_pdf_rows)


def interchange_document(report: Any, fmt: str, *, kind: str | None = None) -> dict[str, Any]:
    """SARIF / STIX / CycloneDX VEX / DefectDojo document (dict) for a scan or vulnerability report."""
    fmt = norm_format(fmt)
    if fmt == "sarif":
        from .sarif import to_sarif
        return to_sarif(report, kind)
    if fmt == "stix":
        from .stix import to_stix
        return to_stix(report, kind)
    if fmt == "vex":
        from .vex import to_vex
        return to_vex(report, kind)
    if fmt == "defectdojo":
        from .defectdojo import to_defectdojo
        return to_defectdojo(report, kind)
    raise ValueError(f"unsupported interchange format {fmt!r}; choose from {INTERCHANGE_FORMATS}")


def render_report(report: Any, fmt: str, **kw: Any) -> bytes:
    data = export_report(report, fmt, None, **kw)
    assert data is not None
    return data


def iter_table(rows: Iterable[Mapping[str, Any]], columns: Sequence[Column | str] | None = None, fmt: str = "csv", *,
               title: str = "", metadata: Mapping[str, Any] | None = None, bom: bool = False) -> Iterator[bytes]:
    """Chunked bytes for HTTP streaming. CSV and JSON stream incrementally; xlsx/pdf are built in memory
    (spooled) and yielded in chunks."""
    fmt = norm_format(fmt)
    if fmt == "csv":
        yield from iter_csv(rows, columns, bom=bom)
    elif fmt == "json":
        yield from iter_json_table(rows, columns, title=title, metadata=metadata)
    else:
        import tempfile
        with tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024) as tmp:
            export_table(rows, columns, tmp, fmt, title=title, metadata=metadata)
            tmp.seek(0)
            while True:
                chunk = tmp.read(256 * 1024)
                if not chunk:
                    break
                yield chunk
