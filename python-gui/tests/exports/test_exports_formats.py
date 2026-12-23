"""Exports: CSV injection, Excel typing/no formulas, PDF structure, Unicode, markup escaping, adapters,
filenames, streaming performance."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re
import time
import zipfile

import pytest
from openpyxl import load_workbook

from webcheck_pro.exports import (Column, TableSpec, content_disposition, export_report, export_table, export_tables,
                                  iter_table, safe_filename)

DANGEROUS = ["=1+1", "+SUM(A1)", "-2+3", "@cmd", "\tTAB", "\rCR", "=HYPERLINK(\"http://evil\",\"x\")"]
UNI = "Zoë 漢字 Ελληνικά кириллица 😀 ∑ “quotes” ‎"


def _rows():
    return [{"name": d, "severity": "high", "count": i, "score": 1.5, "flag": True,
             "when": dt.datetime(2024, 5, 1, 12, 0, tzinfo=dt.timezone.utc), "tags": ["a", "b"]}
            for i, d in enumerate(DANGEROUS)]


def scan_report():
    return {"target": "https://example.com/", "host": "example.com", "profile": "standard",
            "started_at": "2024-05-01T10:00:00", "finished_at": "2024-05-01T10:01:00",
            "results": [{"module": "security_headers", "label": "Security headers", "category": "security",
                         "duration": 0.4, "data": {},
                         "findings": [{"title": "<b>&</b> missing CSP", "severity": "HIGH",
                                       "description": "No Content-Security-Policy " + UNI,
                                       "evidence": "x" * 3000, "recommendation": "Add a CSP",
                                       "references": ["https://owasp.org"]}]},
                        {"module": "cookies", "label": "Cookies", "category": "security", "skipped": "no cookies",
                         "findings": []}]}


def test_csv_injection_and_quoting():
    data = export_table(_rows() + [{"name": 'a,"b"\nc', "count": -5}], ["name", "count", "tags", "when"], fmt="csv")
    rows = list(csv.reader(io.StringIO(data.decode("utf-8"), newline="")))
    assert rows[0] == ["Name", "Count", "Tags", "When"]
    for d, r in zip(DANGEROUS, rows[1:]):
        assert r[0] == "'" + d
    assert rows[-1][0] == 'a,"b"\nc' and rows[-1][1] == "-5"      # numbers are not prefixed
    assert rows[1][2] == "a; b" and rows[1][3].startswith("2024-05-01T12:00:00")
    assert b"\r\n" in data and not data.startswith(b"\xef\xbb\xbf")
    assert export_table([{"a": "é"}], fmt="csv", bom=True).startswith(b"\xef\xbb\xbfA\r\n")


def test_json_table_schema():
    doc = json.loads(export_table(_rows(), None, fmt="json", title="T", metadata={"k": "v"}))
    assert doc["schema"] == "webcheck-pro/table@1" and doc["generator"] == "WebCheck Pro"
    assert doc["row_count"] == len(DANGEROUS) and doc["rows"][0]["name"] == "=1+1"   # JSON keeps raw data
    assert doc["columns"][1] == {"key": "severity", "title": "Severity", "type": "severity"}
    assert doc["metadata"] == {"k": "v"} and doc["generated_at"]


def test_xlsx_types_no_formulas_and_styling(tmp_path):
    p = tmp_path / "out.xlsx"
    export_table(_rows(), ["name", Column("severity", type="severity"), "count", "score", "flag", "when"], p, "xlsx",
                 title="Findings", metadata={"target": "x"})
    wb = load_workbook(p)
    ws = wb["Findings"]
    assert ws["A1"].value == "Name" and ws["A1"].font.bold
    assert ws.freeze_panes == "A2" and ws.auto_filter.ref == f"A1:F{len(DANGEROUS) + 1}"
    for i, d in enumerate(DANGEROUS, start=2):
        c = ws.cell(i, 1)
        assert c.data_type == "s" and c.value == d.replace("\r\n", "\n").replace("\r", "\n")
    assert ws["B2"].value == "HIGH" and isinstance(ws["C2"].value, int) and ws["D2"].value == 1.5
    assert ws["E2"].value is True and isinstance(ws["F2"].value, dt.datetime)
    assert ws.conditional_formatting and ws.column_dimensions["A"].width >= 8
    assert "Metadata" in wb.sheetnames
    with zipfile.ZipFile(p) as z:
        sheets = [n for n in z.namelist() if n.startswith("xl/worksheets/")]
        assert not any("<f>" in z.read(n).decode() for n in sheets)


def test_xlsx_multiple_sheets_and_bad_names():
    data = export_tables([TableSpec("A/B:C*?", [{"x": 1}]), TableSpec("A/B:C*?", [{"y": "\x01ctrl"}])], fmt="xlsx",
                         title="Multi")
    wb = load_workbook(io.BytesIO(data))
    assert len(wb.sheetnames) == 3 and all(not re.search(r"[\[\]:*?/\\]", n) for n in wb.sheetnames)
    assert wb.worksheets[1]["A2"].value == "ctrl"


def _pdf_pages(data: bytes) -> int:
    return len(re.findall(rb"/Type\s*/Page[^s]", data))


def test_pdf_structure_unicode_and_markup():
    data = export_report(scan_report(), "pdf")
    assert data.startswith(b"%PDF-") and data.rstrip().endswith(b"%%EOF")
    assert _pdf_pages(data) >= 3        # cover, contents, findings, modules
    try:
        from pypdf import PdfReader
    except ImportError:
        return
    text = re.sub(r"\s+", " ", " ".join(pg.extract_text() for pg in PdfReader(io.BytesIO(data)).pages))
    assert "<b>&</b> missing CSP" in text and "Page 1 of" not in text and "Page 4 of 4" in text


def test_pdf_markup_in_title_rendered_literally():
    data = export_table([{"a": "<i>x</i> & <para>"}], fmt="pdf", title="<b>&</b>")
    assert data.startswith(b"%PDF") and _pdf_pages(data) >= 1
    try:
        from pypdf import PdfReader
    except ImportError:
        return
    text = " ".join(pg.extract_text() for pg in PdfReader(io.BytesIO(data)).pages)
    assert "<b>&</b>" in text and "<i>x</i> & <para>" in text


def test_pdf_builtin_font_fallback_handles_unicode():
    from webcheck_pro.exports.common import ReportDocument
    from webcheck_pro.exports.pdf_writer import font_safe, get_font, para_text, write_pdf
    f = get_font(force_builtin=True)
    s = font_safe(UNI, f)
    assert "Zoë" in s and "?" in s and "😀" not in s
    assert para_text("<b>&</b>", f) == "&lt;b&gt;&amp;&lt;/b&gt;"
    buf = io.BytesIO()
    write_pdf(ReportDocument("Ü " + UNI, tables=[TableSpec("t", [{"a": UNI}])]), buf, force_builtin_font=True)
    assert buf.getvalue().startswith(b"%PDF")
    uf = get_font()
    if uf.unicode:
        assert "Ελληνικά" in font_safe(UNI, uf)


def test_report_adapters_all_formats():
    rep = scan_report()
    for fmt in ("csv", "json", "xlsx", "pdf", "html", "md"):
        assert export_report(rep, fmt)
    env = json.loads(export_report(rep, "json"))
    assert env["schema"] == "webcheck-pro/report@1" and env["kind"] == "scan" and env["report"]["target"]
    assert env["severity_counts"]["HIGH"] == 1 and env["tables"][0]["title"] == "Findings"
    crawl = {"seed": "https://example.com", "pages": [{"url": "https://example.com/", "status_code": 200}],
             "broken_links": [{"url": "https://example.com/x", "status_code": 404}], "stats": {"pages": 1}}
    wb = load_workbook(io.BytesIO(export_report(crawl, "xlsx")))
    assert {"Pages", "Broken Links", "Stats"} <= set(wb.sheetnames)
    vuln = {"vulnerabilities": [{"cve_id": "CVE-2024-3094", "severity": "CRITICAL", "cvss": 10.0, "kev": True}]}
    env = json.loads(export_report(vuln, "json"))
    assert env["kind"] == "vuln" and env["severity_counts"] == {"CRITICAL": 1}
    dossier = {"organisation": {"name": "Acme Ltd", "jurisdiction": "GB"},
               "officers": [{"name": "J. Doe", "role": "director", "source": "companies_house"}]}
    doc = json.loads(export_report(dossier, "json"))
    assert doc["kind"] == "research" and doc["title"] == "Organisation dossier: Acme Ltd"
    assert export_report(dossier, "pdf").startswith(b"%PDF")
    with pytest.raises(ValueError):
        export_report(crawl, "html")
    with pytest.raises(ValueError):
        export_table([], fmt="docx")


def test_scan_csv_matches_findings():
    rows = list(csv.DictReader(io.StringIO(export_report(scan_report(), "csv").decode())))
    assert len(rows) == 1 and rows[0]["Severity"] == "HIGH" and rows[0]["Title"] == "<b>&</b> missing CSP"


def test_safe_filenames():
    assert safe_filename("../../etc/passwd", ".csv") == "etc_passwd.csv"
    assert safe_filename("CON", "txt") == "export_CON.txt"
    assert safe_filename("a:b|c?.pdf", ".pdf") == "a_b_c_.pdf"
    assert safe_filename("", ".json") == "export.json"
    assert len(safe_filename("x" * 500, ".xlsx")) <= 100
    cd = content_disposition("rapport é.pdf")
    assert cd.startswith('attachment; filename="rapport e.pdf"') and "filename*=UTF-8''rapport%20%C3%A9.pdf" in cd


def test_streaming_large_table_benchmark():
    n = 100_000

    def gen():
        for i in range(n):
            yield {"id": i, "name": f"row {i}", "severity": "LOW", "value": i * 0.5}
    t0 = time.perf_counter()
    size = 0
    chunks = 0
    for chunk in iter_table(gen(), ["id", "name", "severity", "value"], "csv"):
        size += len(chunk)
        chunks += 1
    csv_s = time.perf_counter() - t0
    assert chunks > 10 and size > 2_000_000
    t0 = time.perf_counter()
    buf = io.BytesIO()
    export_table(gen(), ["id", "name", "severity", "value"], buf, "json")
    json_s = time.perf_counter() - t0
    assert json.loads(buf.getvalue())["row_count"] == n
    t0 = time.perf_counter()
    buf = io.BytesIO()
    export_table((r for r, _ in zip(gen(), range(30_000))), None, buf, "xlsx")
    xlsx_s = time.perf_counter() - t0
    print(f"\n100k rows: csv {csv_s:.2f}s, json {json_s:.2f}s; 30k rows xlsx {xlsx_s:.2f}s")
    assert csv_s < 15 and json_s < 15 and xlsx_s < 30


def test_pdf_row_cap_note():
    rows = [{"i": i} for i in range(60)]
    data = export_table(rows, None, fmt="pdf", max_pdf_rows=20)
    assert data.startswith(b"%PDF")
