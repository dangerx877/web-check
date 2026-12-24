"""Fuzz the CSV / XLSX / JSON / PDF exporters with hostile strings: no crash, no formula injection, no
control characters in spreadsheets, valid output files."""

from __future__ import annotations

import csv
import io
import json

import pytest
from fuzz_helpers import HOSTILE, rand_text, rng

DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def _rows(n=60):
    r = rng(300)
    vals = [h for h in HOSTILE if len(h) < 5000] + [rand_text(r, 80) for _ in range(n)]
    vals = [v.encode("utf-8", "surrogatepass").decode("utf-8", "replace") for v in vals]
    rows = []
    for i, v in enumerate(vals):
        rows.append({"title": v, "severity": r.choice(["HIGH", v, None]), "count": r.choice([1, -5, 2.5, float("nan")]),
                     "url": "https://e.test/" + v[:50], "tags": [v[:20], "=x"], "meta": {"k": v[:30]}})
    return rows


def test_csv_export_neutralises_formulas():
    from webcheck_pro.exports import export_table
    data = export_table(_rows(), ["title", "severity", "count", "url", "tags", "meta"], fmt="csv")
    text = data.decode("utf-8")
    cells = [c for row in csv.reader(io.StringIO(text, newline="")) for c in row]
    for c in cells:
        if c and c[0] in DANGEROUS:
            try:
                float(c)            # plain numbers (-5, 2.5) are written as numbers on purpose
            except ValueError:
                pytest.fail(f"formula-like CSV cell {c[:40]!r}")
    assert "\x1b" not in text and "\u202e" not in text


def test_xlsx_export_has_no_formulas_or_controls():
    openpyxl = pytest.importorskip("openpyxl")
    from webcheck_pro.exports import export_table
    data = export_table(_rows(), ["title", "severity", "count", "url", "tags", "meta"], fmt="xlsx",
                        title="=HYPERLINK(\"http://e\")")
    wb = openpyxl.load_workbook(io.BytesIO(data))
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                assert cell.data_type != "f", (ws.title, cell.coordinate, cell.value)
                if isinstance(cell.value, str):
                    assert not any(ord(ch) < 0x20 and ch not in "\t\n" for ch in cell.value), cell.value[:40]


def test_json_and_pdf_exports_survive_hostile_rows():
    pytest.importorskip("reportlab")
    from webcheck_pro.exports import export_table
    rows = _rows(20)
    out = json.loads(export_table(rows, None, fmt="json").decode("utf-8"))
    assert out
    pdf = export_table(rows, ["title", "severity", "url"], fmt="pdf", title="<b>x</b>&<script>")
    assert pdf[:5] == b"%PDF-" and b"%%EOF" in pdf[-1024:]


@pytest.mark.parametrize("name", ["../../etc/passwd", "CON", "nul.txt", "a" * 500, "\u202eexe.pdf", "", "..",
                                  "x\x00y", "C:\\Windows\\win.ini", " . "])
def test_safe_filename_and_content_disposition(name):
    from webcheck_pro.exports.common import content_disposition, safe_filename
    fn = safe_filename(name, "csv")
    assert fn.endswith(".csv") and "/" not in fn and "\\" not in fn and ".." not in fn and len(fn) <= 100
    assert fn.split(".")[0].lower() not in {"con", "nul", "prn", "aux"}
    hdr = content_disposition(name + ".csv")
    assert "\r" not in hdr and "\n" not in hdr and '"' not in hdr.split('filename="', 1)[1].split('"', 1)[0]
