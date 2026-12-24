"""Reports & exports improvements: SARIF / STIX / CycloneDX VEX / DefectDojo interchange formats, PDF
Unicode (CJK fallback, Arabic shaping, bidi), PDF layout and metadata, XLSX limits, CSV injection,
HTML CSP, Markdown escaping.

Schemas under ``reports/schemas`` are vendored test fixtures: STIX 2.1 JSON schemas (OASIS, BSD-3-Clause,
github.com/oasis-open/cti-stix2-json-schemas) and CycloneDX 1.6 (Apache-2.0,
github.com/CycloneDX/specification). The SARIF schema's licence (OASIS IPR policy) is not on the allowed
list, so SARIF schema validation downloads it and is marked ``live``.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import shutil
import subprocess  # nosec B404 - runs pdftotext from PATH with fixed arguments
import urllib.request
import uuid
from pathlib import Path

import pytest

from webcheck_pro.exports import export_report, export_table, interchange_document
from webcheck_pro.exports import pdf_text, xlsx_writer
from webcheck_pro.exports.common import csv_safe
from webcheck_pro.exports.stix import SCO_NAMESPACE, sco_id
from webcheck_pro.reports import html_report
from webcheck_pro.reports.markdown_report import md_escape, render_markdown

SCHEMAS = Path(__file__).parent / "reports" / "schemas"


def scan_report(n: int = 3, extra_text: str = "") -> dict:
    fs = [{"title": f"Missing header {i} {extra_text}", "severity": ["HIGH", "LOW", "CRITICAL"][i % 3],
           "description": "No Content-Security-Policy " + extra_text, "evidence": "content-security-policy: (absent)",
           "recommendation": "Add a CSP", "references": ["https://owasp.org/www-project-secure-headers/"]}
          for i in range(n)]
    return {"target": "https://example.com/", "host": "example.com", "profile": "standard",
            "started_at": "2024-05-01T10:00:00+00:00", "finished_at": "2024-05-01T10:01:00+00:00",
            "results": [
                {"module": "security_headers", "label": "Security headers", "category": "security", "duration": 0.4,
                 "data": {}, "findings": fs},
                {"module": "dns_records", "label": "DNS", "category": "recon", "findings": [],
                 "data": {"host": "example.com", "A": ["93.184.215.14", "not-an-ip"], "AAAA": ["2606:2800:21f:cb07::1"],
                          "CNAME": []}},
                {"module": "subdomains", "label": "Subdomains", "category": "recon", "findings": [],
                 "data": {"subdomains": [{"name": "www.example.com", "a": ["93.184.215.14"], "cname": []},
                                         {"name": "bad name!", "a": [], "cname": []}]}},
                {"module": "wayback", "label": "Wayback", "category": "recon", "findings": [], "error": "timeout"},
            ]}


def vuln_report() -> dict:
    return {"kind": "vuln", "title": "Vulns for shop", "asset": "shop", "matches": [
        {"vuln_id": "CVE-2021-44228", "status": "open", "severity": "CRITICAL", "cvss_score": 10.0,
         "title": "Log4Shell", "component": "log4j-core 2.14.1", "version": "2.14.1",
         "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "cwe_ids": ["CWE-502"],
         "fixed_versions": ["2.17.1"], "first_detected": "2024-05-01T10:00:00+00:00"},
        {"vuln_id": "CVE-2022-0001", "status": "false_positive", "severity": "medium", "title": "x",
         "component": "lib 1.0", "version": "1.0", "notes": "not reachable"},
        {"vuln_id": "GHSA-jfh8-c2jp-5v3q", "status": "accepted_risk", "cvss_score": 7.5, "component": "a 1"},
        {"vuln_id": "not an id", "status": "open"},
    ]}


# ------------------------------------------------------------------ helpers --
def _validator(schema_path: Path):
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    resources = []
    for p in schema_path.parent.parent.rglob("*.json") if "stix" in str(schema_path) else schema_path.parent.glob("*.json"):
        doc = json.loads(p.read_text(encoding="utf-8"))
        uri = doc.get("$id") or p.name
        spec = referencing.jsonschema.specification_with(doc.get("$schema", "https://json-schema.org/draft/2020-12/schema"))
        resources.append((uri, spec.create_resource(doc)))
    registry = referencing.Registry().with_resources(resources)
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(schema)
    return cls(schema, registry=registry, format_checker=cls.FORMAT_CHECKER)


_STIX_DIR = {"identity": "sdos", "note": "sdos", "observed-data": "sdos", "report": "sdos", "vulnerability": "sdos",
             "relationship": "sros"}


def _validate_stix(bundle: dict) -> None:
    """Every object against its own type schema, and the bundle envelope. Upstream ``bundle.json`` lists
    no ``note`` (nor grouping/opinion/location...) schema, so such objects fall through to its generic
    branch, whose oneOf(core, cyber-observable-core) matches both: they are checked by type only."""
    for o in bundle["objects"]:
        _validator(SCHEMAS / "stix" / _STIX_DIR.get(o["type"], "observables") / f"{o['type']}.json").validate(o)
    envelope = dict(bundle, objects=[o for o in bundle["objects"] if o["type"] != "note"])
    _validator(SCHEMAS / "stix" / "common" / "bundle.json").validate(envelope)


# -------------------------------------------------------------------- SARIF --
def test_sarif_structure_scan():
    log = interchange_document(scan_report(), "sarif")
    assert log["version"] == "2.1.0" and len(log["runs"]) == 1
    run = log["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == sorted({r["ruleId"] for r in run["results"]}, key=[r["id"] for r in rules].index)
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "https://example.com/"
        assert re.fullmatch(r"[0-9a-f]{64}", res["fingerprints"]["webcheckpro/v1"])
    levels = {r["properties"]["severity"]: r["level"] for r in run["results"]}
    assert levels == {"CRITICAL": "error", "HIGH": "error", "LOW": "note"}
    inv = run["invocations"][0]
    assert inv["executionSuccessful"] is False and "timeout" in inv["toolExecutionNotifications"][0]["message"]["text"]
    assert inv["startTimeUtc"] == "2024-05-01T10:00:00Z"


def test_sarif_vuln_suppressions_and_severity_score():
    run = interchange_document(vuln_report(), "sarif")["runs"][0]
    by = {r["ruleId"]: r for r in run["results"]}
    assert set(by) == {"CVE-2021-44228", "CVE-2022-0001", "GHSA-jfh8-c2jp-5v3q"}     # invalid id skipped
    assert "suppressions" not in by["CVE-2021-44228"]
    assert by["CVE-2022-0001"]["suppressions"][0]["justification"] == "not reachable"
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "CVE-2021-44228")
    assert rule["properties"]["security-severity"] == "10.0"
    assert rule["helpUri"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert "external/cwe/cwe-502" in rule["properties"]["tags"]
    assert by["GHSA-jfh8-c2jp-5v3q"]["level"] == "error"                 # 7.5 -> HIGH


@pytest.mark.live
def test_sarif_validates_against_official_schema(tmp_path):
    url = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
    jsonschema = pytest.importorskip("jsonschema")
    with urllib.request.urlopen(url, timeout=30) as r:  # nosec B310 - fixed https URL
        schema = json.loads(r.read())
    for rep in (scan_report(), vuln_report()):
        jsonschema.Draft4Validator(schema).validate(interchange_document(rep, "sarif"))


# --------------------------------------------------------------------- STIX --
def test_stix_bundle_validates_and_has_no_indicators():
    bundle = interchange_document(scan_report(), "stix")
    _validate_stix(bundle)
    types = [o["type"] for o in bundle["objects"]]
    assert "indicator" not in types and "identity" in types and "report" in types and "observed-data" in types
    values = {o.get("value") for o in bundle["objects"] if o["type"] in ("domain-name", "ipv4-addr", "ipv6-addr", "url")}
    assert {"example.com", "www.example.com", "93.184.215.14", "2606:2800:21f:cb07::1", "https://example.com/"} <= values
    assert "not-an-ip" not in values and "bad name!" not in values
    ident = next(o for o in bundle["objects"] if o["type"] == "identity")
    assert ident["identity_class"] == "system"
    rels = [o for o in bundle["objects"] if o["type"] == "relationship"]
    assert any(r["relationship_type"] == "resolves-to" for r in rels)
    notes = [o for o in bundle["objects"] if o["type"] == "note"]
    assert len(notes) == 3


def test_stix_vuln_bundle_validates():
    bundle = interchange_document(vuln_report(), "stix")
    _validate_stix(bundle)
    v = [o for o in bundle["objects"] if o["type"] == "vulnerability"]
    assert {o["name"] for o in v} == {"CVE-2021-44228", "CVE-2022-0001", "GHSA-jfh8-c2jp-5v3q"}
    log4 = next(o for o in v if o["name"] == "CVE-2021-44228")
    assert {"source_name": "cve", "external_id": "CVE-2021-44228"} in log4["external_references"]
    assert any(o["type"] == "software" and o["name"] == "log4j-core" for o in bundle["objects"])


def test_stix_sco_ids_deterministic():
    # spec 2.9: UUIDv5 over canonical JSON of ID-contributing properties, STIX namespace
    expect = "domain-name--" + str(uuid.uuid5(SCO_NAMESPACE, '{"value":"example.com"}'))
    assert sco_id("domain-name", {"value": "example.com"}) == expect
    a = interchange_document(scan_report(), "stix")
    b = interchange_document(scan_report(), "stix")
    ids = lambda bd: {o["id"] for o in bd["objects"] if o["type"] in ("domain-name", "ipv4-addr", "url")}  # noqa: E731
    assert ids(a) == ids(b)


# ---------------------------------------------------------------------- VEX --
def test_vex_validates_and_maps_states():
    bom = interchange_document(vuln_report(), "vex")
    _validator(SCHEMAS / "cyclonedx" / "bom-1.6.schema.json").validate(bom)
    st = {v["id"]: v["analysis"] for v in bom["vulnerabilities"]}
    assert st["CVE-2021-44228"]["state"] == "in_triage"
    assert st["CVE-2022-0001"] == {**st["CVE-2022-0001"], "state": "false_positive", "detail": "not reachable"}
    assert st["GHSA-jfh8-c2jp-5v3q"]["state"] == "exploitable" and st["GHSA-jfh8-c2jp-5v3q"]["response"] == ["will_not_fix"]
    refs = {c["bom-ref"] for c in bom["components"]}
    for v in bom["vulnerabilities"]:
        assert all(a["ref"] in refs for a in v.get("affects", []))
    log4 = next(v for v in bom["vulnerabilities"] if v["id"] == "CVE-2021-44228")
    assert log4["ratings"][0]["score"] == 10.0 and log4["cwes"] == [502]


def test_vex_rejects_scan_reports():
    with pytest.raises(ValueError):
        interchange_document(scan_report(), "vex")
    with pytest.raises(ValueError):
        interchange_document({"pages": [{"url": "x"}]}, "sarif")         # crawl report


# --------------------------------------------------------------- DefectDojo --
# allow-list of dojo/tools/generic/json_parser.py (DefectDojo, BSD-3-Clause)
DOJO_ALLOWED = {"title", "severity", "description", "date", "cwe", "cve", "epss_score", "epss_percentile", "cvssv3",
                "cvssv3_score", "cvssv4", "cvssv4_score", "mitigation", "impact", "steps_to_reproduce",
                "severity_justification", "references", "active", "verified", "false_p", "out_of_scope",
                "risk_accepted", "under_review", "is_mitigated", "thread_id", "mitigated", "numerical_severity",
                "param", "payload", "line", "file_path", "component_name", "component_version", "static_finding",
                "dynamic_finding", "scanner_confidence", "unique_id_from_tool", "vuln_id_from_tool",
                "sast_source_object", "sast_sink_object", "sast_source_line", "sast_source_file_path",
                "nb_occurences", "publish_date", "service", "planned_remediation_date",
                "planned_remediation_version", "effort_for_fixing", "tags", "kev_date", "known_exploited",
                "ransomware_used", "fix_available", "fix_version", "endpoints", "files", "vulnerability_ids",
                "cwes", "purl", "purl_type", "namespace", "cloud_resource"}


@pytest.mark.parametrize("rep", [scan_report(), vuln_report()])
def test_defectdojo_only_allowed_keys(rep):
    doc = interchange_document(rep, "defectdojo")
    assert doc["findings"]
    for f in doc["findings"]:
        assert set(f) <= DOJO_ALLOWED, set(f) - DOJO_ALLOWED
        assert {"title", "severity", "description"} <= set(f)
        assert f["severity"] in ("Critical", "High", "Medium", "Low", "Info")
        assert len(f["title"]) <= 511 and len(f.get("component_version", "")) <= 100


def test_defectdojo_status_flags():
    by = {f["vuln_id_from_tool"]: f for f in interchange_document(vuln_report(), "defectdojo")["findings"]}
    assert by["CVE-2022-0001"]["false_p"] is True and by["CVE-2022-0001"]["active"] is False
    assert by["GHSA-jfh8-c2jp-5v3q"]["risk_accepted"] is True
    assert by["CVE-2021-44228"]["cve"] == "CVE-2021-44228" and by["CVE-2021-44228"]["fix_version"] == "2.17.1"


def test_export_report_interchange_bytes():
    data = export_report(scan_report(), "sarif")
    assert json.loads(data)["version"] == "2.1.0"
    assert json.loads(export_report(vuln_report(), "cyclonedx-vex"))["specVersion"] == "1.6"


# ---------------------------------------------------------------------- PDF --
def test_bidi_visual_order():
    assert pdf_text.visual_line("abc שלום עולם", 0) == "abc םלוע םולש"
    assert pdf_text.visual_line("שלום (abc) 123", 1) == "123 (abc) םולש"
    assert pdf_text.visual_line("מחיר 100", 1) == "100 ריחמ"
    assert pdf_text.base_direction("123 שלום abc") == "rtl" and pdf_text.base_direction("abc") == "ltr"


def test_arabic_shaping_contextual_forms():
    # meem initial, reh final, hah initial, beh medial, alef final (U+FEE3 FEAE FEA3 FE92 FE8E)
    assert pdf_text.shape_arabic("مرحبا") == "\ufee3\ufeae\ufea3\ufe92\ufe8e"
    assert pdf_text.shape_arabic("لا") == "\ufefb"                       # lam-alef ligature
    assert pdf_text.shape_arabic("abc") == "abc"


def test_wrap_logical_splits_long_words():
    lines = pdf_text.wrap_logical("aaaa bbbb " + "c" * 30, 10, len)
    assert all(len(line) <= 10 for line in lines) and "".join(lines).replace(" ", "") == "aaaabbbb" + "c" * 30


def _pdf(rep) -> bytes:
    return export_report(rep, "pdf")


def test_pdf_metadata_lang_and_title():
    pypdf = pytest.importorskip("pypdf")
    r = pypdf.PdfReader(io.BytesIO(_pdf(scan_report())))
    assert r.metadata.title == "Security scan: example.com" and r.metadata.subject == "https://example.com/"
    root = r.trailer["/Root"]
    assert root.get("/Lang") == "en"
    assert bool(root["/ViewerPreferences"]["/DisplayDocTitle"]) is True


def test_pdf_toc_escapes_markup_in_titles():
    # table titles come from report keys; "<" or "&" used to break the TOC Paragraph
    data = export_report({"title": "T", "rows <b>&": [{"a": 1}], "other": [{"b": 2}]}, "pdf")
    assert data.startswith(b"%PDF")


def test_pdf_huge_cells_never_raise_layout_error():
    rep = scan_report(4, extra_text="word " * 3000)
    rep["results"][0]["findings"][0]["evidence"] = "x" * 50_000
    assert _pdf(rep).startswith(b"%PDF")
    wide = [{f"c{i}": "long text " * 300 for i in range(9)}]
    assert export_table(wide, fmt="pdf").startswith(b"%PDF")


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="poppler pdftotext not installed")
def test_pdf_unicode_text_is_extractable(tmp_path):
    from webcheck_pro.exports.pdf_writer import get_fallback_fonts, get_font
    p = tmp_path / "u.pdf"
    p.write_bytes(_pdf(scan_report(1, extra_text="漢字テスト 한국어 Ελληνικά")))
    text = subprocess.run(["pdftotext", "-enc", "UTF-8", str(p), "-"], capture_output=True, check=True,  # nosec B603 B607
                          timeout=60).stdout.decode("utf-8")
    assert "Ελληνικά" in text
    if get_font().unicode and any(f.embedded for f in get_fallback_fonts()):
        if not ("漢字" in text and "한국어" in text and "?????" not in text):
            from pypdf import PdfReader
            fonts = []
            for page in PdfReader(str(p)).pages:
                for name, ref in (page.get("/Resources", {}).get("/Font", {}) or {}).items():
                    fd = ref.get_object()
                    fonts.append(f"{name} {fd.get('/BaseFont')} {fd.get('/Subtype')} "
                                 f"ToUnicode={'/ToUnicode' in fd}")
            fonts = "\n".join(sorted(set(fonts)))
            used = [(f.regular, f.embedded, getattr(f, "path", "")) for f in get_fallback_fonts()]
            snippet = [ln for ln in text.splitlines() if "Ελληνικά" in ln]
            pytest.fail(f"CJK/Hangul text not extractable.\nmain font: {get_font().regular}\nfallbacks: {used}\n"
                        f"pdffonts:\n{fonts}\nline with the sample: {snippet}")


def test_column_minimum_widths_keep_severity_whole():
    from reportlab.pdfbase import pdfmetrics
    from webcheck_pro.exports.common import Column
    from webcheck_pro.exports.pdf_writer import _col_widths, get_font
    font = get_font()
    cols = [Column("severity", type="severity", width=5)] + [Column(f"c{i}", width=40) for i in range(6)]
    w = _col_widths(cols, [{"severity": "CRITICAL"}], 500, font)
    assert w[0] >= pdfmetrics.stringWidth("CRITICAL", font.regular, 7.5) + 6
    assert abs(sum(w) - 500) < 0.5


# --------------------------------------------------------------------- XLSX --
def test_xlsx_splits_rows_over_sheet_limit(monkeypatch):
    from openpyxl import load_workbook
    monkeypatch.setattr(xlsx_writer, "MAX_ROWS", 10)
    data = export_table(({"n": i} for i in range(25)), ["n"], fmt="xlsx", title="Data")
    wb = load_workbook(io.BytesIO(data))
    names = wb.sheetnames
    assert names[:3] == ["Data", "Data (2)", "Data (3)"]
    counts = [wb[n].max_row - 1 for n in names[:3]]
    assert counts == [10, 10, 5] and wb["Data (3)"]["A6"].value == 24


def test_xlsx_cell_limit_counts_utf16_and_big_ints():
    from openpyxl import load_workbook
    data = export_table([{"t": "😀" * 20000, "big": 2 ** 63 - 1}], ["t", "big"], fmt="xlsx")
    ws = load_workbook(io.BytesIO(data)).worksheets[0]
    v = ws["A2"].value
    assert len(v) + sum(1 for ch in v if ord(ch) > 0xFFFF) <= 32767 and v.endswith("[truncated]")
    assert ws["B2"].value == str(2 ** 63 - 1)


# ---------------------------------------------------------------------- CSV --
@pytest.mark.parametrize("s", ["=1+1", " =1+1", "\uff1dSUM(A1)", "\uff0b1", "\nx", "@x", "-1+2"])
def test_csv_formula_prefixes(s):
    assert csv_safe(s) == "'" + s
    rows = list(csv.reader(io.StringIO(export_table([{"a": s}], ["a"], fmt="csv").decode("utf-8"), newline="")))
    assert rows[1][0].startswith("'")


def test_csv_harmless_values_unchanged():
    assert csv_safe("a=b") == "a=b" and csv_safe("") == ""


# --------------------------------------------------------------------- HTML --
def test_html_csp_hash_matches_style_block():
    out = html_report.render_html(scan_report())
    style = re.search(r"<style>(.*?)</style>", out, re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode()
    assert f"'sha256-{digest}'" in html_report.CSP
    for d in ("default-src 'none'", "base-uri 'none'", "form-action 'none'"):
        assert d in html_report.CSP
    assert "unsafe-inline" not in out and "<script" not in out.lower()
    assert not re.search(r"<[a-z][^>]*\sstyle\s*=", out, re.I)


# ----------------------------------------------------------------- Markdown --
@pytest.mark.parametrize("s,exp", [("- item", "\\- item"), ("+ x", "\\+ x"), ("===", "\\==="),
                                   ("1. one", "1\\. one"), ("12) x", "12\\) x"), ("    code", "code")])
def test_md_line_start_escapes(s, exp):
    assert md_escape(s) == exp


def test_markdown_description_cannot_start_block():
    rep = scan_report(1)
    rep["results"][0]["findings"][0]["description"] = "---\n# heading\n- list"
    md = render_markdown(rep)
    assert "\n\\--- \\# heading - list\n" in md
    assert "\n- list" not in md and "\n# heading" not in md and "\n---\n# " not in md


def test_fallback_font_that_adds_no_coverage_is_skipped(monkeypatch):
    import os

    from webcheck_pro.exports import pdf_writer as pw
    reg = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    bold = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
    cjk = "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"
    if not all(os.path.isfile(f) for f in (reg, bold, cjk)):
        pytest.skip("needs DejaVu Sans and WenQuanYi Zen Hei")
    monkeypatch.setattr(pw, "_fallbacks", None)
    monkeypatch.setattr(pw, "_FALLBACK_CANDIDATES", [])
    monkeypatch.setattr(pw, "_windows_fallbacks", lambda: [])
    monkeypatch.setenv("WCP_PDF_FONT_FALLBACK", os.pathsep.join([reg, bold, cjk]))
    try:
        fonts = pw.get_fallback_fonts(use_cid=False)
        assert len(fonts) == 2                       # the bold face repeats the regular one's coverage
        assert ord("漢") in fonts[1].charmap
    finally:
        pw._fallbacks = None
