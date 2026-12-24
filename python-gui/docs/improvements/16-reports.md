# 16 – Reports and exports

Area: `webcheck_pro/reports/`, `webcheck_pro/exports/`, `tests/exports/`, `tests/test_reports.py`.

## Tools and formats studied

* SARIF 2.1.0 spec and schema – https://github.com/oasis-tcs/sarif-spec (`sarif-2.1/schema/sarif-schema-2.1.0.json`);
  GitHub code-scanning SARIF conventions (`security-severity`, `fingerprints`); OWASP ZAP SARIF report template.
* STIX 2.1 spec and JSON schemas – https://github.com/oasis-open/cti-stix2-json-schemas (BSD-3-Clause).
* CycloneDX 1.6 schema and VEX use case – https://github.com/CycloneDX/specification (Apache-2.0).
* DefectDojo "Generic Findings Import" parser – https://github.com/DefectDojo/django-DefectDojo
  `dojo/tools/generic/json_parser.py` (BSD-3-Clause): required keys, allow-list, column widths.
* OWASP "CSV Injection" guidance; Excel specifications and limits (1,048,576 rows, 32,767 characters per cell, 15-digit precision).
* ReportLab 4 text handling (`rlbidi` / `uharfbuzz` optional extras, TTFont/TTC, CID fonts); Unicode UAX #9 (bidi).
* CSP Level 2/3 hash sources; CommonMark block syntax.

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High | PDF: CJK text rendered as `?????` (main font lacks glyphs, no fallback) | fixed: lazy fallback fonts (embedded TrueType CJK found on the machine, `WCP_PDF_FONT_FALLBACK`, then built-in Adobe CID fonts) per character run |
| 2 | High | PDF: Hebrew/Arabic drawn in logical order (mirrored), Arabic letters unjoined | fixed: `exports/pdf_text.py` – Arabic shaping from Unicode presentation-form decompositions, UAX #9 subset (P2/P3, W1–W7, N0–N2, I1/I2, L1, L2, L4), logical wrapping before per-line reordering, right alignment of RTL cells |
| 3 | High | PDF: a tall cell (long description in landscape) raised `LayoutError` and the whole export failed | fixed: `_fit_cell` measures each long cell and shortens it to fit a page |
| 4 | Medium | PDF: table-of-contents entries were passed to `Paragraph` unescaped; a table title with `<`/`&` (keys of generic report dicts) broke the build | fixed: escaped markup for TOC, plain text for outline |
| 5 | Medium | PDF layout: severity/module/header words split mid-word ("CRITICA L", "Severit y"); 7-column findings table cramped in portrait | fixed: minimum column widths from header words and severity labels; ≥7 columns → landscape; landscape cover lays out facts and chart side by side (cover no longer spills onto two pages); page header truncated by measured width |
| 6 | Medium | PDF metadata: no language, subject, keywords; title bar showed file name | fixed: `/Lang` (new `ReportDocument.language`, default `en`), subject = target, keywords, `DisplayDocTitle`; footer stamp uses the report's generation time |
| 7 | High | XLSX: rows beyond 1,048,575 were silently dropped | fixed: continuation sheets `<title> (2)`, `(3)`… |
| 8 | Medium | XLSX: 32,767 limit counted code points, Excel counts UTF-16 units (emoji count 2) → corrupt/rejected cells possible; integers ≥ 2^53 lost digits | fixed: UTF-16-aware truncation; large ints written as text |
| 9 | Medium | CSV: formula prefixes after leading spaces, fullwidth `＝＋－＠`, leading LF not neutralised | fixed in `csv_safe` |
| 10 | Medium | HTML: CSP allowed `style-src 'unsafe-inline'`; no `base-uri`/`form-action` | fixed: inline `style` attributes replaced by classes; CSP `style-src 'sha256-…'; base-uri 'none'; form-action 'none'` |
| 11 | Low | Markdown: description/recommendation paragraphs could start list items, setext headings/thematic breaks (`- `, `+ `, `1. `, `===`, `---`) or indented code | fixed in `md_escape` |
| 12 | Feature | No standard interchange formats | added `sarif` (SARIF 2.1.0), `stix` (STIX 2.1 bundle), `vex` (CycloneDX 1.6 VEX), `defectdojo` (Generic Findings Import) to `export_report`/`REPORT_FORMATS`, content types and extensions |

Design notes on the new formats (all in `webcheck_pro/exports/`, built from `interchange.py`, which only uses report data):
* `sarif.py`: one rule per finding type, level + `security-severity` (real CVSS score when present), URL or purl
  locations, SHA-256 fingerprints, triage status → `suppressions`, failed modules → `toolExecutionNotifications`.
  Kept separate from any scanner-core CLI SARIF writer.
* `stix.py`: infrastructure only – producer `identity` (`identity_class: system`), url/domain/IP/software SCOs with
  deterministic UUIDv5 ids (spec §2.9), `resolves-to` relationships, `vulnerability` SDOs, web findings as `note`,
  `observed-data` and `report`. No `indicator` objects (the scanned site is normally the user's own asset), no people.
* `vex.py`: standalone CycloneDX 1.6 VEX for vulnerability reports (status → `analysis.state`/`response`).
  The existing asset SBOM export in `vulnintel/sbom.py` (1.5) is unchanged.
* `defectdojo.py`: only keys of the parser allow-list, capped lengths, status → `active/false_p/risk_accepted/is_mitigated`.

## Tests added

`tests/improve/test_reports_exports.py` (38 tests): schema validation of STIX bundles and CycloneDX VEX against the
vendored official schemas (`tests/improve/reports/schemas/`, licences included), SARIF structure plus a `live` test
against the official SARIF schema (passed here), DefectDojo allow-list, bidi/shaping unit tests, PDF metadata via
pypdf, PDF text extraction of CJK/Greek via pdftotext (skips without poppler), huge-cell and markup-title PDFs, column
minimums, XLSX sheet splitting / UTF-16 limit / big ints, CSV prefixes, HTML CSP hash equals the `<style>` block,
Markdown line-start escaping. `tests/test_reports.py`: CSP assertion updated, no inline `style` attributes.
Result: 115 passed (new + exports + reports + hardening); 5 API/AI export tests pass; bandit clean. PDF pages were
rendered with pdftoppm and inspected before and after.

## Dependencies

None added. Suggest adding `jsonschema` (already in many environments; MIT) and `pypdf` (BSD) to the dev/test
requirements so the schema and PDF-metadata tests run in CI instead of skipping. Optional runtime extras
`reportlab[bidi,shaping]` would give full HarfBuzz shaping (Indic scripts, complex ligatures); not required.

## Issues outside my area

* `webcheck_pro/api/schemas.py:421` `ReportExportIn.format` and `api/routers/admin.py` `export_job` (`format` Query
  pattern `^(pdf|xlsx|csv|json|html|md)$`) do not accept the new `sarif|stix|vex|defectdojo` formats; extend both.
* `api/routers/_util.py:49` sends `style-src 'unsafe-inline'` for HTML downloads; the report no longer needs it
  (`webcheck_pro.reports.html_report.CSP` could be reused).
* `vulnintel/sbom.py:256` builds `cwes` with `int(c.split("-")[1])`, which raises `IndexError` for a CWE id without
  a dash (e.g. `"79"`); `interchange._cwes` shows a tolerant parser.

## Follow-ups (not done)

* Tagged PDF (structure tree, PDF/UA) – ReportLab open-source has no tagging API.
* Burp/ZAP XML import formats and SARIF `webRequest`/`webResponse` objects (needs request/response data in findings).
* CJK line breaking rules (kinsoku) and vertical text; bidi explicit embeddings are stripped by design.

## Suggested shared-doc updates

README / ARCHITECTURE export section: list the formats `sarif`, `stix`, `vex`, `defectdojo`, and the
`WCP_PDF_FONT_FALLBACK` environment variable (os.pathsep-separated TrueType font paths for CJK).
