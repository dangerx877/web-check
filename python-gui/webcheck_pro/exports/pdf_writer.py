"""PDF writer (reportlab platypus): cover page, table of contents, severity chart, wrapped tables,
header/footer with "Page X of Y".

Unicode: reportlab's built-in fonts only cover Windows-1252. A Unicode TrueType font already present on
the machine is embedded when found (DejaVu Sans / Liberation Sans on Linux, Arial on Windows/macOS, or
``WCP_PDF_FONT``/``WCP_PDF_FONT_BOLD``); nothing is downloaded. Characters the chosen font cannot render
are transliterated (NFKD) or replaced with "?" so output never contains missing-glyph boxes or fails.

Every piece of text is XML-escaped before it reaches ``Paragraph`` (whose markup is XML-like), so data
such as ``<b>&</b>`` is rendered literally.
"""

from __future__ import annotations

import datetime as _dt
import os
import threading
import unicodedata
from pathlib import Path
from typing import IO, Any, Mapping, Sequence
from xml.sax.saxutils import escape as _xml_escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as _canvas
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, LongTable, PageBreak, PageTemplate,
                                Paragraph, Spacer, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

from .common import (GENERATOR, SEV_COLORS, SEVERITIES, Column, ReportDocument, norm_severity, resolve_columns,
                     strip_controls, to_text, version)

MAX_CELL_CHARS = 1500
DEFAULT_MAX_ROWS = 5000

_FONT_CANDIDATES = [
    # (regular, bold)
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/dejavu/DejaVuSans.ttf", "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf"),
    ("/usr/local/share/fonts/DejaVuSans.ttf", "/usr/local/share/fonts/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
    ("/Library/Fonts/DejaVuSans.ttf", "/Library/Fonts/DejaVuSans-Bold.ttf"),
    ("/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
]


def _windows_candidates() -> list[tuple[str, str]]:
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    out = []
    if windir:
        fd = Path(windir) / "Fonts"
        out += [(str(fd / "DejaVuSans.ttf"), str(fd / "DejaVuSans-Bold.ttf")),
                (str(fd / "arial.ttf"), str(fd / "arialbd.ttf")),
                (str(fd / "segoeui.ttf"), str(fd / "segoeuib.ttf"))]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        fd = Path(local) / "Microsoft" / "Windows" / "Fonts"
        out.append((str(fd / "DejaVuSans.ttf"), str(fd / "DejaVuSans-Bold.ttf")))
    return out


class FontInfo:
    def __init__(self, regular: str, bold: str, charmap: set[int] | None):
        self.regular, self.bold, self.charmap = regular, bold, charmap
        self.unicode = charmap is not None

    def supports(self, ch: str) -> bool:
        if self.charmap is None:
            try:
                ch.encode("cp1252")
                return True
            except UnicodeEncodeError:
                return False
        return ord(ch) in self.charmap


_font_lock = threading.Lock()
_font: FontInfo | None = None


def get_font(force_builtin: bool = False) -> FontInfo:
    """Register (once) and return the best available font."""
    global _font
    if force_builtin:
        return FontInfo("Helvetica", "Helvetica-Bold", None)
    with _font_lock:
        if _font is not None:
            return _font
        cands: list[tuple[str, str]] = []
        env_r, env_b = os.environ.get("WCP_PDF_FONT"), os.environ.get("WCP_PDF_FONT_BOLD")
        if env_r:
            cands.append((env_r, env_b or env_r))
        cands += _windows_candidates() + _FONT_CANDIDATES
        for reg, bold in cands:
            if not Path(reg).is_file():
                continue
            try:
                f = TTFont("WCPSans", reg)
                pdfmetrics.registerFont(f)
                bf_path = bold if Path(bold).is_file() else reg
                pdfmetrics.registerFont(TTFont("WCPSans-Bold", bf_path))
                from reportlab.lib.fonts import addMapping
                addMapping("WCPSans", 0, 0, "WCPSans")
                addMapping("WCPSans", 1, 0, "WCPSans-Bold")
                addMapping("WCPSans", 0, 1, "WCPSans")
                addMapping("WCPSans", 1, 1, "WCPSans-Bold")
                charmap = set(getattr(f.face, "charToGlyph", {}).keys())
                _font = FontInfo("WCPSans", "WCPSans-Bold", charmap or None)
                return _font
            except Exception:  # noqa: BLE001 - unusable font file: try the next one
                continue
        _font = FontInfo("Helvetica", "Helvetica-Bold", None)
        return _font


def font_safe(s: str, font: FontInfo) -> str:
    """Replace characters the font cannot render (transliterate via NFKD where possible)."""
    out = []
    for ch in s:
        if ch in "\n\t" or font.supports(ch):
            out.append(ch)
            continue
        decomp = "".join(c for c in unicodedata.normalize("NFKD", ch) if not unicodedata.combining(c))
        if decomp and all(font.supports(c) for c in decomp):
            out.append(decomp)
        else:
            out.append("?")
    return "".join(out)


def para_text(v: Any, font: FontInfo, limit: int = MAX_CELL_CHARS) -> str:
    """Display text -> safe Paragraph markup (controls stripped, font-safe, XML-escaped, newlines)."""
    s = strip_controls(to_text(v)).replace("\t", "    ")
    if len(s) > limit:
        s = s[:limit] + f"… [{len(s) - limit} more chars]"
    s = font_safe(s, font)
    return _xml_escape(s).replace("\r\n", "\n").replace("\n", "<br/>")


class _NumberedCanvas(_canvas.Canvas):
    """Defers page output so the footer can show the total page count."""

    def __init__(self, *a: Any, **k: Any):
        super().__init__(*a, **k)
        self._saved: list[dict] = []

    def showPage(self) -> None:  # noqa: N802 (reportlab API)
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            dt = getattr(self, "_wcp_draw_total", None)
            if dt:
                dt(self, total)
            super().showPage()
        super().save()


class _Doc(BaseDocTemplate):
    def __init__(self, out: Any, *, title: str, font: FontInfo, pagesize: Any, **kw: Any):
        super().__init__(out, pagesize=pagesize, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=20 * mm,
                         bottomMargin=18 * mm, title=title[:200], author=GENERATOR, creator=GENERATOR, **kw)
        self.wcp_title = title
        self.font = font
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body")
        self.addPageTemplates([PageTemplate("cover", [frame], onPage=self._cover_page),
                               PageTemplate("body", [frame], onPage=self._body_page)])

    def _cover_page(self, c: Any, doc: Any) -> None:
        c._wcp_draw_total = None

    def _body_page(self, c: Any, doc: Any) -> None:
        font = self.font
        w, h = self.pagesize
        c.saveState()
        c.setFont(font.regular, 8)
        c.setFillColor(colors.HexColor("#555555"))
        t = font_safe(strip_controls(self.wcp_title, keep_newlines=False), font)
        c.drawString(self.leftMargin, h - 12 * mm, t[:110])
        c.drawRightString(w - self.rightMargin, h - 12 * mm, GENERATOR)
        c.setStrokeColor(colors.HexColor("#cccccc"))
        c.line(self.leftMargin, h - 13.5 * mm, w - self.rightMargin, h - 13.5 * mm)
        c.restoreState()
        page = c.getPageNumber()
        left, right = self.leftMargin, w - self.rightMargin
        stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        def draw_total(cv: Any, total: int) -> None:
            cv.saveState()
            cv.setFont(font.regular, 8)
            cv.setFillColor(colors.HexColor("#555555"))
            cv.drawString(left, 10 * mm, f"Generated {stamp}")
            cv.drawRightString(right, 10 * mm, f"Page {page} of {total}")
            cv.restoreState()
        c._wcp_draw_total = draw_total

    def afterFlowable(self, flowable: Any) -> None:  # noqa: N802
        if isinstance(flowable, Paragraph) and getattr(flowable, "_wcp_toc", None) is not None:
            level, text = flowable._wcp_toc
            key = f"h{id(flowable)}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=level, closed=False)
            self.notify("TOCEntry", (level, text, self.page, key))


def _styles(font: FontInfo) -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    st = {
        "title": ParagraphStyle("t", parent=base["Title"], fontName=font.bold, fontSize=24, leading=30, spaceAfter=10),
        "subtitle": ParagraphStyle("st", parent=base["Normal"], fontName=font.regular, fontSize=13, leading=17,
                                   alignment=TA_CENTER, textColor=colors.HexColor("#333333")),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName=font.bold, fontSize=16, leading=20, spaceBefore=6,
                             spaceAfter=8),
        "body": ParagraphStyle("b", parent=base["Normal"], fontName=font.regular, fontSize=9.5, leading=12.5),
        "cell": ParagraphStyle("c", parent=base["Normal"], fontName=font.regular, fontSize=7.5, leading=9.2,
                               splitLongWords=1),
        "head": ParagraphStyle("hd", parent=base["Normal"], fontName=font.bold, fontSize=7.8, leading=9.5,
                               textColor=colors.white),
        "small": ParagraphStyle("s", parent=base["Normal"], fontName=font.regular, fontSize=8, leading=10,
                                textColor=colors.HexColor("#555555")),
    }
    return st


def severity_chart(counts: Mapping[str, int], font: FontInfo, width: float = 160 * mm, height: float = 62 * mm) -> Drawing:
    sevs = [s for s in SEVERITIES]
    vals = [int(counts.get(s, 0) or 0) for s in sevs]
    d = Drawing(width, height)
    bc = VerticalBarChart()
    bc.x, bc.y, bc.width, bc.height = 30, 22, width - 50, height - 40
    bc.data = [vals]
    bc.strokeColor = None
    bc.valueAxis.valueMin = 0
    top = max(vals + [1])
    step = max(1, -(-top // 5))
    bc.valueAxis.valueMax = step * 5
    bc.valueAxis.valueStep = step
    bc.valueAxis.labels.fontName = font.regular
    bc.categoryAxis.categoryNames = [s.title() for s in sevs]
    bc.categoryAxis.labels.fontName = font.regular
    bc.categoryAxis.labels.fontSize = 8
    bc.valueAxis.labels.fontSize = 8
    bc.barWidth = 12
    for i, s in enumerate(sevs):
        bc.bars[(0, i)].fillColor = colors.HexColor(SEV_COLORS[s])
        bc.bars[(0, i)].strokeColor = None
    bc.barLabelFormat = "%d"
    bc.barLabels.fontName = font.regular
    bc.barLabels.fontSize = 8
    bc.barLabels.nudge = 7
    d.add(bc)
    d.add(String(width / 2, height - 10, "Findings by severity", fontName=font.bold, fontSize=10, textAnchor="middle"))
    return d


def _col_widths(cols: list[Column], sample: list[Mapping[str, Any]], avail: float) -> list[float]:
    weights = []
    for c in cols:
        if c.width:
            weights.append(float(c.width))
            continue
        lens = [min(60, len(to_text(r.get(c.key)))) for r in sample[:100]]
        avg = (sum(lens) / len(lens)) if lens else 8
        weights.append(max(5.0, min(40.0, max(avg, len(c.title) * 0.8))))
    total = sum(weights) or 1
    return [avail * w / total for w in weights]


def table_flowable(rows: Sequence[Mapping[str, Any]], cols: list[Column], font: FontInfo, st: dict, avail: float) -> LongTable:
    widths = _col_widths(cols, list(rows), avail)
    data = [[Paragraph(para_text(c.title, font, 200), st["head"]) for c in cols]]
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8c8c8")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f6f8")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]
    sev_idx = [i for i, c in enumerate(cols) if c.type == "severity"]
    # keep every row shorter than a page (reportlab cannot split a table row): ~45 lines per cell
    limits = [max(120, min(MAX_CELL_CHARS, int(w / 3.9) * 45)) for w in widths]
    for ri, r in enumerate(rows, start=1):
        line = []
        for ci, c in enumerate(cols):
            v = r.get(c.key)
            if c.type == "severity" and v is not None:
                v = norm_severity(v)
            line.append(Paragraph(para_text(v, font, limits[ci]), st["cell"]))
        data.append(line)
        for ci in sev_idx:
            sev = norm_severity(r.get(cols[ci].key))
            if sev in SEV_COLORS:
                style.append(("BACKGROUND", (ci, ri), (ci, ri), colors.HexColor(SEV_COLORS[sev]).clone(alpha=0.25)))
    t = LongTable(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle(style))
    return t


def write_pdf(doc_model: ReportDocument, out: IO[bytes], *, max_rows: int = DEFAULT_MAX_ROWS,
              force_builtin_font: bool = False, toc: bool = True) -> int:
    font = get_font(force_builtin_font)
    st = _styles(font)
    # materialise tables (bounded), decide orientation
    prepared: list[tuple[str, str, list[Column], list[Mapping[str, Any]], int]] = []
    wide = False
    for t in doc_model.tables:
        cols, it = resolve_columns(t.columns, t.rows)
        rows, extra = [], 0
        for r in it:
            if len(rows) < max_rows:
                rows.append(r)
            else:
                extra += 1
        wide = wide or len(cols) > 7
        prepared.append((t.title, t.text, cols, rows, extra))
    pagesize = landscape(A4) if wide else A4
    doc = _Doc(out, title=doc_model.title or "Report", font=font, pagesize=pagesize)
    avail = doc.width
    story: list[Any] = []
    # ----- cover
    story.append(Spacer(1, 35 * mm))
    story.append(Paragraph(para_text(doc_model.title or "Report", font, 300), st["title"]))
    if doc_model.subtitle:
        story.append(Paragraph(para_text(doc_model.subtitle, font, 500), st["subtitle"]))
    story.append(Spacer(1, 6 * mm))
    gen = doc_model.generated_at.astimezone(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(Paragraph(para_text(f"Generated {gen} by {GENERATOR} {version()}", font), st["subtitle"]))
    story.append(Spacer(1, 10 * mm))
    facts = [{"k": k, "v": v} for k, v in doc_model.summary.items() if v not in (None, "")]
    if facts:
        story.append(table_flowable(facts, [Column("k", "Field", width=30), Column("v", "Value", width=70)], font, st,
                                    min(avail, 150 * mm)))
        story.append(Spacer(1, 8 * mm))
    if doc_model.severity_counts is not None:
        story.append(severity_chart(doc_model.severity_counts, font, width=min(avail, 160 * mm)))
    from reportlab.platypus.doctemplate import NextPageTemplate
    story.append(NextPageTemplate("body"))
    story.append(PageBreak())
    # ----- TOC
    if toc and prepared:
        tocf = TableOfContents()
        tocf.levelStyles = [ParagraphStyle("toc1", fontName=font.regular, fontSize=10, leading=14, leftIndent=8)]
        story.append(Paragraph("Contents", st["h1"]))
        story.append(tocf)
        story.append(PageBreak())
    # ----- sections
    for i, (title, text, cols, rows, extra) in enumerate(prepared):
        safe_title = font_safe(strip_controls(title or f"Table {i + 1}", keep_newlines=False), font)
        h = Paragraph(_xml_escape(safe_title), st["h1"])
        h._wcp_toc = (0, safe_title)
        block = [h]
        if text:
            block.append(Paragraph(para_text(text, font, 5000), st["body"]))
            block.append(Spacer(1, 3 * mm))
        block.append(Paragraph(para_text(f"{len(rows) + extra} row(s)", font), st["small"]))
        story.append(KeepTogether(block))
        story.append(Spacer(1, 2 * mm))
        if cols and rows:
            story.append(table_flowable(rows, cols, font, st, avail))
        elif not rows:
            story.append(Paragraph("No entries.", st["body"]))
        if extra:
            story.append(Spacer(1, 2 * mm))
            story.append(Paragraph(para_text(f"{extra} further row(s) omitted from the PDF (limit {max_rows}); "
                                             "use the CSV, JSON or Excel export for the complete data.", font),
                                   st["small"]))
        if i < len(prepared) - 1:
            story.append(PageBreak())
    if doc_model.metadata:
        story.append(Spacer(1, 6 * mm))
        story.append(Paragraph(para_text("Metadata", font), st["h1"]))
        meta = [{"k": k, "v": v} for k, v in doc_model.metadata.items()]
        story.append(table_flowable(meta, [Column("k", "Field", width=30), Column("v", "Value", width=70)], font, st,
                                    avail))
    if toc and prepared:
        doc.multiBuild(story, canvasmaker=_NumberedCanvas)
    else:
        doc.build(story, canvasmaker=_NumberedCanvas)
    return sum(len(p[3]) for p in prepared)
