"""PDF writer (reportlab platypus): cover page, table of contents, severity chart, wrapped tables,
header/footer with "Page X of Y".

Unicode: reportlab's built-in fonts only cover Windows-1252. A Unicode TrueType font already present on
the machine is embedded when found (DejaVu Sans / Liberation Sans on Linux, Arial on Windows/macOS, or
``WCP_PDF_FONT``/``WCP_PDF_FONT_BOLD``); nothing is downloaded. Characters the main font lacks (CJK) are
drawn with a fallback font: an embedded TrueType CJK font found on the machine (WenQuanYi, Droid Sans
Fallback, Microsoft YaHei, SimSun, Malgun Gothic, Arial Unicode..., or ``WCP_PDF_FONT_FALLBACK``, a
``os.pathsep``-separated list), else ReportLab's built-in Adobe CID fonts (not embedded: viewers substitute
an installed CJK font). Arabic is shaped and right-to-left text reordered (:mod:`.pdf_text`). Characters no
font covers are transliterated (NFKD) or replaced with "?" so output never contains missing-glyph boxes.

Accessibility metadata: document title (shown in the viewer title bar: ``DisplayDocTitle``), author,
subject, keywords and the document language (``/Lang``, default ``en``).

Every piece of text is XML-escaped before it reaches ``Paragraph`` (whose markup is XML-like), so data
such as ``<b>&</b>`` is rendered literally.
"""

from __future__ import annotations

import datetime as _dt
import os
import threading
from pathlib import Path
from typing import IO, Any, Callable, Mapping, Sequence

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as _canvas
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, LongTable, PageBreak, PageTemplate,
                                Paragraph, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

from . import pdf_text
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
    def __init__(self, regular: str, bold: str, charmap: set[int] | None,
                 predicate: Callable[[str], bool] | None = None, embedded: bool = True):
        self.regular, self.bold, self.charmap = regular, bold, charmap
        self.unicode = charmap is not None or predicate is not None
        self.predicate = predicate
        self.embedded = embedded

    def supports(self, ch: str) -> bool:
        if self.predicate is not None:
            return self.predicate(ch)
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


# (path, subfont index) of TrueType fonts with CJK coverage. Only TrueType outlines work in ReportLab:
# CFF-based OpenType collections (e.g. Noto Sans CJK .ttc/.otf) are rejected at load time and skipped.
_FALLBACK_CANDIDATES = [
    ("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", 0),
    ("/usr/share/fonts/wqy-zenhei/wqy-zenhei.ttc", 0),
    ("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", 0),
    ("/usr/share/fonts/wqy-microhei/wqy-microhei.ttc", 0),
    ("/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf", 0),
    ("/usr/share/fonts/google-droid-sans-fonts/DroidSansFallbackFull.ttf", 0),
    ("/usr/share/fonts/truetype/arphic/uming.ttc", 0),
    ("/usr/share/fonts/truetype/unfonts-core/UnDotum.ttf", 0),
    ("/usr/share/fonts/truetype/nanum/NanumGothic.ttf", 0),
    ("/usr/share/fonts/truetype/fonts-japanese-gothic.ttf", 0),
    ("/System/Library/Fonts/Supplemental/Arial Unicode.ttf", 0),
    ("/Library/Fonts/Arial Unicode.ttf", 0),
    ("/System/Library/Fonts/STHeiti Light.ttc", 0),
    ("/System/Library/Fonts/AppleSDGothicNeo.ttc", 0),
]
_CID_FALLBACKS = (   # ReportLab built-in Adobe CID fonts (never embedded): last resort for CJK
    ("HYGothic-Medium", lambda ch: "\uac00" <= ch <= "\ud7af" or "\u1100" <= ch <= "\u11ff" or "\u3130" <= ch <= "\u318f"),
    ("STSong-Light", lambda ch: ("\u4e00" <= ch <= "\u9fff" or "\u3400" <= ch <= "\u4dbf" or "\uf900" <= ch <= "\ufaff"
                                 or "\u3000" <= ch <= "\u30ff" or "\u31f0" <= ch <= "\u31ff" or "\uff00" <= ch <= "\uffef")),
)


# A further fallback font must add at least this many characters the earlier ones lack (e.g. a Hangul
# font after a Chinese one); otherwise it would only take one of the three slots.
_MIN_NEW_GLYPHS = 500


def _windows_fallbacks() -> list[tuple[str, int]]:
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    if not windir:
        return []
    fd = Path(windir) / "Fonts"
    # Han (YaHei), Hangul (Malgun) and kana (MS Gothic) first: YaHei has no Hangul, and only three are kept
    return [(str(fd / n), 0) for n in ("msyh.ttc", "msyh.ttf", "malgun.ttf", "msgothic.ttc", "simsun.ttc",
                                       "arialuni.ttf")]


_fallbacks: list[FontInfo] | None = None


def get_fallback_fonts(use_cid: bool = True) -> list[FontInfo]:
    """Fallback fonts for characters the main font lacks (registered lazily, once). Up to three embedded
    TrueType fonts, then the built-in CID fonts."""
    global _fallbacks
    with _font_lock:
        if _fallbacks is None:
            found: list[FontInfo] = []
            cands: list[tuple[str, int]] = []
            for p in (os.environ.get("WCP_PDF_FONT_FALLBACK") or "").split(os.pathsep):
                if p.strip():
                    cands.append((p.strip(), 0))
            cands += _windows_fallbacks() + _FALLBACK_CANDIDATES
            seen: set[str] = set()
            for path, idx in cands:
                if len(found) >= 3 or path in seen or not Path(path).is_file():
                    continue
                seen.add(path)
                name = f"WCPFallback{len(found)}"
                try:
                    f = TTFont(name, path, subfontIndex=idx)
                    pdfmetrics.registerFont(f)
                except Exception:  # noqa: BLE001 - CFF outlines / damaged file: try the next one
                    continue
                from reportlab.lib.fonts import addMapping
                for b in (0, 1):
                    for i in (0, 1):
                        addMapping(name, b, i, name)
                cmap = set(getattr(f.face, "charToGlyph", {}).keys())
                covered = set().union(*(x.charmap or () for x in found))
                if cmap and (not found or len(cmap - covered) >= _MIN_NEW_GLYPHS):
                    found.append(FontInfo(name, name, cmap))
            for name, pred in _CID_FALLBACKS:
                try:
                    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
                    pdfmetrics.registerFont(UnicodeCIDFont(name))
                    found.append(FontInfo(name, name, None, predicate=pred, embedded=False))
                except Exception:  # noqa: BLE001 - CID font data missing in a trimmed reportlab build
                    continue
            _fallbacks = found
        return [f for f in _fallbacks if use_cid or f.embedded]


def font_safe(s: str, font: FontInfo) -> str:
    """Replace characters the font cannot render (transliterate via NFKD where possible)."""
    return "".join(ch if ch in "\n\t" or font.supports(ch) else pdf_text.transliterate(ch, font.supports)
                   for ch in s)


def _needs_fallback(s: str, font: FontInfo) -> bool:
    return any(not (ch in "\n\t" or font.supports(ch)) for ch in s)


def _measure(s: str, font: FontInfo, fallbacks: list[FontInfo], size: float, bold: bool = False) -> float:
    w = 0.0
    for text, f in pdf_text.font_runs(s, font, fallbacks):
        name = (font.bold if bold else font.regular) if f is None or f is font else f.regular
        w += pdfmetrics.stringWidth(text, name, size)
    return w


def prepare_text(v: Any, font: FontInfo, limit: int = MAX_CELL_CHARS, *, width: float | None = None,
                 size: float = 7.5, bold: bool = False) -> tuple[str, bool]:
    """Display text -> (safe Paragraph markup, right-to-left paragraph?).

    Controls stripped, truncated, Arabic shaped, RTL text wrapped to ``width`` (points) in logical order and
    reordered per line, missing glyphs drawn with a fallback font, XML-escaped, newlines -> ``<br/>``."""
    s = strip_controls(to_text(v)).replace("\t", "    ").replace("\r\n", "\n").replace("\r", "\n")
    if len(s) > limit:
        s = s[:limit] + f"… [{len(s) - limit} more chars]"
    fallbacks = get_fallback_fonts() if (font.unicode and _needs_fallback(s, font)) else []
    rtl = False
    if font.unicode and pdf_text.has_rtl(s):
        s = pdf_text.shape_arabic(s, font.supports)
        rtl = pdf_text.base_direction(s) == "rtl"
        if width:
            lines = pdf_text.wrap_logical(s, max(10.0, width - 2), lambda t: _measure(t, font, fallbacks, size, bold))
        else:
            lines = s.split("\n")
        s = "\n".join(pdf_text.visual_line(line, 1 if rtl else 0) for line in lines)
    return pdf_text.markup(s, font, fallbacks), rtl


def para_text(v: Any, font: FontInfo, limit: int = MAX_CELL_CHARS, *, width: float | None = None,
              size: float = 7.5) -> str:
    """Display text -> safe Paragraph markup (see :func:`prepare_text`)."""
    return prepare_text(v, font, limit, width=width, size=size)[0]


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
    def __init__(self, out: Any, *, title: str, font: FontInfo, pagesize: Any, subject: str = "",
                 keywords: Sequence[str] = (), lang: str = "en", generated_at: _dt.datetime | None = None,
                 **kw: Any):
        clean_title = strip_controls(title, keep_newlines=False)[:200]
        super().__init__(out, pagesize=pagesize, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=20 * mm,
                         bottomMargin=18 * mm, title=clean_title, author=GENERATOR, creator=GENERATOR,
                         subject=strip_controls(subject, keep_newlines=False)[:300], keywords=list(keywords),
                         lang=lang or "en", displayDocTitle=True, **kw)
        self.wcp_title = title
        self.font = font
        self.stamp = (generated_at or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc) \
            .strftime("%Y-%m-%d %H:%M UTC")
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body")
        self.addPageTemplates([PageTemplate("cover", [frame], onPage=self._cover_page),
                               PageTemplate("body", [frame], onPage=self._body_page)])

    def _cover_page(self, c: Any, doc: Any) -> None:
        c._wcp_draw_total = None

    def _header_text(self, avail: float) -> str:
        font = self.font
        t = strip_controls(self.wcp_title, keep_newlines=False)
        if font.unicode and pdf_text.has_rtl(t):
            t = pdf_text.shape_arabic(t, font.supports)
            t = pdf_text.visual_line(t, 1 if pdf_text.base_direction(t) == "rtl" else 0)
        t = font_safe(t, font)
        if pdfmetrics.stringWidth(t, font.regular, 8) <= avail:
            return t
        while t and pdfmetrics.stringWidth(t + "…", font.regular, 8) > avail:
            t = t[:-1]
        return t + "…"

    def _body_page(self, c: Any, doc: Any) -> None:
        font = self.font
        w, h = self.pagesize
        c.saveState()
        c.setFont(font.regular, 8)
        c.setFillColor(colors.HexColor("#555555"))
        right_w = pdfmetrics.stringWidth(GENERATOR, font.regular, 8)
        c.drawString(self.leftMargin, h - 12 * mm, self._header_text(self.width - right_w - 8 * mm))
        c.drawRightString(w - self.rightMargin, h - 12 * mm, GENERATOR)
        c.setStrokeColor(colors.HexColor("#cccccc"))
        c.line(self.leftMargin, h - 13.5 * mm, w - self.rightMargin, h - 13.5 * mm)
        c.restoreState()
        page = c.getPageNumber()
        left, right = self.leftMargin, w - self.rightMargin
        stamp = self.stamp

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
            level, text, toc_markup = flowable._wcp_toc
            key = f"h{id(flowable)}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=level, closed=False)
            # the TOC renders entries as Paragraph markup: pass the escaped form, never raw text
            self.notify("TOCEntry", (level, toc_markup, self.page, key))


def _styles(font: FontInfo) -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    st = {
        "title": ParagraphStyle("t", parent=base["Title"], fontName=font.bold, fontSize=24, leading=30, spaceAfter=10),
        "subtitle": ParagraphStyle("st", parent=base["Normal"], fontName=font.regular, fontSize=13, leading=17,
                                   alignment=TA_CENTER, textColor=colors.HexColor("#333333")),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName=font.bold, fontSize=16, leading=20, spaceBefore=6,
                             spaceAfter=8),
        "body": ParagraphStyle("b", parent=base["Normal"], fontName=font.regular, fontSize=9.5, leading=12.5),
        "body_rtl": ParagraphStyle("br", parent=base["Normal"], fontName=font.regular, fontSize=9.5, leading=12.5,
                                   alignment=TA_RIGHT),
        "cell": ParagraphStyle("c", parent=base["Normal"], fontName=font.regular, fontSize=7.5, leading=9.2,
                               splitLongWords=1),
        "cell_rtl": ParagraphStyle("cr", parent=base["Normal"], fontName=font.regular, fontSize=7.5, leading=9.2,
                                   splitLongWords=1, alignment=TA_RIGHT),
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


CELL_PAD = 3.0          # left/right padding of table cells (points)


def _min_width(c: Column, font: FontInfo, sample: list[Mapping[str, Any]]) -> float:
    """Narrowest width that keeps the header words and short tokens (severity labels, numbers) unbroken."""
    words = [w for w in strip_controls(c.title, keep_newlines=False).split() if w] or [c.key]
    need = max(pdfmetrics.stringWidth(font_safe(w, font), font.bold, 7.8) for w in words)
    if c.type == "severity":
        need = max(need, pdfmetrics.stringWidth("CRITICAL", font.regular, 7.5))
    elif c.type in ("int", "float", "bool", "date", "datetime"):
        for r in sample[:100]:
            t = font_safe(to_text(r.get(c.key))[:24], font)
            need = max(need, pdfmetrics.stringWidth(t, font.regular, 7.5))
    return min(need, 90.0) + 2 * CELL_PAD + 1


def _col_widths(cols: list[Column], sample: list[Mapping[str, Any]], avail: float,
                font: FontInfo | None = None) -> list[float]:
    weights = []
    for c in cols:
        if c.width:
            weights.append(float(c.width))
            continue
        lens = [min(60, len(to_text(r.get(c.key)))) for r in sample[:100]]
        avg = (sum(lens) / len(lens)) if lens else 8
        weights.append(max(5.0, min(40.0, max(avg, len(c.title) * 0.8))))
    total = sum(weights) or 1
    widths = [avail * w / total for w in weights]
    if font is None:
        return widths
    mins = [_min_width(c, font, sample) for c in cols]
    if sum(mins) >= avail:                      # cannot honour every minimum: scale them
        return [avail * m / sum(mins) for m in mins]
    for _ in range(len(cols)):                  # raise narrow columns, take the space from the others
        short = [i for i, w in enumerate(widths) if w < mins[i] - 0.01]
        if not short:
            break
        for i in short:
            widths[i] = mins[i]
        fixed = set(short) | {i for i, w in enumerate(widths) if w <= mins[i] + 0.01}
        flex = [i for i in range(len(cols)) if i not in fixed]
        spare = avail - sum(widths[i] for i in fixed)
        flex_total = sum(weights[i] for i in flex) or 1
        for i in flex:
            widths[i] = spare * weights[i] / flex_total
    return widths


def _fit_cell(v: Any, font: FontInfo, limit: int, width: float, style: ParagraphStyle, st: dict,
              max_h: float) -> Paragraph:
    """Paragraph for one cell, shortened until it is no taller than ``max_h`` (reportlab cannot split a
    table row across pages, so an over-tall row aborts the whole PDF with a LayoutError)."""
    while True:
        text, rtl = prepare_text(v, font, limit, width=width, size=style.fontSize)
        p = Paragraph(text, st["cell_rtl" if rtl else "cell"] if style is st["cell"] else style)
        if limit <= 60 or len(text) < 400:
            return p
        _, h = p.wrap(width, 1e6)
        if h <= max_h:
            return p
        limit = max(60, int(limit * max_h / h * 0.9))


def table_flowable(rows: Sequence[Mapping[str, Any]], cols: list[Column], font: FontInfo, st: dict, avail: float,
                   max_row_h: float = 400.0) -> LongTable:
    widths = _col_widths(cols, list(rows), avail, font)
    inner = [max(10.0, w - 2 * CELL_PAD) for w in widths]
    data = [[Paragraph(prepare_text(c.title, font, 200, width=inner[i], size=7.8, bold=True)[0], st["head"])
             for i, c in enumerate(cols)]]
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8c8c8")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f6f8")]),
        ("LEFTPADDING", (0, 0), (-1, -1), CELL_PAD), ("RIGHTPADDING", (0, 0), (-1, -1), CELL_PAD),
        ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]
    sev_idx = [i for i, c in enumerate(cols) if c.type == "severity"]
    # first guess at the characters that fit in a cell no taller than max_row_h; _fit_cell verifies
    lines = max(4, int((max_row_h - 6) / st["cell"].leading))
    limits = [max(120, min(MAX_CELL_CHARS, int(w / 4.6) * lines)) for w in inner]
    for ri, r in enumerate(rows, start=1):
        line = []
        for ci, c in enumerate(cols):
            v = r.get(c.key)
            if c.type == "severity" and v is not None:
                v = norm_severity(v)
            line.append(_fit_cell(v, font, limits[ci], inner[ci], st["cell"], st, max_row_h - 6))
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
        wide = wide or len(cols) >= 7
        prepared.append((t.title, t.text, cols, rows, extra))
    pagesize = landscape(A4) if wide else A4
    keywords = [GENERATOR, "security report", doc_model.kind]
    doc = _Doc(out, title=doc_model.title or "Report", font=font, pagesize=pagesize, subject=doc_model.subtitle,
               keywords=keywords, lang=doc_model.language, generated_at=doc_model.generated_at)
    avail = doc.width
    max_row_h = doc.height * 0.85 - 30       # room for the repeated header row
    story: list[Any] = []
    # ----- cover
    story.append(Spacer(1, (12 if wide else 35) * mm))
    story.append(Paragraph(para_text(doc_model.title or "Report", font, 300, width=avail, size=24), st["title"]))
    if doc_model.subtitle:
        story.append(Paragraph(para_text(doc_model.subtitle, font, 500, width=avail, size=13), st["subtitle"]))
    story.append(Spacer(1, 6 * mm))
    gen = doc_model.generated_at.astimezone(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(Paragraph(para_text(f"Generated {gen} by {GENERATOR} {version()}", font), st["subtitle"]))
    story.append(Spacer(1, (8 if wide else 10) * mm))
    facts = [{"k": k, "v": v} for k, v in doc_model.summary.items() if v not in (None, "")]
    fact_cols = [Column("k", "Field", width=30), Column("v", "Value", width=70)]
    has_chart = doc_model.severity_counts is not None
    if wide and facts and has_chart:
        # landscape: facts and chart side by side so the cover stays on one page
        half = (avail - 8 * mm) / 2
        side = Table([[table_flowable(facts, fact_cols, font, st, half, 60 * mm),
                       severity_chart(doc_model.severity_counts or {}, font, width=half)]],
                     colWidths=[half + 8 * mm, half])
        side.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                  ("RIGHTPADDING", (0, 0), (0, 0), 8 * mm), ("RIGHTPADDING", (1, 0), (1, 0), 0)]))
        story.append(side)
    else:
        if facts:
            story.append(table_flowable(facts, fact_cols, font, st, min(avail, 150 * mm), 60 * mm))
            story.append(Spacer(1, 8 * mm))
        if has_chart:
            story.append(severity_chart(doc_model.severity_counts or {}, font, width=min(avail, 160 * mm)))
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
        plain_title = strip_controls(title or f"Table {i + 1}", keep_newlines=False)[:300]
        h_markup = para_text(plain_title, font, 300, width=avail, size=16)
        h = Paragraph(h_markup, st["h1"])
        h._wcp_toc = (0, plain_title, para_text(plain_title, font, 300, width=avail - 60, size=10))
        block = [h]
        if text:
            body, rtl = prepare_text(text, font, 5000, width=avail, size=9.5)
            block.append(Paragraph(body, st["body_rtl" if rtl else "body"]))
            block.append(Spacer(1, 3 * mm))
        block.append(Paragraph(para_text(f"{len(rows) + extra} row(s)", font), st["small"]))
        story.append(KeepTogether(block))
        story.append(Spacer(1, 2 * mm))
        if cols and rows:
            story.append(table_flowable(rows, cols, font, st, avail, max_row_h))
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
        story.append(CondPageBreak(40 * mm))          # never leave the heading alone at the page bottom
        story.append(Paragraph(para_text("Metadata", font), st["h1"]))
        meta = [{"k": k, "v": v} for k, v in doc_model.metadata.items()]
        story.append(table_flowable(meta, [Column("k", "Field", width=30), Column("v", "Value", width=70)], font, st,
                                    avail, max_row_h))
    if toc and prepared:
        doc.multiBuild(story, canvasmaker=_NumberedCanvas)
    else:
        doc.build(story, canvasmaker=_NumberedCanvas)
    return sum(len(p[3]) for p in prepared)
