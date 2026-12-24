"""Text preparation for the PDF writer: font fallback, Arabic shaping and bidirectional reordering.

ReportLab draws glyphs in the order it receives them and only shapes/reorders text when the optional
``uharfbuzz``/``rlbidi`` packages are installed. Without them Hebrew and Arabic come out mirrored (logical
order drawn left to right) and Arabic letters unjoined, and characters missing from the main font (CJK)
become "?" or boxes. This module fixes that with the standard library only:

* **Font fallback** - runs of characters the main font lacks are wrapped in ``<font name=...>`` for a
  fallback font that has them (an embedded TrueType CJK font found on the machine, or one of ReportLab's
  built-in Adobe CID fonts as a last resort).
* **Arabic shaping** - letters are replaced by their contextual presentation forms (isolated, initial,
  medial, final, lam-alef ligatures). The table is derived at run time from :mod:`unicodedata`
  compatibility decompositions of the Arabic Presentation Forms blocks, so no data is copied.
* **Bidi** - a subset of the Unicode Bidirectional Algorithm (UAX #9) without explicit embeddings:
  paragraph level (P2/P3), weak types W1-W7, neutrals N1/N2, implicit levels I1/I2, reordering L2 and
  mirroring L4. Explicit embedding/override/isolate controls never reach this code: the report pipeline
  strips them (``strip_controls``) because they enable "trojan source" style spoofing.
  Text is wrapped into lines in logical order *before* reordering, as UAX #9 requires, so multi-line
  right-to-left cells read top to bottom correctly.
"""

from __future__ import annotations

import functools
import unicodedata
from typing import Callable, Iterable, Protocol
from xml.sax.saxutils import escape as _xml_escape

_RTL_TYPES = frozenset(("R", "AL"))


class _FontLike(Protocol):
    regular: str

    def supports(self, ch: str) -> bool: ...


# --------------------------------------------------------------- detection --
def has_rtl(s: str) -> bool:
    """True if ``s`` contains a strong right-to-left character (Hebrew, Arabic, Syriac, Thaana, N'Ko...)."""
    return any(unicodedata.bidirectional(ch) in _RTL_TYPES for ch in s)


def base_direction(s: str) -> str:
    """Paragraph direction from the first strong character (UAX #9 P2/P3): ``"rtl"`` or ``"ltr"``."""
    for ch in s:
        t = unicodedata.bidirectional(ch)
        if t == "L":
            return "ltr"
        if t in _RTL_TYPES:
            return "rtl"
    return "ltr"


# ---------------------------------------------------------- Arabic shaping --
@functools.lru_cache(maxsize=1)
def _arabic_tables() -> tuple[dict[str, dict[str, str]], dict[tuple[str, str], dict[str, str]]]:
    """(forms[base][form] -> presentation char, ligatures[(lam, alef)][form] -> char) from unicodedata."""
    forms: dict[str, dict[str, str]] = {}
    ligs: dict[tuple[str, str], dict[str, str]] = {}
    for start, end in ((0xFB50, 0xFDFF), (0xFE70, 0xFEFF)):
        for cp in range(start, end + 1):
            dec = unicodedata.decomposition(chr(cp))
            if not dec.startswith("<"):
                continue
            tag, _, rest = dec.partition(" ")
            form = tag.strip("<>")
            if form not in ("isolated", "initial", "medial", "final"):
                continue
            parts = [chr(int(x, 16)) for x in rest.split()]
            if len(parts) == 1:
                forms.setdefault(parts[0], {}).setdefault(form, chr(cp))
            elif len(parts) == 2 and parts[0] == "\u0644" and parts[1] in "\u0622\u0623\u0625\u0627":
                ligs.setdefault((parts[0], parts[1]), {}).setdefault(form, chr(cp))
    return forms, ligs


def _joining(ch: str, forms: dict[str, dict[str, str]]) -> str:
    """'D' dual-joining, 'R' right-joining, 'C' join-causing, 'T' transparent, 'U' non-joining."""
    if ch == "\u0640" or ch == "\u200d":      # tatweel, ZWJ
        return "C"
    if unicodedata.category(ch) in ("Mn", "Me", "Cf") and ch != "\u200c":
        return "T"
    f = forms.get(ch)
    if not f:
        return "U"
    if "initial" in f or "medial" in f:
        return "D"
    if "final" in f:
        return "R"
    return "U"


def shape_arabic(s: str, supports: Callable[[str], bool] | None = None) -> str:
    """Replace Arabic letters by contextual presentation forms (only forms ``supports`` accepts)."""
    if not any("\u0600" <= ch <= "\u06ff" or "\u0750" <= ch <= "\u077f" for ch in s):
        return s
    forms, ligs = _arabic_tables()
    ok = supports or (lambda _c: True)
    jt = [_joining(ch, forms) for ch in s]
    n = len(s)

    def neighbour(i: int, step: int) -> str:
        j = i + step
        while 0 <= j < n and jt[j] == "T":
            j += step
        return jt[j] if 0 <= j < n else "U"

    out: list[str] = []
    i = 0
    while i < n:
        ch = s[i]
        t = jt[i]
        if t not in ("D", "R"):
            out.append(ch)
            i += 1
            continue
        prev_joins = neighbour(i, -1) in ("D", "C")
        nxt = s[i + 1] if i + 1 < n else ""
        if ch == "\u0644" and (ch, nxt) in ligs:                       # lam-alef ligature
            lig = ligs[(ch, nxt)].get("final" if prev_joins else "isolated")
            if lig and ok(lig):
                out.append(lig)
                i += 2
                continue
        next_joins = t == "D" and neighbour(i, 1) in ("D", "R", "C")
        form = ("medial" if prev_joins and next_joins else "final" if prev_joins else
                "initial" if next_joins else "isolated")
        cand = forms.get(ch, {})
        glyph = cand.get(form) or (cand.get("final") if form == "medial" else None) or cand.get("isolated")
        out.append(glyph if glyph and ok(glyph) else ch)
        i += 1
    return "".join(out)


# --------------------------------------------------------------------- bidi --
_MIRROR = {"(": ")", ")": "(", "[": "]", "]": "[", "{": "}", "}": "{", "<": ">", ">": "<", "«": "»", "»": "«",
           "‹": "›", "›": "‹", "⁅": "⁆", "⁆": "⁅", "≤": "≥", "≥": "≤"}
_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = frozenset(_OPEN.values())


def _resolved_types(s: str, base_level: int) -> list[str]:
    """Bidi classes after weak-type rules W1-W7 (no explicit embeddings: one isolating run sequence)."""
    sor = "R" if base_level else "L"
    types = [unicodedata.bidirectional(ch) or "L" for ch in s]
    # control/format characters that survived (should not happen) are treated as neutral
    types = ["ON" if t in ("LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI", "BN") else t for t in types]
    prev = sor
    for i, t in enumerate(types):                       # W1: NSM takes the previous type
        if t == "NSM":
            types[i] = prev
        else:
            prev = types[i]
    last_strong = sor
    for i, t in enumerate(types):                       # W2: EN after AL -> AN ; W3: AL -> R
        if t == "EN" and last_strong == "AL":
            types[i] = "AN"
        if t in ("L", "R", "AL"):
            last_strong = t
    types = ["R" if t == "AL" else t for t in types]
    for i in range(1, len(types) - 1):                  # W4: single separators between numbers
        if types[i] == "ES" and types[i - 1] == "EN" == types[i + 1]:
            types[i] = "EN"
        elif types[i] == "CS" and types[i - 1] == types[i + 1] and types[i - 1] in ("EN", "AN"):
            types[i] = types[i - 1]
    i = 0                                               # W5: ET sequences adjacent to EN become EN
    while i < len(types):
        if types[i] == "ET":
            j = i
            while j < len(types) and types[j] == "ET":
                j += 1
            if (i > 0 and types[i - 1] == "EN") or (j < len(types) and types[j] == "EN"):
                for k in range(i, j):
                    types[k] = "EN"
            i = j
        else:
            i += 1
    types = ["ON" if t in ("ET", "ES", "CS") else t for t in types]   # W6
    last_strong = sor
    for i, t in enumerate(types):                       # W7: EN after L (or sor L) -> L
        if t == "EN" and last_strong == "L":
            types[i] = "L"
        if t in ("L", "R"):
            last_strong = t
    return types


def _levels(s: str, base_level: int) -> list[int]:
    types = _resolved_types(s, base_level)
    sor = eor = "R" if base_level else "L"
    n = len(types)
    strong = ["R" if t in ("R", "EN", "AN") else t for t in types]   # N0/N1: numbers count as R
    e = "R" if base_level else "L"
    # N0: paired brackets take the embedding direction if it occurs inside them, else the opposite
    # direction when it occurs inside and is also the context before the opening bracket.
    stack: list[tuple[str, int]] = []
    pairs: list[tuple[int, int]] = []
    for i, ch in enumerate(s):
        if ch in _OPEN and len(stack) < 63:
            stack.append((_OPEN[ch], i))
        elif ch in _CLOSE:
            for k in range(len(stack) - 1, -1, -1):
                if stack[k][0] == ch:
                    pairs.append((stack[k][1], i))
                    del stack[k:]
                    break
    for o, c in sorted(pairs):
        inside = {strong[k] for k in range(o + 1, c)} & {"L", "R"}
        if not inside:
            continue
        if e in inside:
            res = e
        else:
            ctx = next((strong[k] for k in range(o - 1, -1, -1) if strong[k] in ("L", "R")), sor)
            res = ctx if ctx != e else e
        strong[o] = strong[c] = types[o] = types[c] = res
    i = 0
    while i < n:                                        # N1/N2 for neutral runs (B, S, WS, ON)
        if strong[i] in ("B", "S", "WS", "ON"):
            j = i
            while j < n and strong[j] in ("B", "S", "WS", "ON"):
                j += 1
            before = strong[i - 1] if i > 0 else sor
            after = strong[j] if j < n else eor
            res = before if before == after else ("R" if base_level else "L")
            for k in range(i, j):
                types[k] = res
            i = j
        else:
            i += 1
    levels = []
    for t in types:                                     # I1/I2
        if base_level == 0:
            levels.append(1 if t == "R" else 2 if t in ("AN", "EN") else 0)
        else:
            levels.append(2 if t in ("L", "EN", "AN") else 1)
    # L1: trailing whitespace goes back to the paragraph level
    k = n - 1
    while k >= 0 and unicodedata.bidirectional(s[k]) in ("WS", "S", "B"):
        levels[k] = base_level
        k -= 1
    return levels


def visual_line(line: str, base_level: int) -> str:
    """Reorder one line from logical to visual order (UAX #9 L2) and mirror brackets in RTL runs (L4)."""
    if not line:
        return line
    levels = _levels(line, base_level)
    chars = [(_MIRROR.get(ch, ch) if lv % 2 else ch) for ch, lv in zip(line, levels)]
    idx = list(range(len(chars)))
    top = max(levels)
    low_odd = min((lv for lv in levels if lv % 2), default=top + 1)
    for lv in range(top, low_odd - 1, -1):
        i = 0
        while i < len(idx):
            if levels[idx[i]] >= lv:
                j = i
                while j < len(idx) and levels[idx[j]] >= lv:
                    j += 1
                idx[i:j] = idx[i:j][::-1]
                i = j
            else:
                i += 1
    return "".join(chars[k] for k in idx)


def wrap_logical(text: str, width: float, measure: Callable[[str], float]) -> list[str]:
    """Greedy word wrap in logical order; words longer than ``width`` are split by character."""
    lines: list[str] = []
    for para in text.split("\n"):
        words = para.split(" ")
        cur = ""
        for w in words:
            cand = f"{cur} {w}" if cur else w
            if measure(cand) <= width or not cur:
                cur = cand
            else:
                lines.append(cur)
                cur = w
            while measure(cur) > width and len(cur) > 1:            # split over-long words
                k = len(cur) - 1
                while k > 1 and measure(cur[:k]) > width:
                    k -= 1
                lines.append(cur[:k])
                cur = cur[k:]
        lines.append(cur)
    return lines


# ------------------------------------------------------------ font fallback --
def font_runs(s: str, main: _FontLike, fallbacks: Iterable[_FontLike]) -> list[tuple[str, _FontLike | None]]:
    """Split ``s`` into runs drawn by the same font. ``None`` marks characters no font has (the caller
    transliterates or replaces them)."""
    fbs = list(fallbacks)
    runs: list[tuple[str, _FontLike | None]] = []

    def pick(ch: str) -> _FontLike | None:
        if ch in "\n\t " or main.supports(ch):
            return main
        for f in fbs:
            if f.supports(ch):
                return f
        return None

    for ch in s:
        f = pick(ch)
        if runs and runs[-1][1] is f:
            runs[-1] = (runs[-1][0] + ch, f)
        else:
            runs.append((ch, f))
    return runs


def transliterate(ch: str, supports: Callable[[str], bool]) -> str:
    """NFKD decomposition without combining marks if every part is supported, else ``?``."""
    decomp = "".join(c for c in unicodedata.normalize("NFKD", ch) if not unicodedata.combining(c))
    return decomp if decomp and all(supports(c) for c in decomp) else "?"


def markup(s: str, main: _FontLike, fallbacks: Iterable[_FontLike]) -> str:
    """XML-escaped Paragraph markup with ``<font>`` tags for fallback runs; ``\\n`` becomes ``<br/>``."""
    out: list[str] = []
    fbs = list(fallbacks)
    for text, f in font_runs(s, main, fbs):
        if f is None:
            text = "".join(transliterate(ch, main.supports) for ch in text)
            f = main
        esc = _xml_escape(text).replace("\n", "<br/>")
        out.append(esc if f is main else f'<font name="{f.regular}">{esc}</font>')
    return "".join(out)
