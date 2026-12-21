"""Token estimation, budgeting and chunking (tokenizer-free, conservative, deterministic)."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass

_WORD = re.compile(r"\w+|[^\w\s]", re.UNICODE)
_PARA_SPLIT = re.compile(r"\n\s*\n")
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[\"'(\[]?[A-Z0-9])")


def estimate_tokens(text: str) -> int:
    """Upper-bound-ish token estimate: max(chars/3.5, words*1.3). Cheap and model-agnostic."""
    if not text:
        return 0
    chars = len(text)
    words = len(_WORD.findall(text[:2_000_000]))
    return int(math.ceil(max(chars / 3.5, words * 1.3)))


def truncate_to_tokens(text: str, max_tokens: int) -> str:
    if estimate_tokens(text) <= max_tokens:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if estimate_tokens(text[:mid]) <= max_tokens:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo]


@dataclass(frozen=True)
class TextChunk:
    index: int
    start: int          # char offsets into the original text
    end: int
    text: str
    tokens: int


def _segments(text: str) -> list[tuple[int, int]]:
    """Split into sentence-ish segments (offsets), keeping paragraphs as boundaries."""
    segs: list[tuple[int, int]] = []
    pos = 0
    for para in _PARA_SPLIT.split(text):
        start = text.find(para, pos) if para else pos
        if start < 0:
            start = pos
        p_end = start + len(para)
        s = start
        for m in _SENT_SPLIT.finditer(para):
            e = start + m.start()
            if e > s:
                segs.append((s, e))
            s = start + m.end()
        if p_end > s:
            segs.append((s, p_end))
        pos = p_end
    # split over-long segments on whitespace
    out: list[tuple[int, int]] = []
    for s, e in segs:
        while e - s > 2400:
            cut = text.rfind(" ", s, s + 2000)
            cut = cut if cut > s else s + 2000
            out.append((s, cut))
            s = cut
        if text[s:e].strip():
            out.append((s, e))
    return out


def chunk_text(text: str, chunk_tokens: int = 320, overlap_tokens: int = 40) -> list[TextChunk]:
    """Greedy sentence packing into chunks of about ``chunk_tokens`` with sentence-level overlap.
    Offsets refer to ``text`` so chunks can be cited back to the source."""
    text = text or ""
    if not text.strip():
        return []
    segs = _segments(text)
    chunks: list[TextChunk] = []
    i = 0
    while i < len(segs):
        j = i
        tok = 0
        while j < len(segs):
            t = estimate_tokens(text[segs[j][0]:segs[j][1]])
            if tok and tok + t > chunk_tokens:
                break
            tok += t
            j += 1
        s, e = segs[i][0], segs[j - 1][1]
        chunks.append(TextChunk(len(chunks), s, e, text[s:e].strip(), estimate_tokens(text[s:e])))
        if j >= len(segs):
            break
        # overlap: step back over trailing segments worth <= overlap_tokens
        back, k = 0, j
        while k - 1 > i and overlap_tokens > 0:
            t = estimate_tokens(text[segs[k - 1][0]:segs[k - 1][1]])
            if back + t > overlap_tokens:
                break
            back += t
            k -= 1
        i = k if k > i else j
    return chunks


def stable_chunk_id(namespace: str, doc_id: str, chunk: TextChunk) -> str:
    """Deterministic id: changes when the chunk text or its position changes."""
    h = hashlib.sha256(chunk.text.encode("utf-8")).hexdigest()[:16]
    key = f"{namespace}\x1f{doc_id}\x1f{chunk.start}\x1f{h}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def content_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


class TokenBudget:
    """Simple budget tracker for prompt assembly."""

    def __init__(self, total: int):
        self.total = max(0, int(total))
        self.used = 0

    @property
    def remaining(self) -> int:
        return max(0, self.total - self.used)

    def fits(self, text: str) -> bool:
        return estimate_tokens(text) <= self.remaining

    def take(self, text: str) -> bool:
        t = estimate_tokens(text)
        if t > self.remaining:
            return False
        self.used += t
        return True
