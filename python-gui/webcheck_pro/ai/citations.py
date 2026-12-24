"""Post-hoc citation validation.

Every sentence of generated text that makes a claim must cite ``[n]`` with ``n`` in the retrieved
source set. Unknown ids (fabricated citations) are removed and reported; uncited claim sentences are
removed (``mode="strip"``, default) or kept and flagged (``mode="flag"``); cited sentences whose words
barely overlap the cited sources are flagged as ``weak_support``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping

INSUFFICIENT = "Insufficient evidence"
_CITE = re.compile(r"\[(\s*\d{1,4}(?:\s*[,;]\s*\d{1,4})*\s*)\]")
_SENT = re.compile(r"[^.!?\n]+(?:[.!?]+(?:\s*\[[\d,;\s]+\])*|\n|$)")
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9\-']{2,}")
STOP = frozenset("""the and for are was were with that this from have has had not but its into than then
they them their there what which when where who whom will would could should about after before over
under between more most such also only other some any each very can may might been being does did doing
our your his her she him you yes per via upon these those while because since until both either neither
""".split())


@dataclass
class SentenceCheck:
    text: str
    citations: list[int]
    invalid: list[int]
    claim: bool
    support: float               # lexical overlap with the cited sources, 0..1
    status: str                  # ok | uncited | weak_support | non_claim


@dataclass
class CitationReport:
    text: str                                    # cleaned text
    cited_ids: list[int]
    invalid_ids: list[int]
    unsupported: list[str]                       # uncited claim sentences (removed or flagged)
    weak: list[str]
    sentences: list[SentenceCheck] = field(default_factory=list)
    coverage: float = 0.0                        # cited claim sentences / claim sentences
    mean_support: float = 0.0
    insufficient: bool = False

    def to_dict(self) -> dict:
        return {"cited_ids": self.cited_ids, "invalid_citation_ids": self.invalid_ids,
                "unsupported_sentences": self.unsupported, "weakly_supported_sentences": self.weak,
                "coverage": round(self.coverage, 4), "mean_support": round(self.mean_support, 4),
                "insufficient": self.insufficient}


def content_words(text: str) -> set[str]:
    return {w.lower() for w in _WORD.findall(text or "") if w.lower() not in STOP}


def _is_claim(sentence: str) -> bool:
    s = _CITE.sub("", sentence).strip()
    if not s:
        return False
    if s.startswith("#"):
        return False                               # markdown heading
    if s.lower().startswith(INSUFFICIENT.lower()) or "insufficient evidence" in s.lower():
        return False
    if s.endswith(":") and len(s) < 120:
        return False                               # lead-in like "Key findings:"
    if s.endswith("?"):
        return False
    return len(re.findall(r"[^\W\d_][\w'-]*", s)) >= 3


def split_sentences(text: str) -> list[str]:
    """Split into sentences (keeping separators so ``"".join`` restores the text). A period only ends a
    sentence when followed by whitespace, so "nginx 1.18" stays intact; a citation group right after
    the terminator ("... end. [2]") stays with its sentence."""
    parts = re.split(r"(\n|(?<=[.!?])[ \t]+)", text or "")
    out: list[str] = []
    for i in range(0, len(parts), 2):
        seg = parts[i]
        sep = parts[i + 1] if i + 1 < len(parts) else ""
        m = re.match(r"^(\[[\d,;\s]+\])+", seg)
        if m and out:
            out[-1] = out[-1].rstrip(" \t") + " " + m.group(0)
            seg = seg[m.end():].lstrip()
        if seg or sep:
            if not seg.strip() and out:
                out[-1] += seg + sep
            else:
                out.append(seg + sep)
    return out


def validate_citations(text: str, sources: Mapping[int, str], *, mode: str = "strip",
                       min_support: float = 0.12) -> CitationReport:
    """Validate ``[n]`` citations in ``text`` against ``sources`` (id -> source text)."""
    valid_ids = set(sources)
    src_words = {i: content_words(t) for i, t in sources.items()}
    kept: list[str] = []
    checks: list[SentenceCheck] = []
    cited: list[int] = []
    invalid: list[int] = []
    unsupported: list[str] = []
    weak: list[str] = []
    claims = cited_claims = 0
    supports: list[float] = []
    for raw in split_sentences(text):
        ids: list[int] = []
        bad: list[int] = []
        for m in _CITE.finditer(raw):
            for part in re.split(r"[,;]", m.group(1)):
                part = part.strip()
                if part.isdigit():
                    (ids if int(part) in valid_ids else bad).append(int(part))

        def fix(m: re.Match) -> str:
            good = [p.strip() for p in re.split(r"[,;]", m.group(1)) if p.strip().isdigit()
                    and int(p.strip()) in valid_ids]
            return f"[{', '.join(dict.fromkeys(good))}]" if good else ""
        cleaned = _CITE.sub(fix, raw)
        cleaned = re.sub(r"[ \t]+([.,;:!?])", r"\1", cleaned)
        invalid += bad
        claim = _is_claim(raw)
        ids = list(dict.fromkeys(ids))
        support = 0.0
        if ids:
            words = content_words(_CITE.sub("", raw))
            pool = set().union(*(src_words[i] for i in ids))
            support = (len(words & pool) / len(words)) if words else 1.0
        if not claim:
            status = "non_claim"
            kept.append(cleaned)
        elif not ids:
            claims += 1
            status = "uncited"
            unsupported.append(_CITE.sub("", raw).strip())
            if mode == "flag":
                kept.append(cleaned.rstrip() + " [unverified]" + ("\n" if raw.endswith("\n") else " "))
            elif raw.endswith("\n"):
                kept.append("\n")
        else:
            claims += 1
            cited_claims += 1
            supports.append(support)
            status = "ok"
            if support < min_support:
                status = "weak_support"
                weak.append(_CITE.sub("", raw).strip())
            kept.append(cleaned)
            cited += ids
        checks.append(SentenceCheck(raw.strip(), ids, bad, claim, round(support, 4), status))
    out = "".join(kept)
    out = re.sub(r"[ \t]{2,}", " ", out)
    out = re.sub(r"\n{3,}", "\n\n", out).strip()
    insufficient = not cited_claims
    if insufficient and mode != "flag":
        out = f"{INSUFFICIENT}: the retrieved sources do not support an answer." if not out or \
            not any(c.status == "non_claim" and INSUFFICIENT.lower() in c.text.lower() for c in checks) else out
    return CitationReport(out, sorted(set(cited)), sorted(set(invalid)), unsupported, weak, checks,
                          coverage=(cited_claims / claims) if claims else 0.0,
                          mean_support=(sum(supports) / len(supports)) if supports else 0.0,
                          insufficient=insufficient)


def renumber(ids: Iterable[int]) -> dict[int, int]:
    return {old: i + 1 for i, old in enumerate(ids)}
