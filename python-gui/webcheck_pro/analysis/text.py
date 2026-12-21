"""Text normalisation, transliteration, phonetic encodings and fuzzy similarity.

Everything here is pure Python (plus :mod:`rapidfuzz`) and deterministic, so it can be used by search
expansion, entity resolution and the AI package alike.

* :func:`fold` – Unicode diacritic folding / transliteration (``Müller`` → ``muller``; with
  ``german=True`` → ``mueller``), special letters (ß, æ, ø, œ, ł, đ, þ, ı …).
* :func:`soundex`, :func:`metaphone`, :func:`nysiis` – phonetic keys implemented from the published
  algorithms (Russell/Odell Soundex as used by the US census, Lawrence Philips' original Metaphone,
  the New York State Identification and Intelligence System code).
* :func:`normalize_org_name` – organisation name normalisation (legal suffixes, ``&``/``and``,
  punctuation, common abbreviations such as ``Intl`` / ``Corp`` / ``Mfg``).
* :func:`name_similarity` / :func:`org_similarity` – explainable similarity scores (0..1) built on
  ``token_set_ratio`` and Jaro–Winkler.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache

from rapidfuzz import fuzz
from rapidfuzz.distance import JaroWinkler, Levenshtein

# ------------------------------------------------------------------ folding --
_SPECIAL = {
    "ß": "ss", "ẞ": "ss", "æ": "ae", "Æ": "ae", "ø": "o", "Ø": "o", "œ": "oe", "Œ": "oe", "ł": "l", "Ł": "l",
    "đ": "d", "Đ": "d", "ð": "d", "Ð": "d", "þ": "th", "Þ": "th", "ı": "i", "ħ": "h", "Ħ": "h", "ŧ": "t",
    "ĸ": "k", "ŋ": "ng", "ſ": "s", "ʼ": "'", "’": "'", "‘": "'", "‐": "-", "‑": "-", "–": "-", "—": "-",
}
_GERMAN = {"ä": "ae", "ö": "oe", "ü": "ue", "Ä": "ae", "Ö": "oe", "Ü": "ue"}
_SPECIAL_TBL = str.maketrans(_SPECIAL)
_GERMAN_TBL = str.maketrans(_GERMAN)


def fold(text: str, *, german: bool = False, lower: bool = True) -> str:
    """Strip diacritics and transliterate special Latin letters; ``german=True`` maps umlauts to
    ``ae``/``oe``/``ue`` (Müller → mueller) instead of dropping the diaeresis (→ muller)."""
    if not text:
        return ""
    s = str(text)
    if german:
        s = s.translate(_GERMAN_TBL)
    s = s.translate(_SPECIAL_TBL)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    return s.casefold() if lower else s


_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)


def tokens(text: str) -> list[str]:
    """Folded lower-case word tokens."""
    return _TOKEN_RE.findall(fold(text))


@lru_cache(maxsize=100_000)
def spelling_variants(word: str) -> frozenset[str]:
    """Alternative spellings of one word used for matching: plain fold, German fold and the
    ``ue/ae/oe`` → ``u/a/o`` collapse (so *Müller*, *Muller* and *Mueller* share a variant)."""
    w = word.strip()
    if not w:
        return set()
    out = {fold(w), fold(w, german=True)}
    out |= {re.sub(r"(?<=[a-z])([aou])e", r"\1", v) for v in list(out)}
    return frozenset(v for v in out if v)


# ------------------------------------------------------------------ soundex --
_SOUNDEX_CODES = {**dict.fromkeys("bfpv", "1"), **dict.fromkeys("cgjkqsxz", "2"), **dict.fromkeys("dt", "3"),
                  "l": "4", **dict.fromkeys("mn", "5"), "r": "6"}


@lru_cache(maxsize=100_000)
def soundex(word: str) -> str:
    """American Soundex (letter + 3 digits; H/W do not separate equal codes)."""
    s = "".join(ch for ch in fold(word) if "a" <= ch <= "z")
    if not s:
        return ""
    first = s[0]
    out = [first.upper()]
    last = _SOUNDEX_CODES.get(first, "")
    for ch in s[1:]:
        code = _SOUNDEX_CODES.get(ch, "")
        if code and code != last:
            out.append(code)
            if len(out) == 4:
                break
        if ch not in "hw":
            last = code
    return "".join(out).ljust(4, "0")


# ---------------------------------------------------------------- metaphone --
_VOWELS = set("AEIOU")


@lru_cache(maxsize=100_000)
def metaphone(word: str, max_len: int = 8) -> str:
    """Original Metaphone (Lawrence Philips, 1990). ``0`` encodes 'th', ``X`` encodes 'sh'."""
    w = "".join(ch for ch in fold(word).upper() if "A" <= ch <= "Z")
    if not w:
        return ""
    # initial exceptions
    if w[:2] in ("AE", "GN", "KN", "PN", "WR"):
        w = w[1:]
    elif w[0] == "X":
        w = "S" + w[1:]
    elif w[:2] == "WH":
        w = "W" + w[2:]
    # drop duplicate adjacent letters except C
    dedup = [w[0]]
    for ch in w[1:]:
        if ch != dedup[-1] or ch == "C":
            dedup.append(ch)
    w = "".join(dedup)
    n = len(w)
    out: list[str] = []

    def at(i: int) -> str:
        return w[i] if 0 <= i < n else ""

    i = 0
    while i < n and len(out) < max_len:
        c = w[i]
        prev, nxt, nxt2 = at(i - 1), at(i + 1), at(i + 2)
        if c in _VOWELS:
            if i == 0:
                out.append(c)
        elif c == "B":
            if not (prev == "M" and i == n - 1):
                out.append("B")
        elif c == "C":
            if nxt == "I" and nxt2 == "A":
                out.append("X")
            elif nxt == "H":
                out.append("K" if prev == "S" else "X")
                i += 1
            elif nxt in ("I", "E", "Y"):
                if prev != "S":
                    out.append("S")
            else:
                out.append("K")
        elif c == "D":
            if nxt == "G" and nxt2 in ("E", "Y", "I"):
                out.append("J")
                i += 1
            else:
                out.append("T")
        elif c == "G":
            if nxt == "H" and not (i + 2 >= n or nxt2 in _VOWELS):
                pass                                    # silent GH not at end / before vowel
            elif nxt == "N" and (i + 2 == n or (nxt2 == "E" and at(i + 3) == "D" and i + 4 == n)):
                pass                                    # GN / GNED at the end
            elif nxt in ("I", "E", "Y") and prev != "G":
                out.append("J")
            else:
                out.append("K")
        elif c == "H":
            if not (prev in _VOWELS and nxt not in _VOWELS) and prev not in ("C", "S", "P", "T", "G"):
                if nxt in _VOWELS or i == 0:
                    out.append("H")
        elif c == "K":
            if prev != "C":
                out.append("K")
        elif c == "P":
            if nxt == "H":
                out.append("F")
                i += 1
            else:
                out.append("P")
        elif c == "Q":
            out.append("K")
        elif c == "S":
            if nxt == "H":
                out.append("X")
                i += 1
            elif nxt == "I" and nxt2 in ("O", "A"):
                out.append("X")
            else:
                out.append("S")
        elif c == "T":
            if nxt == "I" and nxt2 in ("O", "A"):
                out.append("X")
            elif nxt == "H":
                out.append("0")
                i += 1
            elif not (nxt == "C" and nxt2 == "H"):
                out.append("T")
        elif c == "V":
            out.append("F")
        elif c == "W":
            if nxt in _VOWELS:
                out.append("W")
        elif c == "X":
            out.extend("KS")
        elif c == "Y":
            if nxt in _VOWELS:
                out.append("Y")
        elif c == "Z":
            out.append("S")
        else:                                           # F J L M N R
            out.append(c)
        i += 1
    return "".join(out)[:max_len]


# ------------------------------------------------------------------- nysiis --
@lru_cache(maxsize=100_000)
def nysiis(word: str, max_len: int = 6) -> str:
    """NYSIIS phonetic code (original 1970 rules, truncated to ``max_len``; 0 = no truncation)."""
    w = "".join(ch for ch in fold(word).upper() if "A" <= ch <= "Z")
    if not w:
        return ""
    for a, b in (("MAC", "MCC"), ("KN", "NN"), ("K", "C"), ("PH", "FF"), ("PF", "FF"), ("SCH", "SSS")):
        if w.startswith(a):
            w = b + w[len(a):]
            break
    for a, b in (("EE", "Y"), ("IE", "Y"), ("DT", "D"), ("RT", "D"), ("RD", "D"), ("NT", "D"), ("ND", "D")):
        if w.endswith(a):
            w = w[: -len(a)] + b
            break
    key = [w[0]]
    chars = list(w)
    i = 1
    while i < len(chars):
        c = chars[i]
        rest = "".join(chars[i:])
        if rest.startswith("EV"):
            rep = "AF"
        elif c in "AEIOU":
            rep = "A"
        elif c == "Q":
            rep = "G"
        elif c == "Z":
            rep = "S"
        elif c == "M":
            rep = "N"
        elif rest.startswith("KN"):
            rep = "N"
        elif c == "K":
            rep = "C"
        elif rest.startswith("SCH"):
            rep = "SSS"
        elif rest.startswith("PH"):
            rep = "FF"
        elif c == "H" and (chars[i - 1] not in "AEIOU" or (i + 1 < len(chars) and chars[i + 1] not in "AEIOU")):
            rep = chars[i - 1]
        elif c == "W" and chars[i - 1] in "AEIOU":
            rep = chars[i - 1]
        else:
            rep = c
        chars[i:i + len(rep)] = list(rep)
        for ch in rep:
            if ch != key[-1]:
                key.append(ch)
        i += len(rep)
    k = "".join(key)
    if k.endswith("S") and len(k) > 1:
        k = k[:-1]
    if k.endswith("AY"):
        k = k[:-2] + "Y"
    if k.endswith("A") and len(k) > 1:
        k = k[:-1]
    return k[:max_len] if max_len else k


def phonetic_keys(word: str) -> dict[str, str]:
    return {"soundex": soundex(word), "metaphone": metaphone(word), "nysiis": nysiis(word)}


def phonetic_match(a: str, b: str) -> bool:
    """True when two words share a Metaphone or NYSIIS code (Soundex alone is too coarse)."""
    if not a or not b:
        return False
    ma, mb = metaphone(a), metaphone(b)
    if ma and ma == mb:
        return True
    na, nb = nysiis(a), nysiis(b)
    return bool(na) and na == nb


# ------------------------------------------------------- organisation names --
#: Abbreviation → expansion (applied token-wise before legal suffix removal).
ORG_ABBREVIATIONS: dict[str, str] = {
    "intl": "international", "int'l": "international", "corp": "corporation", "co": "company",
    "cos": "companies", "mfg": "manufacturing", "mfrs": "manufacturers", "bros": "brothers",
    "assn": "association", "assoc": "association", "natl": "national", "nat'l": "national",
    "svcs": "services", "svc": "services", "sys": "systems", "dept": "department", "univ": "university",
    "inst": "institute", "ctr": "center", "centre": "center", "grp": "group", "hldgs": "holdings",
    "hldg": "holding", "ind": "industries", "inds": "industries", "mgmt": "management", "tech": "technology",
    "techs": "technologies", "labs": "laboratories", "lab": "laboratory", "pharm": "pharmaceuticals",
    "pharma": "pharmaceuticals", "fin": "financial", "amer": "american", "elec": "electric",
    "engr": "engineering", "eng": "engineering", "dev": "development", "invt": "investment",
    "st": "saint", "mt": "mount", "ft": "fort", "us": "united states", "usa": "united states",
    "uk": "united kingdom",
}

#: Legal-form designators removed from the end (and recorded as ``legal_form``). Multi-word forms are
#: matched after punctuation removal (``S.A.`` → ``sa``, ``Pty. Ltd.`` → ``pty ltd``).
LEGAL_SUFFIXES: tuple[str, ...] = tuple(sorted({
    "incorporated", "inc", "corporation", "company", "limited", "ltd", "llc", "l l c", "llp", "lp", "plc",
    "gmbh", "gmbh co kg", "co kg", "kg", "kgaa", "ag", "se", "sa", "sas", "sasu", "sarl", "srl", "spa",
    "sl", "slu", "sau", "bv", "nv", "vof", "oy", "oyj", "ab", "publ", "as", "asa", "aps", "a s", "kk",
    "pty", "pty ltd", "pte", "pte ltd", "pvt", "pvt ltd", "private limited", "public limited company",
    "limited liability company", "sp z o o", "spolka z o o", "sro", "s r o", "as", "doo", "d o o",
    "zrt", "kft", "nyrt", "ltda", "sa de cv", "s de rl", "cv", "eirl", "eurl", "ohg", "ug",
    "company limited", "co ltd", "holdings", "holding", "group",
}, key=lambda s: -len(s)))
#: Of the suffixes above, these are only removed for blocking/similarity, not recorded as legal form.
_SOFT_SUFFIXES = {"holdings", "holding", "group", "company"}
_STOP = {"the", "and", "of"}


@dataclass(frozen=True)
class NormalizedOrg:
    original: str
    name: str                    # normalised comparable name (legal form removed)
    legal_form: str = ""
    tokens: tuple[str, ...] = field(default_factory=tuple)

    @property
    def key(self) -> str:
        """Compact key (tokens without stop words, concatenated)."""
        return "".join(t for t in self.tokens if t not in _STOP)


@lru_cache(maxsize=200_000)
def normalize_org_name(name: str) -> NormalizedOrg:
    """Normalise an organisation name for comparison.

    ``"Intl. Business Machines Corp."`` and ``"International Business Machines Corporation"`` both
    become ``"international business machines"`` (legal form ``corporation``)."""
    s = fold(name or "", german=True)
    s = s.replace("&", " and ").replace("+", " and ")
    s = re.sub(r"(?<=\b[a-z])\.(?=[a-z]\b)", "", s)          # S.A. -> SA, U.S. -> US
    s = re.sub(r"(?<=\b[a-z])\.", "", s)
    s = re.sub(r"'s\b", "s", s)
    s = re.sub(r"[^\w\s']", " ", s)
    s = s.replace("'", "")
    toks = [t for t in s.split() if t]
    expanded: list[str] = []
    for t in toks:
        exp = ORG_ABBREVIATIONS.get(t)
        expanded.extend(exp.split() if exp else [t])
    if expanded and expanded[0] == "the" and len(expanded) > 1:
        expanded = expanded[1:]
    legal = ""
    changed = True
    while changed and len(expanded) > 1:
        changed = False
        joined = " ".join(expanded)
        for suf in LEGAL_SUFFIXES:
            if joined.endswith(" " + suf):
                n = len(suf.split())
                if len(expanded) - n < 1:
                    continue
                if suf not in _SOFT_SUFFIXES and not legal:
                    legal = suf
                expanded = expanded[:-n]
                changed = True
                break
    while len(expanded) > 1 and expanded[-1] in ("and", "of"):
        expanded = expanded[:-1]
    return NormalizedOrg(name, " ".join(expanded), legal, tuple(expanded))


def normalize_text(value: str) -> str:
    """Generic comparable form for free-text values (fold + collapse whitespace/punctuation)."""
    return " ".join(tokens(value))


# --------------------------------------------------------------- similarity --
@dataclass
class Similarity:
    score: float
    components: dict[str, float]

    def __float__(self) -> float:
        return self.score


def _jw(a: str, b: str) -> float:
    return JaroWinkler.similarity(a, b) if a and b else 0.0


@lru_cache(maxsize=100_000)
def word_similarity(a: str, b: str) -> float:
    """Best similarity of two single words over their spelling variants (0..1), with a phonetic
    floor of 0.85 when Metaphone/NYSIIS agree."""
    if not a or not b:
        return 0.0
    best = 0.0
    for va in spelling_variants(a):
        for vb in spelling_variants(b):
            if va == vb:
                return 1.0
            best = max(best, _jw(va, vb))
    if phonetic_match(a, b):
        best = max(best, 0.85)
    return best


def name_similarity(a: str, b: str) -> Similarity:
    """Similarity of two (person or generic) names: token_set_ratio over folded text, Jaro–Winkler,
    and token-wise variant/phonetic alignment (Smith/Smyth, Müller/Mueller, Catherine/Kathryn)."""
    ta, tb = tokens(a), tokens(b)
    if not ta or not tb:
        return Similarity(0.0, {})
    fa, fb = " ".join(ta), " ".join(tb)
    tsr = fuzz.token_set_ratio(fa, fb) / 100.0
    jw = _jw(fa, fb)
    tsort = fuzz.token_sort_ratio(fa, fb) / 100.0
    a2b = sum(max(word_similarity(x, y) for y in tb) for x in ta) / len(ta)
    b2a = sum(max(word_similarity(x, y) for y in ta) for x in tb) / len(tb)
    aligned = (a2b + b2a) / 2.0
    score = max(0.6 * tsr + 0.4 * tsort, 0.5 * jw + 0.5 * aligned, aligned * 0.98)
    return Similarity(round(min(1.0, score), 4), {"token_set_ratio": round(tsr, 4), "token_sort_ratio": round(tsort, 4),
                                                  "jaro_winkler": round(jw, 4), "token_alignment": round(aligned, 4)})


def org_similarity(a: str, b: str) -> Similarity:
    """Similarity of two organisation names after :func:`normalize_org_name`."""
    na, nb = normalize_org_name(a), normalize_org_name(b)
    if not na.name or not nb.name:
        return Similarity(0.0, {})
    if na.name == nb.name:
        return Similarity(1.0, {"normalized_equal": 1.0})
    tsr = fuzz.token_set_ratio(na.name, nb.name) / 100.0
    tsort = fuzz.token_sort_ratio(na.name, nb.name) / 100.0
    jw = _jw(na.key, nb.key)
    sim = name_similarity(na.name, nb.name).score
    # token_set_ratio is 1.0 when one name's tokens are a subset of the other's ("Acme" vs "Acme
    # Widgets"); temper it with the order-insensitive full comparison so subsets are not exact matches.
    score = max(0.6 * tsr + 0.4 * tsort, 0.5 * jw + 0.5 * sim)
    return Similarity(round(min(1.0, score), 4), {"token_set_ratio": round(tsr, 4), "token_sort_ratio": round(tsort, 4),
                                                  "jaro_winkler_key": round(jw, 4), "name_similarity": round(sim, 4)})


def edit_distance(a: str, b: str) -> int:
    return Levenshtein.distance(a, b)
