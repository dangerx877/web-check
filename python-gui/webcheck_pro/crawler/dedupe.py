"""Exact and near-duplicate detection: content hashes and 64-bit SimHash over word shingles (pure)."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Iterable, Sequence

_WORD = re.compile(r"\w+", re.UNICODE)
MASK64 = (1 << 64) - 1
MIN_WORDS_FOR_SIMHASH = 20
MAX_BUCKET = 5000                     # pathological buckets are skipped (keeps worst case bounded)


def normalize_text(text: str) -> str:
    return " ".join(_WORD.findall((text or "").lower()))


def content_hash(text: str) -> str:
    """SHA-256 of the whitespace/case-normalised text (exact duplicate key)."""
    return hashlib.sha256(normalize_text(text).encode("utf-8")).hexdigest()


def shingles(words: Sequence[str], k: int = 3) -> Iterable[str]:
    if len(words) < k:
        if words:
            yield " ".join(words)
        return
    for i in range(len(words) - k + 1):
        yield " ".join(words[i:i + k])


def _h64(s: str) -> int:
    return int.from_bytes(hashlib.blake2b(s.encode("utf-8"), digest_size=8).digest(), "big")


def simhash(text: str, k: int = 3, max_words: int = 50_000) -> int:
    """64-bit SimHash (Charikar) of ``k``-word shingles; 0 for empty text."""
    words = _WORD.findall((text or "").lower())[:max_words]
    if not words:
        return 0
    counts: dict[str, int] = defaultdict(int)
    for sh in shingles(words, k):
        counts[sh] += 1
    v = [0] * 64
    for sh, w in counts.items():
        h = _h64(sh)
        for i in range(64):
            if h >> i & 1:
                v[i] += w
            else:
                v[i] -= w
    out = 0
    for i in range(64):
        if v[i] > 0:
            out |= 1 << i
    return out


def hamming(a: int, b: int) -> int:
    return bin((a ^ b) & MASK64).count("1")


def to_signed64(v: int) -> int:
    v &= MASK64
    return v - (1 << 64) if v >= 1 << 63 else v


def from_signed64(v: int | None) -> int:
    return 0 if v is None else v & MASK64


def _bands(threshold: int) -> list[tuple[int, int]]:
    """Split 64 bits into threshold+1 bands: by pigeonhole, two hashes within ``threshold`` bits
    agree exactly on at least one band."""
    n = max(1, min(threshold + 1, 16))
    size, extra = divmod(64, n)
    out, pos = [], 0
    for i in range(n):
        w = size + (1 if i < extra else 0)
        out.append((pos, w))
        pos += w
    return out


def near_duplicate_pairs(items: Sequence[tuple[str, int]], threshold: int = 3) -> list[tuple[str, str, int]]:
    """``items`` = (key, simhash). Returns sorted (key_a, key_b, distance) with distance ≤ threshold,
    excluding exact-equal hashes of identical keys. Uses band bucketing (no O(n²) scan)."""
    bands = _bands(threshold)
    seen: set[tuple[int, int]] = set()
    out: list[tuple[str, str, int]] = []
    for start, width in bands:
        mask = (1 << width) - 1
        buckets: dict[int, list[int]] = defaultdict(list)
        for idx, (_, h) in enumerate(items):
            buckets[(h >> start) & mask].append(idx)
        for members in buckets.values():
            if len(members) < 2 or len(members) > MAX_BUCKET:
                continue
            for i in range(len(members)):
                a = members[i]
                for b in members[i + 1:]:
                    pair = (a, b) if a < b else (b, a)
                    if pair in seen:
                        continue
                    seen.add(pair)
                    d = hamming(items[a][1], items[b][1])
                    if d <= threshold:
                        out.append((items[pair[0]][0], items[pair[1]][0], d))
    out.sort(key=lambda t: (t[2], t[0], t[1]))
    return out


def group_pairs(pairs: Iterable[tuple[str, str, int]]) -> list[list[str]]:
    """Union-find clusters from pairs."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b, _ in pairs:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)
    groups: dict[str, list[str]] = defaultdict(list)
    for x in parent:
        groups[find(x)].append(x)
    return sorted((sorted(g) for g in groups.values() if len(g) > 1), key=lambda g: (-len(g), g[0]))
