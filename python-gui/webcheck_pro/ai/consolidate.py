"""Near-duplicate clustering of passages/facts (SimHash + Jaccard, optional embeddings)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Sequence

_TOK = re.compile(r"\w+", re.UNICODE)


def _tokens(text: str) -> list[str]:
    return [t.lower() for t in _TOK.findall(text or "")]


def simhash(text: str, bits: int = 64) -> int:
    toks = _tokens(text)
    feats = [" ".join(toks[i:i + 3]) for i in range(max(1, len(toks) - 2))] if toks else []
    v = [0] * bits
    for f in feats:
        h = int.from_bytes(hashlib.blake2b(f.encode("utf-8"), digest_size=8).digest(), "big")
        for i in range(bits):
            v[i] += 1 if (h >> i) & 1 else -1
    return sum(1 << i for i in range(bits) if v[i] > 0)


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def jaccard(a: str, b: str) -> float:
    sa, sb = set(_tokens(a)), set(_tokens(b))
    if not sa and not sb:
        return 1.0
    return len(sa & sb) / len(sa | sb)


@dataclass
class Cluster:
    members: list[int]
    representative: int
    similarity: float
    statement: str = ""
    citations: list[int] = field(default_factory=list)
    method: str = "medoid"

    def to_dict(self) -> dict[str, Any]:
        return {"members": self.members, "representative": self.representative,
                "similarity": round(self.similarity, 4), "statement": self.statement,
                "citations": self.citations, "method": self.method}


def cluster_texts(texts: Sequence[str], *, max_hamming: int = 10, min_jaccard: float = 0.6,
                  vectors: Sequence[Sequence[float]] | None = None, min_cosine: float = 0.92) -> list[Cluster]:
    """Union-find clustering; pairs join when SimHash distance <= ``max_hamming`` *and* Jaccard >= 0.35,
    or Jaccard >= ``min_jaccard``, or embedding cosine >= ``min_cosine``. Deterministic."""
    from .vectors import cosine
    n = len(texts)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    hashes = [simhash(t) for t in texts]
    for i in range(n):
        for j in range(i + 1, n):
            jac = jaccard(texts[i], texts[j])
            same = jac >= min_jaccard or (hamming(hashes[i], hashes[j]) <= max_hamming and jac >= 0.35)
            if not same and vectors is not None and cosine(vectors[i], vectors[j]) >= min_cosine:
                same = True
            if same:
                parent[find(j)] = find(i)
    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    out = []
    for members in groups.values():
        if len(members) == 1:
            out.append(Cluster(members, members[0], 1.0, texts[members[0]], [members[0] + 1]))
            continue
        # medoid: member with highest mean Jaccard to the others
        best, best_s = members[0], -1.0
        sims = []
        for m in members:
            s = sum(jaccard(texts[m], texts[o]) for o in members if o != m) / (len(members) - 1)
            sims.append(s)
            if s > best_s:
                best, best_s = m, s
        out.append(Cluster(members, best, sum(sims) / len(sims), texts[best], [m + 1 for m in members]))
    return sorted(out, key=lambda c: c.members[0])
