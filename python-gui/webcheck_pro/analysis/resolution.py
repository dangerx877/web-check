"""Duplicate detection / entity resolution for organisations and other non-person records (pure logic).

Pipeline: blocking keys → candidate pairs → explainable pairwise score → decision.

* Records with ``personal_data=True`` are **never** paired with a record from another source (rule 5:
  individuals are not merged across platforms); they are skipped entirely by :func:`find_candidates`.
* Only a *decisive identifier match* (same LEI / CIK / jurisdiction-scoped company number / DUNS /
  Wikidata QID …) yields ``decision="auto_link"``. Everything else at or above the review threshold is
  ``decision="review"`` and goes to the human verification queue; nothing is merged automatically.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from rapidfuzz import fuzz

from .records import DECISIVE_IDENTIFIERS
from .text import metaphone, normalize_org_name, org_similarity

#: Identifiers that are only unique within one registry/jurisdiction.
SCOPED_IDENTIFIERS = {"company_number"}
_PRESCOPED = re.compile(r"[A-Za-z]{2}(?:_[A-Za-z0-9]{1,6})?:[^:]{1,100}")
REVIEW_THRESHOLD = 0.62
MAX_BLOCK_SIZE = 100
PREFILTER = 50.0           # token_set_ratio below which names are not compared in detail
WEIGHTS = {"name": 0.50, "domain": 0.20, "address": 0.10, "postcode": 0.08, "country": 0.07, "phonetic": 0.05}


@dataclass
class ERRecord:
    id: int
    source: str
    name: str
    identifiers: dict[str, str] = field(default_factory=dict)     # normalised scheme -> value
    country: str = ""
    postcode: str = ""
    domain: str = ""
    address: str = ""
    city: str = ""
    personal_data: bool = False
    cluster_id: int | None = None
    jurisdiction: str = ""          # registry jurisdiction, e.g. OpenCorporates "us_de", "gb"
    _norm: Any = field(default=None, repr=False)

    @property
    def norm(self):
        if self._norm is None:
            self._norm = normalize_org_name(self.name)
        return self._norm

    def decisive_ids(self) -> dict[str, str]:
        """Decisive identifiers in comparable form. Registry numbers that are only unique inside one
        registry (``company_number``) are scoped by jurisdiction (or, failing that, country) and are not
        decisive at all when neither is known: "12345678" in England and in Delaware are different
        companies."""
        out: dict[str, str] = {}
        for k, v in self.identifiers.items():
            if k not in DECISIVE_IDENTIFIERS or not v:
                continue
            if k in SCOPED_IDENTIFIERS:
                if _PRESCOPED.fullmatch(v):
                    v = v.lower()               # already "<jurisdiction>:<number>" (research adapter)
                else:
                    scope = (self.jurisdiction or self.country or "").strip().lower()
                    if not scope:
                        continue
                    v = f"{scope}:{v}".lower()
            out[k] = v
        return out


@dataclass
class PairScore:
    a: int
    b: int
    score: float
    decisive: bool
    decision: str                    # auto_link | review | reject
    features: dict[str, Any]
    blocking_keys: list[str] = field(default_factory=list)

    def explanation(self) -> dict[str, Any]:
        return {"score": self.score, "decisive": self.decisive, "decision": self.decision,
                "features": self.features, "blocking_keys": self.blocking_keys,
                "weights": WEIGHTS, "review_threshold": REVIEW_THRESHOLD}


_STOP = {"and", "of", "the", "for", "de", "la", "le", "der", "die", "das", "und", "et", "y", "a"}


def blocking_keys(r: ERRecord, token_df: Counter | None = None) -> list[str]:
    """Identifier keys, domain, the two rarest normalised name tokens, first-token metaphone + country,
    and postcode + country."""
    keys = [f"id:{k}:{v}" for k, v in r.decisive_ids().items()]
    if r.domain:
        keys.append(f"dom:{r.domain}")
    toks = [t for t in r.norm.tokens if t not in _STOP and len(t) > 1]
    if toks:
        ranked = sorted(set(toks), key=lambda t: (token_df[t] if token_df else 0, t))
        keys += [f"tok:{t}" for t in ranked[:2]]
        keys.append(f"ph:{'-'.join(metaphone(t, 6) for t in toks[:2])}:{r.country}")
    if r.postcode:
        keys.append(f"pc:{r.country}:{r.postcode}")
    return keys


def score_pair(a: ERRecord, b: ERRecord, *, review_threshold: float = REVIEW_THRESHOLD) -> PairScore:
    feats: dict[str, Any] = {}
    ida, idb = _comparable_ids(a), _comparable_ids(b)
    shared = {k for k in ida.keys() & idb.keys() if ida[k] and idb[k]
              and (k not in SCOPED_IDENTIFIERS or ida[k].split(":", 1)[0] == idb[k].split(":", 1)[0])}
    matches = sorted(k for k in shared if ida[k] == idb[k])
    clashes = sorted(k for k in shared if ida[k] != idb[k])
    decisive = [k for k in matches if k in DECISIVE_IDENTIFIERS]
    feats["identifier_matches"] = matches
    feats["identifier_conflicts"] = clashes
    unscoped = sorted(k for k in SCOPED_IDENTIFIERS if a.identifiers.get(k) and b.identifiers.get(k)
                      and k not in shared)
    if unscoped:
        feats["identifier_not_comparable"] = {k: "registry numbers need the same, known jurisdiction" for k in unscoped}
    contributions: dict[str, float] = {}
    quick = fuzz.token_set_ratio(a.norm.name, b.norm.name)
    if quick < PREFILTER and not decisive:
        feats["name_similarity"] = round(quick / 100.0, 4)
        feats["name_components"] = {"token_set_ratio_prefilter": round(quick / 100.0, 4)}
        sim_score = quick / 100.0
    else:
        sim = org_similarity(a.name, b.name)
        feats["name_similarity"] = sim.score
        feats["name_components"] = sim.components
        sim_score = sim.score
    contributions["name"] = WEIGHTS["name"] * sim_score
    if a.domain and b.domain:
        same = a.domain == b.domain
        feats["domain_match"] = same
        contributions["domain"] = WEIGHTS["domain"] if same else -0.05
    if a.address and b.address:
        asim = fuzz.token_sort_ratio(a.address, b.address) / 100.0
        feats["address_similarity"] = round(asim, 4)
        contributions["address"] = WEIGHTS["address"] * asim
    if a.postcode and b.postcode:
        same = a.postcode == b.postcode
        feats["postcode_match"] = same
        contributions["postcode"] = WEIGHTS["postcode"] if same else -0.04
    if a.country and b.country:
        same = a.country == b.country
        feats["country_match"] = same
        contributions["country"] = WEIGHTS["country"] if same else -0.25
    ta = [t for t in a.norm.tokens if t not in _STOP]
    tb = [t for t in b.norm.tokens if t not in _STOP]
    if ta and tb:
        ph = metaphone(ta[0]) == metaphone(tb[0])
        feats["phonetic_first_token"] = ph
        contributions["phonetic"] = WEIGHTS["phonetic"] if ph else 0.0
    if clashes and any(k in DECISIVE_IDENTIFIERS for k in clashes):
        contributions["identifier_conflict"] = -0.5
    # normalise by the weight of the features that were observable (missing data is not evidence)
    possible = sum(WEIGHTS[k] for k in contributions if k in WEIGHTS)
    raw = sum(contributions.values())
    score = max(0.0, min(1.0, raw / possible)) if possible else 0.0
    if decisive and not any(k in DECISIVE_IDENTIFIERS for k in clashes):
        score, decision, is_decisive = 1.0, "auto_link", True
    else:
        is_decisive = False
        decision = "review" if score >= review_threshold else "reject"
    feats["contributions"] = {k: round(v, 4) for k, v in contributions.items()}
    return PairScore(min(a.id, b.id), max(a.id, b.id), round(score, 4), is_decisive, decision, feats)


def _comparable_ids(r: ERRecord) -> dict[str, str]:
    """Identifiers for pairwise comparison: decisive ones scoped (see :meth:`ERRecord.decisive_ids`),
    others as stored; an unscoped registry number is left out entirely."""
    out = {k: v for k, v in r.identifiers.items() if v and k not in DECISIVE_IDENTIFIERS}
    out.update(r.decisive_ids())
    return out


def guard_transitive_links(pairs: list[PairScore], records: Iterable[ERRecord]) -> list[PairScore]:
    """Downgrade auto-links that would put two different values of one decisive identifier into the
    same cluster (A~B by LEI, B~C by CIK, but A and C have different LEIs). Links are applied in
    score order to a union-find over the existing clusters; a link whose merged groups disagree on any
    decisive scheme becomes ``decision="review"`` with ``features["auto_link_blocked"]`` explaining
    why. Returns the pairs that were downgraded."""
    recs = {r.id: r for r in records}
    parent: dict[Any, Any] = {}
    ids: dict[Any, dict[str, set[str]]] = {}

    def key(r: ERRecord) -> Any:
        return ("c", r.cluster_id) if r.cluster_id is not None else ("r", r.id)

    def find(x: Any) -> Any:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for r in recs.values():
        g = ids.setdefault(find(key(r)), defaultdict(set))
        for k, v in r.decisive_ids().items():
            g[k].add(v)
    blocked: list[PairScore] = []
    for p in pairs:
        if p.decision != "auto_link" or p.a not in recs or p.b not in recs:
            continue
        ga, gb = find(key(recs[p.a])), find(key(recs[p.b]))
        if ga == gb:
            continue
        ia, ib = ids.get(ga, {}), ids.get(gb, {})
        conflicts = sorted(k for k in set(ia) & set(ib) if ia[k] != ib[k] and len(ia[k] | ib[k]) > 1)
        if conflicts:
            p.decision, p.decisive = "review", False
            p.features["auto_link_blocked"] = {
                "reason": "linking would join records with different values of a decisive identifier",
                "schemes": conflicts}
            blocked.append(p)
            continue
        parent[ga] = gb
        merged = ids.setdefault(gb, defaultdict(set))
        for k, vs in ia.items():
            merged[k] |= vs
    return blocked


def find_candidates(records: Iterable[ERRecord], *, review_threshold: float = REVIEW_THRESHOLD,
                    max_block_size: int = MAX_BLOCK_SIZE, progress=None) -> list[PairScore]:
    """All pairs worth acting on (auto-link or review), each pair once. ``progress(fraction)`` optional."""
    recs = [r for r in records if not r.personal_data and r.name]
    df: Counter = Counter()
    for r in recs:
        df.update({t for t in r.norm.tokens})
    blocks: dict[str, list[int]] = defaultdict(list)
    keys_of: dict[int, list[str]] = {}
    for idx, r in enumerate(recs):
        ks = blocking_keys(r, df)
        keys_of[idx] = ks
        for k in ks:
            blocks[k].append(idx)
    pairs: dict[tuple[int, int], list[str]] = {}
    for k, members in blocks.items():
        if len(members) < 2:
            continue
        if len(members) > max_block_size and not k.startswith("id:"):
            continue                    # too common to be informative
        for i in range(len(members)):
            for j in range(i + 1, len(members)):
                pairs.setdefault((members[i], members[j]), []).append(k)
    out: list[PairScore] = []
    total = len(pairs) or 1
    for n, ((i, j), ks) in enumerate(pairs.items()):
        a, b = recs[i], recs[j]
        if a.cluster_id is not None and a.cluster_id == b.cluster_id:
            continue
        ps = score_pair(a, b, review_threshold=review_threshold)
        if ps.decision != "reject":
            ps.blocking_keys = ks
            out.append(ps)
        if progress and n % 5000 == 0:
            progress(n / total)
    out.sort(key=lambda p: (-p.score, p.a, p.b))
    return out


def normalize_postcode(v: str) -> str:
    return re.sub(r"\s+", "", (v or "")).upper()[:32]


def clusters_from_links(pairs: Iterable[tuple[int, int]]) -> list[set[int]]:
    """Connected components (union-find) of linked record ids."""
    parent: dict[int, int] = {}

    def find(x: int) -> int:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for a, b in pairs:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb
    groups: dict[int, set[int]] = defaultdict(set)
    for x in parent:
        groups[find(x)].add(x)
    return [g for g in groups.values() if len(g) > 1]

