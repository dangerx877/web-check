"""Source reliability and per-value confidence (pure functions; formulas documented in docs/ANALYSIS.md).

Source reliability
------------------
Admiralty (NATO STANAG 2511) grading: source reliability A–F and information credibility 1–6::

    R = {A: .95, B: .80, C: .60, D: .40, E: .20, F: .50}      # F = "cannot be judged" -> neutral
    C = {1: .95, 2: .80, 3: .60, 4: .40, 5: .20, 6: .50}      # 6 = "cannot be judged" -> neutral
    base = override  if set  else  0.6·R + 0.4·C
    effective = (k·base + A) / (k + A + D)                       # Beta-style shrinkage, k = 10

``A``/``D`` are recency-weighted counts of observed agreement/disagreement with other sources on the
same resolved entity field (weight ``0.5 ** (age_days / 180)``).  With no observations ``effective =
base``; more agreement raises it, more disagreement lowers it (monotone).

Value confidence
----------------
For a field value asserted by sources ``i`` with effective reliability ``r_i`` and age ``a_i`` days::

    w_i     = max(0.25, 0.5 ** (a_i / half_life))              # recency, half_life = 365 d
    support = 1 − Π_i (1 − r_i·w_i)                            # noisy-OR corroboration
    competing = noisy-OR of the competing values' sources       # only for an open conflict
    conf    = support · support / (support + competing)         # conflict penalty
    verified   -> max(conf, 0.95)     disputed -> conf·0.5     retracted -> 0
    conflict resolved by picking this value -> max(conf, 0.95); picking another -> conf·0.2
"""

from __future__ import annotations

import datetime as _dt
import math
from dataclasses import dataclass, field
from typing import Any, Iterable

GRADE_SCORES = {"A": 0.95, "B": 0.80, "C": 0.60, "D": 0.40, "E": 0.20, "F": 0.50}
CREDIBILITY_SCORES = {1: 0.95, 2: 0.80, 3: 0.60, 4: 0.40, 5: 0.20, 6: 0.50}
PRIOR_STRENGTH = 10.0
AGREEMENT_HALF_LIFE_DAYS = 180.0
VALUE_HALF_LIFE_DAYS = 365.0
MIN_RECENCY = 0.25
VERIFIED_FLOOR = 0.95

#: Default Admiralty grades for sources known to the platform (official registries are A/B). Override
#: per installation with ``AnalysisService.set_reliability``. Unknown sources: F6 (neutral 0.5).
DEFAULT_GRADES: dict[str, tuple[str, int]] = {
    "gleif": ("A", 2), "sec_edgar": ("A", 2), "companies_house": ("A", 2), "nppes": ("A", 2),
    "nvd": ("A", 2), "cisa_kev": ("A", 1), "cve": ("A", 2), "epss": ("B", 2), "osv": ("B", 2),
    "ghsa": ("B", 2), "opencorporates": ("B", 2), "opensanctions": ("B", 2), "ror": ("B", 2), "crossref": ("B", 3), "openalex": ("B", 3),
    "orcid": ("B", 3), "wikidata": ("C", 3), "github": ("C", 3), "company_website": ("B", 3),
    "crawler": ("C", 3), "crawl": ("C", 3), "manual": ("C", 3), "import": ("D", 3), "ai": ("E", 4),
}


def admiralty_base(grade: str, credibility: int) -> float:
    g = (grade or "F").upper()
    if g not in GRADE_SCORES:
        raise ValueError("grade must be one of A-F")
    if int(credibility) not in CREDIBILITY_SCORES:
        raise ValueError("credibility must be 1-6")
    return round(0.6 * GRADE_SCORES[g] + 0.4 * CREDIBILITY_SCORES[int(credibility)], 4)


def effective_reliability(base: float, agree: float = 0.0, disagree: float = 0.0,
                          k: float = PRIOR_STRENGTH) -> float:
    agree, disagree = max(0.0, agree), max(0.0, disagree)
    return round((k * base + agree) / (k + agree + disagree), 4)


def recency_weight(observed_at: _dt.datetime | None, now: _dt.datetime | None = None,
                   half_life_days: float = VALUE_HALF_LIFE_DAYS, floor: float = MIN_RECENCY) -> float:
    if observed_at is None:
        return floor
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=_dt.timezone.utc)
    age = max(0.0, (now - observed_at).total_seconds() / 86400.0)
    return max(floor, 0.5 ** (age / half_life_days))


def noisy_or(probs: Iterable[float]) -> float:
    p = 1.0
    for x in probs:
        p *= 1.0 - max(0.0, min(1.0, x))
    return 1.0 - p


@dataclass
class Assertion:
    source: str
    reliability: float
    observed_at: _dt.datetime | None
    verification: str = "unconfirmed"


@dataclass
class Confidence:
    value: float
    breakdown: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"confidence": self.value, **self.breakdown}


def value_confidence(assertions: list[Assertion], competing: list[Assertion] | None = None, *,
                     resolution: str = "", now: _dt.datetime | None = None,
                     half_life_days: float = VALUE_HALF_LIFE_DAYS) -> Confidence:
    """Explainable confidence of one value. ``resolution``: "" | "picked" | "rejected" | "all_valid"."""
    now = now or _dt.datetime.now(_dt.timezone.utc)
    per_source = []
    best: dict[str, float] = {}
    for a in assertions:
        w = recency_weight(a.observed_at, now, half_life_days)
        s = a.reliability * w
        if s > best.get(a.source, -1):
            best[a.source] = s
            per_source = [p for p in per_source if p["source"] != a.source]
            per_source.append({"source": a.source, "reliability": round(a.reliability, 4), "recency": round(w, 4),
                               "observed_at": a.observed_at.isoformat() if a.observed_at else None})
    support = noisy_or(best.values())
    comp_best: dict[str, float] = {}
    for a in competing or []:
        s = a.reliability * recency_weight(a.observed_at, now, half_life_days)
        comp_best[a.source] = max(comp_best.get(a.source, 0.0), s)
    comp = noisy_or(comp_best.values()) if resolution != "all_valid" else 0.0
    conf = support * (support / (support + comp)) if comp > 0 and support > 0 else support
    states = {a.verification for a in assertions}
    adjustments = []
    if "retracted" in states and states <= {"retracted"}:
        conf = 0.0
        adjustments.append("retracted: 0")
    elif "verified" in states:
        conf = max(conf, VERIFIED_FLOOR)
        adjustments.append(f"verified: floor {VERIFIED_FLOOR}")
    elif "disputed" in states:
        conf *= 0.5
        adjustments.append("disputed: x0.5")
    if resolution == "picked":
        conf = max(conf, VERIFIED_FLOOR)
        adjustments.append(f"chosen in conflict resolution: floor {VERIFIED_FLOOR}")
    elif resolution == "rejected":
        conf *= 0.2
        adjustments.append("rejected in conflict resolution: x0.2")
    return Confidence(round(max(0.0, min(1.0, conf)), 4), {
        "support": round(support, 4), "corroborating_sources": len(best), "sources": per_source,
        "competing_support": round(comp, 4), "competing_sources": len(comp_best), "adjustments": adjustments,
        "formula": "support=1-prod(1-r_i*w_i); conf=support^2/(support+competing); verification adjustments",
    })


def combine_record_confidence(values: list[float]) -> float:
    """Record-level confidence: mean of its fields' best-value confidences."""
    vals = [v for v in values if v is not None and not math.isnan(v)]
    return round(sum(vals) / len(vals), 4) if vals else 0.0
