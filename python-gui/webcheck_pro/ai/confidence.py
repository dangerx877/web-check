"""Explainable confidence: a weighted combination of interpretable signals, each reported."""

from __future__ import annotations

from typing import Any, Sequence

DEFAULT_WEIGHTS = {"retrieval": 0.25, "citation_coverage": 0.30, "source_reliability": 0.25, "agreement": 0.20}


def _clip(x: float) -> float:
    return max(0.0, min(1.0, float(x)))


def score_confidence(*, retrieval: float, citation_coverage: float, reliabilities: Sequence[float],
                     agreement: float, support: float | None = None, invalid_citations: int = 0,
                     weights: dict[str, float] | None = None) -> dict[str, Any]:
    """Return ``{"score", "level", "breakdown": {signal: {value, weight, contribution, detail}}, "penalties"}``.

    * retrieval – share of query terms found in the retrieved evidence (x mean fused rank score)
    * citation_coverage – share of claim sentences carrying a valid citation
    * source_reliability – mean reliability of the cited sources (analysis/namespace defaults)
    * agreement – share of claims backed by >= 2 independent documents (or fact-check agreement)
    Penalties: fabricated citation ids, weak lexical support of cited sentences.
    """
    w = dict(DEFAULT_WEIGHTS, **(weights or {}))
    rel = (sum(reliabilities) / len(reliabilities)) if reliabilities else 0.0
    sig = {"retrieval": (_clip(retrieval), "evidence matching the question"),
           "citation_coverage": (_clip(citation_coverage), "claims with a valid citation"),
           "source_reliability": (_clip(rel), f"mean reliability of {len(reliabilities)} cited source(s)"),
           "agreement": (_clip(agreement), "claims corroborated by independent sources")}
    total_w = sum(w[k] for k in sig) or 1.0
    breakdown, score = {}, 0.0
    for k, (v, detail) in sig.items():
        c = v * w[k] / total_w
        score += c
        breakdown[k] = {"value": round(v, 4), "weight": round(w[k] / total_w, 4), "contribution": round(c, 4),
                        "detail": detail}
    penalties = []
    if invalid_citations:
        p = min(0.3, 0.1 * invalid_citations)
        score -= p
        penalties.append({"reason": f"{invalid_citations} fabricated/unknown citation id(s) removed", "amount": p})
    if support is not None and support < 0.25:
        p = round((0.25 - support) * 0.8, 4)
        score -= p
        penalties.append({"reason": "cited sentences share few words with their sources", "amount": p})
    score = _clip(score)
    level = "high" if score >= 0.75 else "medium" if score >= 0.5 else "low" if score > 0 else "none"
    return {"score": round(score, 4), "level": level, "breakdown": breakdown, "penalties": penalties}
