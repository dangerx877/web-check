"""Deterministic statistical anomaly helpers (the AI package builds on these).

* :func:`robust_zscores` / :func:`outliers` – median/MAD modified z-scores (Iglewicz & Hoaglin:
  ``0.6745·(x − median)/MAD``, outlier if ``|z| > 3.5``).
* :func:`change_points` – sudden level shifts in a time series: compares the medians of the windows
  before and after each point, scaled by the pooled MAD.
* :func:`frequent_changes` – records whose field changed unusually often (e.g. many address changes),
  using the analysis field history.
"""

from __future__ import annotations

import datetime as _dt
import statistics
from dataclasses import dataclass
from typing import Any, Sequence

MAD_SCALE = 0.6745


def _mad(values: Sequence[float]) -> tuple[float, float]:
    med = statistics.median(values)
    mad = statistics.median([abs(v - med) for v in values])
    return med, mad


def robust_zscores(values: Sequence[float]) -> list[float]:
    vals = [float(v) for v in values]
    if len(vals) < 3:
        return [0.0] * len(vals)
    med, mad = _mad(vals)
    if mad == 0:
        mean_ad = sum(abs(v - med) for v in vals) / len(vals)
        if mean_ad == 0:
            return [0.0] * len(vals)
        return [(v - med) / (1.253314 * mean_ad) for v in vals]     # MeanAD fallback (Iglewicz & Hoaglin)
    return [MAD_SCALE * (v - med) / mad for v in vals]


@dataclass
class Outlier:
    index: int
    value: float
    score: float


def outliers(values: Sequence[float], threshold: float = 3.5) -> list[Outlier]:
    return [Outlier(i, float(values[i]), round(z, 4)) for i, z in enumerate(robust_zscores(values))
            if abs(z) > threshold]


@dataclass
class ChangePoint:
    index: int
    before: float
    after: float
    score: float


def change_points(series: Sequence[float], window: int = 5, threshold: float = 4.0) -> list[ChangePoint]:
    """Indices where the median level shifts by more than ``threshold`` pooled robust deviations.
    Overlapping detections are collapsed to the strongest one."""
    vals = [float(v) for v in series]
    n = len(vals)
    found: list[ChangePoint] = []
    if n < 2 * window:
        return found
    _, global_mad = _mad(vals)
    for i in range(window, n - window + 1):
        left, right = vals[i - window:i], vals[i:i + window]
        ml, madl = _mad(left)
        mr, madr = _mad(right)
        scale = max((madl + madr) / 2.0, global_mad * 0.1, 1e-9)
        score = abs(mr - ml) / (scale / MAD_SCALE)
        if score > threshold:
            found.append(ChangePoint(i, ml, mr, round(score, 3)))
    collapsed: list[ChangePoint] = []
    for cp in found:
        if collapsed and cp.index - collapsed[-1].index < window:
            if cp.score > collapsed[-1].score:
                collapsed[-1] = cp
        else:
            collapsed.append(cp)
    return collapsed


def frequent_changes(platform: Any, field: str, *, record_type: str | None = None, since: _dt.datetime | None = None,
                     min_changes: int = 3, threshold: float = 3.5) -> list[dict[str, Any]]:
    """Records whose ``field`` took many distinct values (per source) – flagged when the count is at
    least ``min_changes`` and a robust outlier relative to all records with history for that field."""
    from sqlalchemy import func, select

    from .models import AnalysisFieldValue, AnalysisRecord
    with platform.db.session_scope(readonly=True) as s:
        q = (select(AnalysisFieldValue.record_id, AnalysisFieldValue.source, func.count())
             .where(AnalysisFieldValue.field == field.lower())
             .group_by(AnalysisFieldValue.record_id, AnalysisFieldValue.source))
        if since is not None:
            q = q.where(AnalysisFieldValue.valid_from >= since)
        if record_type:
            q = q.join(AnalysisRecord, AnalysisRecord.id == AnalysisFieldValue.record_id).where(
                AnalysisRecord.record_type == record_type)
        rows = s.execute(q).all()
        titles = {}
        ids = sorted({r[0] for r in rows})
        for i in range(0, len(ids), 500):
            for rid, title in s.execute(select(AnalysisRecord.id, AnalysisRecord.title)
                                        .where(AnalysisRecord.id.in_(ids[i:i + 500]))):
                titles[rid] = title
    per_record: dict[int, int] = {}
    for rid, _src, n in rows:
        per_record[rid] = max(per_record.get(rid, 0), int(n) - 1)        # changes = versions - 1
    if not per_record:
        return []
    keys = list(per_record)
    zs = robust_zscores([per_record[k] for k in keys])
    out = [{"record_id": k, "title": titles.get(k, ""), "changes": per_record[k], "score": round(z, 3)}
           for k, z in zip(keys, zs) if per_record[k] >= min_changes and (z > threshold or len(keys) < 3)]
    return sorted(out, key=lambda d: (-d["changes"], d["record_id"]))
