"""CVSS vector parsing and scoring.

* CVSS v2.0 base score (FIRST CVSS v2 Complete Guide, section 3.2.1).
* CVSS v3.0 / v3.1 base, temporal and environmental scores (FIRST CVSS v3.1 Specification, section 7 and
  Appendix A "Roundup"; v3.0 uses the simple ceiling roundup and its own modified-impact formula).
* CVSS v4.0 vector parsing and validation (FIRST CVSS v4.0 Specification, section 5). The v4.0 score is a
  lookup over ~270 "macro vectors" plus interpolation; we do **not** recompute it – we keep the score the
  source published and validate the vector.

All functions are pure. ``parse_vector()`` auto-detects the version.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from typing import Any


class CvssError(ValueError):
    pass


SEVERITIES = ("none", "low", "medium", "high", "critical")


def severity_v3(score: float | None) -> str:
    """Qualitative severity rating scale (v3.x and v4.0 share it)."""
    if score is None:
        return "unknown"
    if score == 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def severity_v2(score: float | None) -> str:
    """NVD's v2 qualitative ranges: Low 0.0-3.9, Medium 4.0-6.9, High 7.0-10.0."""
    if score is None:
        return "unknown"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    return "high"


# ====================================================================== v3 ===
_V3_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_V3_VALUES: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"), "AC": ("L", "H"), "PR": ("N", "L", "H"), "UI": ("N", "R"), "S": ("U", "C"),
    "C": ("H", "L", "N"), "I": ("H", "L", "N"), "A": ("H", "L", "N"),
    "E": ("X", "H", "F", "P", "U"), "RL": ("X", "U", "W", "T", "O"), "RC": ("X", "C", "R", "U"),
    "CR": ("X", "H", "M", "L"), "IR": ("X", "H", "M", "L"), "AR": ("X", "H", "M", "L"),
    "MAV": ("X", "N", "A", "L", "P"), "MAC": ("X", "L", "H"), "MPR": ("X", "N", "L", "H"), "MUI": ("X", "N", "R"),
    "MS": ("X", "U", "C"), "MC": ("X", "H", "L", "N"), "MI": ("X", "H", "L", "N"), "MA": ("X", "H", "L", "N"),
}
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_E = {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91}
_RL = {"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95}
_RC = {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}
_REQ = {"X": 1.0, "H": 1.5, "M": 1.0, "L": 0.5}


def roundup_v31(x: float) -> float:
    """CVSS v3.1 Appendix A: floating-point safe round up to one decimal."""
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def roundup_v30(x: float) -> float:
    return math.ceil(x * 10) / 10.0


@dataclass
class CvssResult:
    version: str
    vector: str
    metrics: dict[str, str]
    base_score: float | None
    base_severity: str
    temporal_score: float | None = None
    environmental_score: float | None = None
    impact_subscore: float | None = None
    exploitability_subscore: float | None = None
    computed: bool = True               # False for v4.0 (score not recomputed)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"version": self.version, "vector": self.vector, "metrics": dict(self.metrics),
                "base_score": self.base_score, "base_severity": self.base_severity,
                "temporal_score": self.temporal_score, "environmental_score": self.environmental_score,
                "impact_subscore": self.impact_subscore, "exploitability_subscore": self.exploitability_subscore,
                "computed": self.computed}


def _split_metrics(parts: list[str], allowed: dict[str, tuple[str, ...]], vector: str) -> dict[str, str]:
    m: dict[str, str] = {}
    for p in parts:
        if not p:
            raise CvssError(f"empty metric in {vector!r}")
        k, sep, v = p.partition(":")
        if not sep:
            raise CvssError(f"malformed metric {p!r} in {vector!r}")
        if k not in allowed:
            raise CvssError(f"unknown metric {k!r} in {vector!r}")
        if v not in allowed[k]:
            raise CvssError(f"invalid value {v!r} for metric {k} in {vector!r}")
        if k in m:
            raise CvssError(f"duplicate metric {k} in {vector!r}")
        m[k] = v
    return m


def parse_v3(vector: str) -> CvssResult:
    vector = vector.strip()
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        raise CvssError(f"not a CVSS v3 vector: {vector!r}")
    version = vector[5:8]
    m = _split_metrics(vector.split("/")[1:], _V3_VALUES, vector)
    missing = [k for k in _V3_ORDER if k not in m]
    if missing:
        raise CvssError(f"missing base metrics {missing} in {vector!r}")
    roundup = roundup_v31 if version == "3.1" else roundup_v30
    g = lambda k: m.get(k, "X")  # noqa: E731

    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (_PR_C if changed else _PR_U)[m["PR"]]
    expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        base = 0.0
    elif changed:
        base = roundup(min(1.08 * (impact + expl), 10))
    else:
        base = roundup(min(impact + expl, 10))

    temporal = None
    if any(g(k) != "X" for k in ("E", "RL", "RC")):
        temporal = roundup(base * _E[g("E")] * _RL[g("RL")] * _RC[g("RC")])

    env = None
    env_keys = ("CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA")
    if any(g(k) != "X" for k in env_keys):
        mod = lambda k: m[k[1:]] if g(k) == "X" else g(k)  # noqa: E731
        ms_changed = mod("MS") == "C"
        miss = min(1 - (1 - _REQ[g("CR")] * _CIA[mod("MC")]) * (1 - _REQ[g("IR")] * _CIA[mod("MI")])
                   * (1 - _REQ[g("AR")] * _CIA[mod("MA")]), 0.915)
        if ms_changed:
            if version == "3.1":
                mimpact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
            else:
                mimpact = 7.52 * (miss - 0.029) - 3.25 * (miss - 0.02) ** 15
        else:
            mimpact = 6.42 * miss
        mpr = (_PR_C if ms_changed else _PR_U)[mod("MPR")]
        mexpl = 8.22 * _AV[mod("MAV")] * _AC[mod("MAC")] * mpr * _UI[mod("MUI")]
        t = _E[g("E")] * _RL[g("RL")] * _RC[g("RC")]
        if mimpact <= 0:
            env = 0.0
        elif ms_changed:
            env = roundup(roundup(min(1.08 * (mimpact + mexpl), 10)) * t)
        else:
            env = roundup(roundup(min(mimpact + mexpl, 10)) * t)

    return CvssResult(version, vector, m, base, severity_v3(base), temporal, env,
                      round(impact, 1) if impact > 0 else 0.0, round(expl, 1))


# ====================================================================== v2 ===
_V2_VALUES: dict[str, tuple[str, ...]] = {
    "AV": ("L", "A", "N"), "AC": ("H", "M", "L"), "Au": ("M", "S", "N"),
    "C": ("N", "P", "C"), "I": ("N", "P", "C"), "A": ("N", "P", "C"),
    "E": ("U", "POC", "F", "H", "ND"), "RL": ("OF", "TF", "W", "U", "ND"), "RC": ("UC", "UR", "C", "ND"),
    "CDP": ("N", "L", "LM", "MH", "H", "ND"), "TD": ("N", "L", "M", "H", "ND"),
    "CR": ("L", "M", "H", "ND"), "IR": ("L", "M", "H", "ND"), "AR": ("L", "M", "H", "ND"),
}
_V2_AV = {"L": 0.395, "A": 0.646, "N": 1.0}
_V2_AC = {"H": 0.35, "M": 0.61, "L": 0.71}
_V2_AU = {"M": 0.45, "S": 0.56, "N": 0.704}
_V2_CIA = {"N": 0.0, "P": 0.275, "C": 0.660}


def _round1(x: float) -> float:
    return float(Decimal(str(x)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def parse_v2(vector: str) -> CvssResult:
    raw = vector.strip()
    v = raw[1:-1] if raw.startswith("(") and raw.endswith(")") else raw
    if v.startswith("CVSS:2.0/"):
        v = v[len("CVSS:2.0/"):]
    m = _split_metrics(v.split("/"), _V2_VALUES, raw)
    missing = [k for k in ("AV", "AC", "Au", "C", "I", "A") if k not in m]
    if missing:
        raise CvssError(f"missing base metrics {missing} in {raw!r}")
    impact = 10.41 * (1 - (1 - _V2_CIA[m["C"]]) * (1 - _V2_CIA[m["I"]]) * (1 - _V2_CIA[m["A"]]))
    expl = 20 * _V2_AV[m["AV"]] * _V2_AC[m["AC"]] * _V2_AU[m["Au"]]
    f = 0.0 if impact == 0 else 1.176
    base = _round1(((0.6 * impact) + (0.4 * expl) - 1.5) * f)
    base = max(0.0, base)
    return CvssResult("2.0", raw, m, base, severity_v2(base), impact_subscore=_round1(impact),
                      exploitability_subscore=_round1(expl))


# ====================================================================== v4 ===
_V4_BASE = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
_V4_VALUES: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"), "AC": ("L", "H"), "AT": ("N", "P"), "PR": ("N", "L", "H"), "UI": ("N", "P", "A"),
    "VC": ("H", "L", "N"), "VI": ("H", "L", "N"), "VA": ("H", "L", "N"),
    "SC": ("H", "L", "N"), "SI": ("H", "L", "N"), "SA": ("H", "L", "N"),
    "E": ("X", "A", "P", "U"),
    "CR": ("X", "H", "M", "L"), "IR": ("X", "H", "M", "L"), "AR": ("X", "H", "M", "L"),
    "MAV": ("X", "N", "A", "L", "P"), "MAC": ("X", "L", "H"), "MAT": ("X", "N", "P"), "MPR": ("X", "N", "L", "H"),
    "MUI": ("X", "N", "P", "A"), "MVC": ("X", "H", "L", "N"), "MVI": ("X", "H", "L", "N"),
    "MVA": ("X", "H", "L", "N"), "MSC": ("X", "H", "L", "N"), "MSI": ("X", "S", "H", "L", "N"),
    "MSA": ("X", "S", "H", "L", "N"),
    "S": ("X", "N", "P"), "AU": ("X", "N", "Y"), "R": ("X", "A", "U", "I"), "V": ("X", "D", "C"),
    "RE": ("X", "L", "M", "H"), "U": ("X", "Clear", "Green", "Amber", "Red"),
}


def parse_v4(vector: str, score: float | None = None) -> CvssResult:
    vector = vector.strip()
    if not vector.startswith("CVSS:4.0/"):
        raise CvssError(f"not a CVSS v4.0 vector: {vector!r}")
    m = _split_metrics(vector.split("/")[1:], _V4_VALUES, vector)
    missing = [k for k in _V4_BASE if k not in m]
    if missing:
        raise CvssError(f"missing base metrics {missing} in {vector!r}")
    if score is not None and not (0.0 <= float(score) <= 10.0):
        raise CvssError("CVSS score must be between 0 and 10")
    res = CvssResult("4.0", vector, m, None if score is None else float(score), severity_v3(score), computed=False)
    res.notes.append("CVSS v4.0 score taken from the source (not recomputed)")
    return res


# ================================================================= generic ===
def detect_version(vector: str) -> str:
    v = (vector or "").strip()
    if v.startswith("CVSS:4.0/"):
        return "4.0"
    if v.startswith("CVSS:3.1/"):
        return "3.1"
    if v.startswith("CVSS:3.0/"):
        return "3.0"
    if v.startswith("(AV:") or v.startswith("AV:") or v.startswith("CVSS:2.0/"):
        return "2.0"
    raise CvssError(f"unrecognised CVSS vector {vector!r}")


def parse_vector(vector: str, score: float | None = None) -> CvssResult:
    ver = detect_version(vector)
    if ver == "4.0":
        return parse_v4(vector, score)
    if ver == "2.0":
        return parse_v2(vector)
    return parse_v3(vector)


def metric_entry(vector: str, *, score: Any = None, severity: str | None = None, source: str = "",
                 type_: str = "", origin: str = "") -> dict[str, Any] | None:
    """Normalised CVSS metric dict stored on vulnerabilities. Recomputes v2/v3 base scores; keeps the
    published score and flags a mismatch (``score_mismatch``). Returns None for unparsable vectors."""
    try:
        published = float(score) if score not in (None, "") else None
    except (TypeError, ValueError):
        published = None
    try:
        res = parse_vector(vector, published if detect_version(vector) == "4.0" else None)
    except CvssError:
        return None
    computed = res.base_score if res.computed else None
    final = published if published is not None else computed
    entry: dict[str, Any] = {
        "version": res.version, "vector": res.vector, "score": final,
        "severity": (severity or (severity_v2(final) if res.version == "2.0" else severity_v3(final))).lower(),
        "source": source, "type": type_, "origin": origin,
    }
    if computed is not None:
        entry["computed_score"] = computed
        if published is not None and abs(computed - published) > 0.05:
            entry["score_mismatch"] = True
    return entry


def best_metric(metrics: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Pick the metric used for ranking: newest version first (4.0 > 3.1 > 3.0 > 2.0), primary sources
    (NVD 'Primary' / CNA) before secondary, then highest score."""
    order = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}
    cands = [m for m in metrics or [] if m.get("score") is not None]
    if not cands:
        return None
    # Prefer v3.x for ranking when present (v4 adoption is uneven and scores are not comparable 1:1),
    # then v4, then v2.
    def key(m: dict[str, Any]) -> tuple:
        ver = m.get("version", "")
        tier = 3 if ver.startswith("3") else (2 if ver == "4.0" else 1)
        prim = 1 if (m.get("type") or "").lower() in ("primary", "cna", "") else 0
        return (tier, order.get(ver, 0), prim, float(m["score"]))
    return max(cands, key=key)
