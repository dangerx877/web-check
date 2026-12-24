"""CVSS vector parsing and scoring.

* CVSS v2.0 base score (FIRST CVSS v2 Complete Guide, section 3.2.1).
* CVSS v3.0 / v3.1 base, temporal and environmental scores (FIRST CVSS v3.1 Specification, section 7 and
  Appendix A "Roundup"; v3.0 uses the simple ceiling roundup and its own modified-impact formula).
* CVSS v4.0 vector parsing, validation and scoring (FIRST CVSS v4.0 Specification, sections 5 and 8): the
  score is a lookup over 270 "macro vectors" plus interpolation, ported from the FIRST / Red Hat reference
  calculator (BSD-2-Clause, see ``score_v4``).

All functions are pure. ``parse_vector()`` auto-detects the version.
"""

from __future__ import annotations

import itertools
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
    """v3.0 "smallest number, to one decimal place, equal to or higher than the input". A plain
    ``ceil(x * 10)`` turns float noise (10 * 0.92 = 9.200000000000001) into a wrong 9.3, so the same
    integer arithmetic as the v3.1 Roundup is used."""
    return roundup_v31(x)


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
    computed: bool = True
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
    computed = score_v4(m)
    res = CvssResult("4.0", vector, m, computed, severity_v3(computed))
    if score is not None and abs(float(score) - computed) > 0.05:
        res.notes.append(f"published CVSS v4.0 score {float(score)} differs from the computed {computed}")
    return res


# --------------------------------------------------------------- v4 score ---
# CVSS v4.0 scoring (FIRST CVSS v4.0 Specification section 8, "macro vector" lookup plus interpolation).
# The lookup table, the highest-severity vectors per equivalence class and the maximal severity depths are
# data from the FIRST / Red Hat reference calculator (https://github.com/RedHatProductSecurity/cvss-v4-calculator,
# cvss40.js, Copyright FIRST, Red Hat, and contributors, BSD-2-Clause); the algorithm below is a Python port of
# its ``calculateScore``.
_V4_LOOKUP: dict[str, float] = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2, "000100": 10, "000101":
    9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1, "000200": 9.3, "000201": 9, "000210": 8.9,
    "000211": 8, "000220": 8.1, "000221": 6.8, "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020":
    9, "001021": 8.4, "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8, "002001": 9.2, "002011":
    8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5,
    "010101": 9.1, "010110": 9, "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210":
    8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5,
    "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121":
    5.9, "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5, "011221": 3, "012001": 8.6,
    "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9,
    "012221": 1.7, "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4, "100200": 8.7,
    "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9, "101000": 9.4, "101001": 8.9,
    "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7, "101100": 8.6, "101101": 7.6, "101110": 7.4,
    "101111": 5.8, "101120": 5.9, "101121": 5, "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220":
    5.2, "101221": 2.5, "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020":
    7.6, "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3,
    "110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001":
    7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9,
    "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8, "112111": 2.6, "112121":
    1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6, "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2,
    "200020": 7.5, "200021": 5.8, "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6,
    "200121": 3.4, "200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2, "201000":
    8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1, "201100": 7.2, "201101": 5.7,
    "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9, "201200": 5.3, "201201": 3.6, "201210": 3.4,
    "201211": 1.9, "201220": 1.9, "201221": 0.8, "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111":
    2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
    "210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4, "210120":
    4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2, "210221": 1.1,
    "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1, "211101":
    5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
    "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4,
    "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1
}
_V4_LEVELS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}, "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2}, "AC": {"L": 0.0, "H": 0.1}, "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2}, "VI": {"H": 0.0, "L": 0.1, "N": 0.2}, "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3}, "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3}, "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2}, "AR": {"H": 0.0, "M": 0.1, "L": 0.2}, "E": {"U": 0.2, "P": 0.1, "A": 0.0},
}
_V4_MAX_COMPOSED: dict[str, Any] = {
    "eq1": {0: ["AV:N/PR:N/UI:N"], 1: ["AV:A/PR:N/UI:N", "AV:N/PR:L/UI:N", "AV:N/PR:N/UI:P"],
            2: ["AV:P/PR:N/UI:N", "AV:A/PR:L/UI:P"]},
    "eq2": {0: ["AC:L/AT:N"], 1: ["AC:H/AT:N", "AC:L/AT:P"]},
    "eq3": {0: {0: ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H"],
                1: ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M"]},
            1: {0: ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H"],
                1: ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M",
                    "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H",
                    "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M"]},
            2: {1: ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H"]}},
    "eq4": {0: ["SC:H/SI:S/SA:S"], 1: ["SC:H/SI:H/SA:H"], 2: ["SC:L/SI:L/SA:L"]},
    "eq5": {0: ["E:A"], 1: ["E:P"], 2: ["E:U"]},
}
_V4_MAX_SEVERITY: dict[str, Any] = {"eq1": {0: 1, 1: 4, 2: 5}, "eq2": {0: 1, 1: 2},
                                    "eq3eq6": {0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
                                    "eq4": {0: 6, 1: 5, 2: 4}}
_V4_WORST = {"E": "A", "CR": "H", "IR": "H", "AR": "H"}


def _v4_effective(m: dict[str, str], k: str) -> str:
    v = m.get(k, "X")
    if v == "X" and k in _V4_WORST:
        return _V4_WORST[k]
    mod = m.get("M" + k, "X")
    if mod != "X":
        return mod
    return v


def v4_macrovector(m: dict[str, str]) -> str:
    g = lambda k: _v4_effective(m, k)  # noqa: E731
    av, pr, ui = g("AV"), g("PR"), g("UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if (g("AC") == "L" and g("AT") == "N") else 1
    vc, vi, va = g("VC"), g("VI"), g("VA")
    eq3 = 0 if (vc == "H" and vi == "H") else (1 if "H" in (vc, vi, va) else 2)
    if g("MSI") == "S" or g("MSA") == "S":
        eq4 = 0
    elif "H" in (g("SC"), g("SI"), g("SA")):
        eq4 = 1
    else:
        eq4 = 2
    eq5 = {"A": 0, "P": 1, "U": 2}[g("E")]
    eq6 = 0 if ((g("CR") == "H" and vc == "H") or (g("IR") == "H" and vi == "H")
                or (g("AR") == "H" and va == "H")) else 1
    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def score_v4(m: dict[str, str]) -> float:
    """CVSS v4.0 score (CVSS-B, -BT, -BE or -BTE depending on the metrics present) from parsed metrics."""
    g = lambda k: _v4_effective(m, k)  # noqa: E731
    if all(g(k) == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    mv = v4_macrovector(m)
    value = _V4_LOOKUP[mv]
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(c) for c in mv)

    def lut(e1: int, e2: int, e3: int, e4: int, e5: int, e6: int) -> float | None:
        return _V4_LOOKUP.get(f"{e1}{e2}{e3}{e4}{e5}{e6}")

    lower1 = lut(eq1 + 1, eq2, eq3, eq4, eq5, eq6)
    lower2 = lut(eq1, eq2 + 1, eq3, eq4, eq5, eq6)
    if eq3 == 1 and eq6 == 1:
        lower36 = lut(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    elif eq3 == 0 and eq6 == 1:
        lower36 = lut(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    elif eq3 == 1 and eq6 == 0:
        lower36 = lut(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
    elif eq3 == 0 and eq6 == 0:
        left, right = lut(eq1, eq2, eq3, eq4, eq5, eq6 + 1), lut(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
        lower36 = None if left is None or right is None else max(left, right)
    else:
        lower36 = lut(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)
    lower4 = lut(eq1, eq2, eq3, eq4 + 1, eq5, eq6)
    lower5 = lut(eq1, eq2, eq3, eq4, eq5 + 1, eq6)

    maxes = [_V4_MAX_COMPOSED["eq1"][eq1], _V4_MAX_COMPOSED["eq2"][eq2], _V4_MAX_COMPOSED["eq3"][eq3][eq6],
             _V4_MAX_COMPOSED["eq4"][eq4], _V4_MAX_COMPOSED["eq5"][eq5]]
    dist: dict[str, float] = {}
    for combo in itertools.product(*maxes):      # first highest-severity vector not below the scored one
        mx = dict(p.split(":") for p in "/".join(combo).split("/"))
        dist = {k: lv[g(k)] - lv[mx[k]] for k, lv in _V4_LEVELS.items()}
        if all(x >= 0 for x in dist.values()):
            break
    step = 0.1
    cur = [dist["AV"] + dist["PR"] + dist["UI"], dist["AC"] + dist["AT"],
           dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"],
           dist["SC"] + dist["SI"] + dist["SA"]]
    depth = [_V4_MAX_SEVERITY["eq1"][eq1] * step, _V4_MAX_SEVERITY["eq2"][eq2] * step,
             _V4_MAX_SEVERITY["eq3eq6"][eq3][eq6] * step, _V4_MAX_SEVERITY["eq4"][eq4] * step]
    total, n = 0.0, 0
    for lower, cd, dp in zip((lower1, lower2, lower36, lower4), cur, depth):
        if lower is not None:
            n += 1
            total += (value - lower) * (cd / dp)
    if lower5 is not None:
        n += 1                               # EQ5 proportion is always 0
    mean = total / n if n else 0.0
    x = max(0.0, min(10.0, value - mean))
    return math.floor((x + 1e-6) * 10 + 0.5) / 10.0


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
        res = parse_vector(vector)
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
