"""Data models shared by every module, the engine, the GUI and the reports."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any

# Severity words used by other scanners (nuclei: info/low/medium/high/critical/unknown; ZAP risk:
# Informational/Low/Medium/High; SARIF level: note/warning/error; GitHub advisories: moderate;
# Microsoft MSRC: important) mapped onto our five levels.
_SEVERITY_ALIASES = {
    "info": 0, "informational": 0, "information": 0, "none": 0, "unknown": 0, "note": 0, "notice": 0,
    "debug": 0, "ok": 0, "pass": 0,
    "low": 1, "minor": 1,
    "medium": 2, "moderate": 2, "warning": 2, "warn": 2, "med": 2,
    "high": 3, "important": 3, "error": 3, "major": 3, "severe": 3,
    "critical": 4, "crit": 4, "urgent": 4, "blocker": 4,
}


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @property
    def color(self) -> str:
        """Badge colour. Every shade reaches WCAG AA (4.5:1) with white text, as used for severity pills in
        the HTML report and the GUI (GitHub Primer light-theme hues: blue / amber / orange / red)."""
        return {0: "#6e7781", 1: "#0969da", 2: "#9a6700", 3: "#bc4c00", 4: "#da3633"}[int(self)]

    @classmethod
    def coerce(cls, value: Any) -> "Severity":
        """Normalise a severity given as Severity, int 0-4, name ('HIGH', 'high'), a common synonym
        ('moderate', 'informational', 'error') or a CVSS base score (float 0.0-10.0, CVSS v3/v4 bands).
        Raises ValueError for anything else."""
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            raise ValueError(f"invalid severity: {value!r}")
        if isinstance(value, int):
            if 0 <= value <= 4:
                return cls(value)
            raise ValueError(f"invalid severity: {value!r}")
        if isinstance(value, float):
            return cls.from_cvss(value)
        if isinstance(value, str):
            key = value.strip().lower()
            if key in _SEVERITY_ALIASES:
                return cls(_SEVERITY_ALIASES[key])
            try:
                return cls.from_cvss(float(key))
            except ValueError:
                pass
        raise ValueError(f"invalid severity: {value!r}")

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        """CVSS v3.x/v4.0 qualitative rating: 0 none(info), 0.1-3.9 low, 4-6.9 medium, 7-8.9 high, 9+ critical."""
        if score != score or score < 0 or score > 10:           # NaN or out of range
            raise ValueError(f"invalid CVSS score: {score!r}")
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO

    @property
    def sarif_level(self) -> str:
        return {0: "note", 1: "note", 2: "warning", 3: "error", 4: "error"}[int(self)]

    @property
    def security_severity(self) -> str:
        """Representative CVSS-like score (GitHub code scanning 'security-severity' bands)."""
        return {0: "0.0", 1: "3.0", 2: "5.5", 3: "8.0", 4: "9.5"}[int(self)]


class Category:
    RECON = "recon"
    SECURITY = "security"


class Intrusiveness(IntEnum):
    """How much a module touches the target. Profiles cap the allowed level."""
    PASSIVE = 0      # third-party sources + a normal page load only
    SAFE = 1         # light, non-destructive probes (a few extra GET/OPTIONS requests)
    ACTIVE = 2       # port scans, many requests: needs explicit authorisation


@dataclass
class Finding:
    title: str
    severity: Severity
    description: str = ""
    evidence: str = ""
    recommendation: str = ""
    references: list[str] = field(default_factory=list)
    module: str = ""          # filled in by the engine

    def __post_init__(self) -> None:
        # Modules written by different people pass severities as enums, ints or strings; normalise once
        # here so sorting, scoring, counts and exports are always consistent.
        self.severity = Severity.coerce(self.severity)
        self.title = str(self.title or "")
        self.description = "" if self.description is None else str(self.description)
        self.evidence = "" if self.evidence is None else str(self.evidence)
        self.recommendation = "" if self.recommendation is None else str(self.recommendation)
        refs = self.references
        if refs is None:
            refs = []
        elif isinstance(refs, str):
            refs = [refs]
        self.references = [str(r) for r in refs if r][:50]
        self.module = str(self.module or "")

    @property
    def fingerprint(self) -> str:
        """Stable identity of a finding across scans (module + title + evidence, whitespace/case
        normalised). Used for de-duplication, SARIF partialFingerprints and scan diffs."""
        norm = "\x1f".join(" ".join(x.split()).lower() for x in (self.module, self.title, self.evidence))
        return hashlib.sha256(norm.encode("utf-8", "replace")).hexdigest()[:32]

    def sort_key(self) -> tuple:
        return (-int(self.severity), self.module, self.title, self.evidence)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class ModuleResult:
    module: str
    label: str
    category: str
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    skipped: str | None = None
    duration: float = 0.0

    @property
    def ok(self) -> bool:
        return self.error is None and self.skipped is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module, "label": self.label, "category": self.category,
            "data": self.data, "findings": [f.to_dict() for f in self.findings],
            "error": self.error, "skipped": self.skipped, "duration": round(self.duration, 3),
        }


@dataclass
class ScanReport:
    target: str
    host: str
    profile: str
    started_at: str
    finished_at: str = ""
    results: list[ModuleResult] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        out = [f for r in self.results for f in r.findings]
        return sorted(out, key=Finding.sort_key)   # total order -> deterministic exports and diffs

    def severity_counts(self) -> dict[str, int]:
        counts = {s.name: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.name] += 1
        return counts

    def score(self) -> int:
        """0-100 security score: start at 100, subtract per finding (diminishing per severity).

        Deterministic: depends only on the multiset of severities (the per-severity penalty sum does not
        depend on order), so the same findings always give the same score and grade."""
        penalty = {Severity.CRITICAL: 25, Severity.HIGH: 12, Severity.MEDIUM: 5, Severity.LOW: 2, Severity.INFO: 0}
        total = 0.0
        seen: dict[Severity, int] = {}
        for f in self.findings:
            n = seen.get(f.severity, 0)
            total += penalty[f.severity] * (0.85 ** n)
            seen[f.severity] = n + 1
        return max(0, round(100 - total))

    def grade(self) -> str:
        s = self.score()
        for limit, g in ((90, "A"), (80, "B"), (65, "C"), (50, "D"), (35, "E")):
            if s >= limit:
                return g
        return "F"

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target, "host": self.host, "profile": self.profile,
            "started_at": self.started_at, "finished_at": self.finished_at,
            "score": self.score(), "grade": self.grade(),
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "results": [r.to_dict() for r in self.results],
        }
