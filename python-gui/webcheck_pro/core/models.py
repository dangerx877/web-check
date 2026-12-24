"""Data models shared by every module, the engine, the GUI and the reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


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
        return {0: "#6e7781", 1: "#2f81f7", 2: "#d29922", 3: "#f0883e", 4: "#da3633"}[int(self)]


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

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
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
        return sorted(out, key=lambda f: (-int(f.severity), f.module, f.title))

    def severity_counts(self) -> dict[str, int]:
        counts = {s.name: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.name] += 1
        return counts

    def score(self) -> int:
        """0-100 security score: start at 100, subtract per finding (diminishing per severity)."""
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
