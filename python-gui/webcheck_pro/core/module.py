"""Module base class and registry. Modules self-register via @register."""

from __future__ import annotations

import importlib
import pkgutil
from typing import Any

from .context import ScanContext
from .models import Category, Finding, Intrusiveness, Severity

REGISTRY: dict[str, type["BaseModule"]] = {}


class BaseModule:
    """Subclass, set the class attributes, implement run(), decorate with @register.

    run() returns a dict of data for display. Report problems with self.add(...).
    Raise an exception for a hard failure; raise Skip("reason") when not applicable.
    """
    name: str = ""                       # unique key, snake_case
    label: str = ""                      # display name
    category: str = Category.RECON
    level: Intrusiveness = Intrusiveness.PASSIVE
    description: str = ""
    third_party: bool = False            # uses an external service (not the target)
    order: int = 100                     # display order within category

    def __init__(self, ctx: ScanContext):
        self.ctx = ctx
        self.findings: list[Finding] = []

    def run(self) -> dict[str, Any]:
        raise NotImplementedError

    # helpers -----------------------------------------------------------
    def add(self, title: str, severity: Severity, description: str = "", evidence: str = "",
            recommendation: str = "", references: list[str] | None = None) -> None:
        self.findings.append(Finding(title=title, severity=severity, description=description,
                                     evidence=str(evidence)[:2000], recommendation=recommendation,
                                     references=references or [], module=self.name))

    def log(self, msg: str) -> None:
        self.ctx.log(f"[{self.name}] {msg}")


class Skip(Exception):
    """Raised by a module that does not apply (e.g. no HTTPS, IP target for WHOIS)."""


def register(cls: type[BaseModule]) -> type[BaseModule]:
    if not cls.name or cls.name in REGISTRY:
        raise ValueError(f"Module name missing or duplicate: {cls.name!r}")
    REGISTRY[cls.name] = cls
    return cls


def load_all() -> dict[str, type[BaseModule]]:
    """Import every module in webcheck_pro.modules.* so they register themselves."""
    from .. import modules
    for pkg in ("recon", "security"):
        package = importlib.import_module(f"{modules.__name__}.{pkg}")
        for info in pkgutil.iter_modules(package.__path__):
            if not info.name.startswith("_"):
                importlib.import_module(f"{package.__name__}.{info.name}")
    return dict(sorted(REGISTRY.items(), key=lambda kv: (kv[1].category, kv[1].order, kv[0])))
