"""WebCheck Pro platform foundation – shared services for every domain package.

Start with :class:`Platform` (``services.py``) and read ``docs/PLATFORM.md`` for the full API.
Imports are lazy so ``import webcheck_pro.platform`` stays cheap.
"""

from __future__ import annotations

from typing import Any

__all__ = ["Platform", "Config", "ConfigError", "Base", "Database", "utcnow", "JobContext", "Connector",
           "CredentialField", "Provenance", "VerificationStatus", "Principal", "PermissionDenied"]

_EXPORTS = {
    "Platform": ".services", "Config": ".config", "ConfigError": ".config", "Base": ".db", "Database": ".db",
    "utcnow": ".db", "JobContext": ".jobs", "Connector": ".connectors", "CredentialField": ".connectors",
    "Provenance": ".privacy", "VerificationStatus": ".privacy", "Principal": ".security",
    "PermissionDenied": ".security",
}


def __getattr__(name: str) -> Any:
    mod = _EXPORTS.get(name)
    if mod is None:
        raise AttributeError(name)
    import importlib
    return getattr(importlib.import_module(mod, __name__), name)
