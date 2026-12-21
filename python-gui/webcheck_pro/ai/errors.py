"""Exceptions raised by the AI package. All derive from :class:`AIError`."""

from __future__ import annotations


class AIError(Exception):
    """Base class for AI errors (message is safe to show to users)."""


class AINotConfigured(AIError):
    """No provider/model configured (or credentials missing). Never answered with canned output."""


class AIPrivacyRefused(AIError):
    """The request would send data the privacy policy keeps on this machine."""


class AIProviderError(AIError):
    """The provider returned an error / unusable response."""

    def __init__(self, message: str, *, status: int | None = None, provider: str = ""):
        super().__init__(message)
        self.status = status
        self.provider = provider


class AITimeout(AIProviderError):
    """The provider did not answer in time."""


class AICancelled(AIError):
    """The operation was cancelled by the caller."""


class AIUnsupported(AIError):
    """The provider does not support the requested operation (e.g. embeddings)."""


class AIInvalidOutput(AIError):
    """Model output failed validation (malformed JSON, schema mismatch, invalid query...)."""

    def __init__(self, message: str, *, raw: str = "", problems: list[str] | None = None):
        super().__init__(message)
        self.raw = raw
        self.problems = list(problems or [])


class AIRateLimited(AIError):
    """The local AI request budget is exhausted."""
