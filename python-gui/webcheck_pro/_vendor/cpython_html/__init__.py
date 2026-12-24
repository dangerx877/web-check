"""CPython's ``html.parser`` and ``_markupbase`` from the 3.13 branch, bundled so every supported interpreter
gets the same, fixed HTML tokenizer (see README.md: older 3.11/3.12 builds, e.g. python.org's Windows and
macOS installers, parse malformed markup in quadratic time, CVE-2025-6069)."""

from .parser import HTMLParser

__all__ = ["HTMLParser"]
