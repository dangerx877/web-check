"""Logging setup with a redaction filter. Tokens, API keys, Authorization headers, secret-looking query
parameters and every registered secret value are replaced with [REDACTED] before a record is emitted."""
from __future__ import annotations

import logging
import re

from .secretstore import known_secret_values

REDACTED = "[REDACTED]"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Authorization / API-key headers, in "Header: value" or "'header': 'value'" form
    (re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?)(bearer\s+|basic\s+|token\s+)?[^\s'\",}]+"), r"\1\2" + REDACTED),
    (re.compile(r"(?i)((?:x-)?(?:api[-_]?key|apca-api-key-id|apca-api-secret-key|x-finnhub-token|x-api-token)['\"]?\s*[:=]\s*['\"]?)[^\s'\",}]+"), r"\1" + REDACTED),
    # query/body parameters with secret-ish names
    (re.compile(r"(?i)((?:^|[?&;,{(\s\"'])(?:api[_-]?key|apikey|token|access_token|refresh_token|enrollment_code|secret|password|key|client_secret|sig|signature)['\"]?\s*[=:]\s*['\"]?)[^&\s'\",}]+"), r"\1" + REDACTED),
    # our own token formats and generic bearer tokens
    (re.compile(r"\bml[ar]_[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]+=*"), "Bearer " + REDACTED),
    # enrollment codes: XXXXX-XXXXX-XXXXX-XXXXX (Crockford base32), optionally ML1- prefixed
    (re.compile(r"(?i)\b(?:ML1-)?[0-9A-Z]{5}(?:-[0-9A-Z]{5}){3}\b"), REDACTED),
]


def redact(text: str) -> str:
    if not text:
        return text
    for value in known_secret_values():
        if value in text:
            text = text.replace(value, REDACTED)
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # pragma: no cover - malformed format args
            msg = str(record.msg)
        record.msg = redact(msg)
        record.args = None
        if record.exc_info:
            # Render the traceback now, redacted, and drop exc_info so formatters can't re-render raw text.
            formatter = logging.Formatter()
            record.exc_text = redact(formatter.formatException(record.exc_info))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        return True


def install(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(level)
    if not root.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        root.addHandler(h)
    for h in root.handlers:
        if not any(isinstance(f, RedactingFilter) for f in h.filters):
            h.addFilter(RedactingFilter())
    # uvicorn installs its own handlers; filter them too, and never log request query strings with secrets.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "httpx", "httpcore"):
        lg = logging.getLogger(name)
        for h in lg.handlers:
            if not any(isinstance(f, RedactingFilter) for f in h.filters):
                h.addFilter(RedactingFilter())
        if not any(isinstance(f, RedactingFilter) for f in lg.filters):
            lg.addFilter(RedactingFilter())
    # httpx logs full URLs (which may carry provider keys in query strings) at INFO; keep it at WARNING.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
