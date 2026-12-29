"""Logging setup with a redaction filter. Tokens, API keys, Authorization headers, secret-looking query
parameters and every registered secret value are replaced with [REDACTED] before a record is emitted."""
from __future__ import annotations

import logging
import logging.handlers
import os
import re
import time
from pathlib import Path

from .secretstore import known_secret_values

REDACTED = "[REDACTED]"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Authorization / API-key headers, in "Header: value" or "'header': 'value'" form
    (re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?)(bearer\s+|basic\s+|token\s+)?[^\s'\",}]+"), r"\1\2" + REDACTED),
    (re.compile(r"(?i)((?:x-)?(?:api[-_]?key|apca-api-key-id|apca-api-secret-key|x-finnhub-token|x-api-token)['\"]?\s*[:=]\s*['\"]?)[^\s'\",}]+"), r"\1" + REDACTED),
    # the same headers in tuple / bytes form, e.g. httpx Headers repr ('x-finnhub-token', '…') or
    # (b'X-Finnhub-Token', b'…') (SR-36)
    (re.compile(r"(?i)((?:x-)?(?:api[-_]?key|apca-api-key-id|apca-api-secret-key|x-finnhub-token|x-api-token|authorization)['\"]\s*,\s*b?['\"])[^'\"]+"), r"\1" + REDACTED),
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


LOG_FILE = "minutelens.log"


def prune_logs(log_dir: str, keep_days: int = 14, now: float | None = None) -> int:
    """Delete MinuteLens log files older than keep_days (SR-39). Returns how many were deleted."""
    now = time.time() if now is None else now
    n = 0
    d = Path(log_dir)
    if not d.is_dir():
        return 0
    for f in d.iterdir():
        if f.is_file() and f.name.startswith(LOG_FILE) and f.name != LOG_FILE:
            try:
                if now - f.stat().st_mtime > keep_days * 86400:
                    f.unlink()
                    n += 1
            except OSError:
                continue
    return n


def file_handler(log_dir: str, keep_days: int = 14) -> logging.Handler:
    """Log file rotated at UTC midnight; at most keep_days days of logs exist (the current file plus
    keep_days - 1 rotated ones). Rotation happens on the first record after midnight; the retention purge logs a
    line every 6 h, so a quiet server still rotates, and prune_logs also deletes by age."""
    os.makedirs(log_dir, mode=0o700, exist_ok=True)
    h = logging.handlers.TimedRotatingFileHandler(os.path.join(log_dir, LOG_FILE), when="midnight", utc=True,
                                                  backupCount=max(0, keep_days - 1), encoding="utf-8")
    try:
        os.chmod(os.path.join(log_dir, LOG_FILE), 0o600)
    except OSError:
        pass
    return h


def install(level: str = "INFO", log_dir: str | None = None, keep_days: int = 14) -> None:
    root = logging.getLogger()
    root.setLevel(level)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    if log_dir:
        prune_logs(log_dir, keep_days)
        if not any(isinstance(h, logging.handlers.TimedRotatingFileHandler) for h in root.handlers):
            fh = file_handler(log_dir, keep_days)
            fh.setFormatter(fmt)
            root.addHandler(fh)
    if not root.handlers or (log_dir and not any(type(h) is logging.StreamHandler for h in root.handlers)):
        h = logging.StreamHandler()
        h.setFormatter(fmt)
        # With a log directory, stdout carries only warnings (container stdout logs are not rotated by time).
        if log_dir:
            h.setLevel(logging.WARNING)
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
