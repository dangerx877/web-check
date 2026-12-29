"""Secret lookup for the backend and the provider adapters.

Secrets are read only from (in order):
  1. a file named by the env var ``<NAME>_FILE`` (must live under an allowed secrets directory),
  2. ``/run/secrets/<name lower-case>`` (Docker / compose secrets),
  3. the environment variable ``<NAME>``.
Secrets are never logged, never written to the database and never returned by the API.
Adapters should call ``get_secret("ALPACA_API_KEY")`` etc. rather than reading os.environ themselves.
"""
from __future__ import annotations

import os
from pathlib import Path

SECRETS_DIR = Path(os.environ.get("MINUTELENS_SECRETS_DIR", "/run/secrets"))

_registered: set[str] = set()


def _allowed_file(p: Path) -> bool:
    try:
        rp = p.resolve()
    except OSError:
        return False
    return rp.is_file() and (rp.is_relative_to(SECRETS_DIR.resolve()) or rp.is_relative_to(Path("/run/secrets")))


def get_secret(name: str) -> str | None:
    """Return the secret value or None. Values are stripped of surrounding whitespace."""
    value: str | None = None
    file_var = os.environ.get(f"{name}_FILE")
    candidates: list[Path] = []
    if file_var:
        candidates.append(Path(file_var))
    candidates.append(SECRETS_DIR / name.lower())
    for c in candidates:
        if _allowed_file(c):
            try:
                value = c.read_text(encoding="utf-8").strip()
            except OSError:
                value = None
            if value:
                break
    if not value:
        value = (os.environ.get(name) or "").strip() or None
    if value:
        register_secret_value(value)
    return value


def register_secret_value(value: str) -> None:
    """Remember a secret value so the logging filter can redact it verbatim. Both the value as given and its
    stripped form are registered (adapters strip; a `.env` line may carry trailing whitespace, SR-36)."""
    for v in {value, (value or "").strip()}:
        if v and len(v) >= 6:
            _registered.add(v)


def known_secret_values() -> frozenset[str]:
    return frozenset(_registered)


def provider_env() -> dict[str, str]:
    """Environment mapping handed to adapter factories: os.environ plus every Docker secret file under
    SECRETS_DIR (file name upper-cased becomes the variable name, e.g. /run/secrets/alpaca_api_key_id ->
    ALPACA_API_KEY_ID). Secret values are registered for log redaction. World-readable secret files produce a warning."""
    import logging
    import stat

    env = dict(os.environ)
    for key in list(env):
        if any(t in key for t in ("KEY", "SECRET", "TOKEN", "PASSWORD")) and not key.endswith("_FILE"):
            register_secret_value(env[key])
    if SECRETS_DIR.is_dir():
        for f in sorted(SECRETS_DIR.iterdir()):
            if not f.is_file() or f.name.startswith("."):
                continue
            try:
                mode = f.stat().st_mode
                if mode & stat.S_IROTH:
                    logging.getLogger("minutelens.secrets").warning(
                        "secret file %s is world-readable; chmod 0400 it", f.name)
                value = f.read_text(encoding="utf-8").strip()
            except OSError:
                continue
            if value:
                env[f.name.upper()] = value
                register_secret_value(value)
    return env
