"""Typed platform configuration.

Settings live in ``<config_dir>/config.toml`` (see :mod:`.paths`). Every value can be overridden from the
environment:

* ``WCP__<SECTION>__<KEY>=value`` – generic form, e.g. ``WCP__HTTP__TIMEOUT=30``,
  ``WCP__PRIVACY__APPROVED_SOURCES=nvd,epss`` (lists: comma separated or JSON), dicts as JSON.
* Friendly aliases: ``WCP_DATABASE_URL``, ``WCP_LOG_LEVEL``, ``WCP_API_HOST``, ``WCP_API_PORT``,
  ``WCP_HTTP_PROXY``, ``WCP_HTTP_CONTACT``, ``WCP_WORKER_CONCURRENCY``, ``WCP_BACKUP_DIR``.

The file never contains secrets: API keys, SMTP passwords, JWT secrets... go into the encrypted
:class:`~webcheck_pro.platform.crypto.SecretStore`.

Usage::

    cfg = Config.load()                 # file + env, validated
    cfg.http.timeout = 30
    cfg.set("privacy.approved_sources", "nvd,epss")   # string coercion (CLI)
    cfg.save()
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .paths import AppPaths, write_private_file

try:  # Python 3.11+
    import tomllib as _toml
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    try:
        import tomli as _toml  # type: ignore[no-redef]
    except ModuleNotFoundError:
        _toml = None  # type: ignore[assignment]


class ConfigError(ValueError):
    """Invalid configuration; ``problems`` lists every issue found."""

    def __init__(self, problems: list[str] | str):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("invalid configuration:\n  - " + "\n  - ".join(self.problems))


# ---------------------------------------------------------------- sections --
@dataclass
class GeneralSettings:
    log_level: str = "INFO"
    local_mode: bool = True            # desktop single-user mode (GUI acts as the local admin)
    plugins_extra: list[str] = field(default_factory=list)     # extra plugin modules to import
    disabled_plugins: list[str] = field(default_factory=list)


@dataclass
class DatabaseSettings:
    url: str = ""                      # "" = SQLite file in the data dir
    echo: bool = False
    pool_size: int = 5
    schema: str = ""                   # PostgreSQL search_path (optional)
    sqlite_busy_timeout_ms: int = 30000


@dataclass
class HttpSettings:
    user_agent: str = ""               # "" = "WebCheckPro/<version> (+<contact>)"
    contact: str = ""                  # URL or e-mail operators can reach you at (polite API use)
    timeout: float = 20.0              # per request (connect/read/write)
    deadline: float = 120.0            # overall wall clock per call incl. retries/redirects
    max_response_bytes: int = 50_000_000
    proxy: str = ""                    # "" = honour HTTP(S)_PROXY env vars
    verify_tls: bool = True
    ca_bundle: str = ""
    per_host_rate: float = 2.0         # requests / second / host (token bucket)
    per_host_burst: int = 4
    host_rates: dict[str, float] = field(default_factory=dict)
    max_retries: int = 3
    backoff_base: float = 1.0
    max_retry_after: float = 120.0
    allow_private: bool = False        # allow connector requests to private/loopback addresses
    allow_private_hosts: list[str] = field(default_factory=list)
    max_redirects: int = 10


@dataclass
class CrawlerSettings:
    max_depth: int = 3
    max_pages: int = 500
    concurrency: int = 4
    per_host_rate: float = 1.0
    respect_robots: bool = True
    same_domain_only: bool = True
    max_page_bytes: int = 5_000_000
    request_timeout: float = 20.0


@dataclass
class WorkerSettings:
    concurrency: int = 4
    poll_interval: float = 1.0
    heartbeat_interval: float = 10.0
    stale_after: float = 120.0         # running jobs without heartbeat for this long are recovered
    retry_backoff_base: float = 5.0
    retry_backoff_max: float = 3600.0
    in_process: bool = True            # GUI starts a thread-pool worker


@dataclass
class SchedulerSettings:
    enabled: bool = True
    tick_interval: float = 15.0
    leader_ttl: float = 60.0
    misfire_grace: float = 300.0
    timezone: str = "UTC"


@dataclass
class SearchSettings:
    default_language: str = "english"
    max_body_chars: int = 500_000


@dataclass
class CacheSettings:
    max_bytes: int = 256_000_000
    default_ttl: float = 3600.0


@dataclass
class AiSettings:
    provider: str = ""                 # "" (off) | ollama | openai_compatible | anthropic | openai
    base_url: str = "http://127.0.0.1:11434"
    model: str = ""
    timeout: float = 120.0
    allow_cloud: bool = False          # must be True for providers that send data off-machine


@dataclass
class ApiSettings:
    host: str = "127.0.0.1"
    port: int = 8765
    base_path: str = "/api/v1"
    jwt_algorithm: str = "HS256"
    access_token_ttl: int = 900
    refresh_token_ttl: int = 604800
    cors_origins: list[str] = field(default_factory=list)


@dataclass
class SecuritySettings:
    mfa_required: bool = False
    session_ttl: int = 28800
    password_min_length: int = 12
    password_min_classes: int = 1      # of lower/upper/digit/symbol
    max_failed_logins: int = 5
    lockout_minutes: float = 15.0
    argon2_time_cost: int = 3
    argon2_memory_kib: int = 65536
    argon2_parallelism: int = 4
    token_default_days: int = 90
    scrypt_n: int = 2 ** 17             # OWASP Password Storage Cheat Sheet minimum for scrypt


@dataclass
class PrivacySettings:
    retention_days: dict[str, int] = field(default_factory=lambda: {
        "jobs": 30, "cache": 7, "notifications": 90})
    approved_sources: list[str] = field(default_factory=list)
    disabled_connectors: list[str] = field(default_factory=list)
    auto_approve_non_personal: bool = True
    redact_logs: bool = True


@dataclass
class NotificationSettings:
    enabled: bool = True
    desktop: bool = True
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"    # starttls | ssl | none
    smtp_username: str = ""            # password: secret "notifications.smtp_password"
    smtp_from: str = ""
    smtp_timeout: float = 20.0
    email_to: list[str] = field(default_factory=list)
    webhooks: list[dict[str, Any]] = field(default_factory=list)  # {name,url,format,allow_private}
    rules: list[dict[str, Any]] = field(default_factory=list)     # {category,min_severity,channels}
    rate_limit_per_hour: int = 30


@dataclass
class BackupSettings:
    dir: str = ""                      # "" = <data_dir>/backups
    schedule: str = ""                 # cron, e.g. "15 3 * * *"; "" = no automatic backups
    keep: int = 7
    encrypt: bool = True
    include_config: bool = True


SECTIONS: dict[str, type] = {
    "general": GeneralSettings, "database": DatabaseSettings, "http": HttpSettings,
    "crawler": CrawlerSettings, "workers": WorkerSettings, "scheduler": SchedulerSettings,
    "search": SearchSettings, "cache": CacheSettings, "ai": AiSettings, "api": ApiSettings,
    "security": SecuritySettings, "privacy": PrivacySettings, "notifications": NotificationSettings,
    "backups": BackupSettings,
}

ENV_ALIASES = {
    "WCP_DATABASE_URL": "database.url", "WCP_LOG_LEVEL": "general.log_level",
    "WCP_API_HOST": "api.host", "WCP_API_PORT": "api.port", "WCP_HTTP_PROXY": "http.proxy",
    "WCP_HTTP_CONTACT": "http.contact", "WCP_WORKER_CONCURRENCY": "workers.concurrency",
    "WCP_BACKUP_DIR": "backups.dir",
}


# --------------------------------------------------------------- coercion --
def _hints(cls: type) -> dict[str, Any]:
    return typing.get_type_hints(cls)


def _coerce(value: Any, tp: Any, where: str) -> Any:
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if tp is Any:
        return value
    if origin is typing.Union:
        non_none = [a for a in args if a is not type(None)]
        if value is None:
            return None
        return _coerce(value, non_none[0], where)
    if tp is bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("1", "true", "yes", "on"):
            return True
        if isinstance(value, str) and value.strip().lower() in ("0", "false", "no", "off", ""):
            return False
        if isinstance(value, int) and value in (0, 1):
            return bool(value)
        raise ConfigError(f"{where}: expected a boolean, got {value!r}")
    if tp is int:
        if isinstance(value, bool):
            raise ConfigError(f"{where}: expected an integer, got {value!r}")
        try:
            if isinstance(value, float) and not value.is_integer():
                raise ValueError
            return int(value)
        except (TypeError, ValueError):
            raise ConfigError(f"{where}: expected an integer, got {value!r}") from None
    if tp is float:
        if isinstance(value, bool):
            raise ConfigError(f"{where}: expected a number, got {value!r}")
        try:
            return float(value)
        except (TypeError, ValueError):
            raise ConfigError(f"{where}: expected a number, got {value!r}") from None
    if tp is str:
        if isinstance(value, (dict, list)):
            raise ConfigError(f"{where}: expected a string, got {type(value).__name__}")
        return str(value)
    if origin is list:
        if isinstance(value, str):
            s = value.strip()
            value = json.loads(s) if s.startswith("[") else [x.strip() for x in s.split(",") if x.strip()]
        if not isinstance(value, (list, tuple)):
            raise ConfigError(f"{where}: expected a list, got {value!r}")
        return [_coerce(v, args[0] if args else Any, f"{where}[{i}]") for i, v in enumerate(value)]
    if origin is dict:
        if isinstance(value, str):
            try:
                value = json.loads(value) if value.strip() else {}
            except json.JSONDecodeError as e:
                raise ConfigError(f"{where}: expected a JSON object: {e}") from None
        if not isinstance(value, Mapping):
            raise ConfigError(f"{where}: expected a table/object, got {value!r}")
        vt = args[1] if len(args) == 2 else Any
        return {str(k): _coerce(v, vt, f"{where}.{k}") for k, v in value.items()}
    return value


def _section_from_dict(cls: type, data: Mapping[str, Any], name: str, warnings: list[str],
                       problems: list[str]) -> Any:
    inst = cls()
    hints = _hints(cls)
    for k, v in data.items():
        if k not in hints:
            warnings.append(f"unknown setting {name}.{k} (ignored)")
            continue
        try:
            setattr(inst, k, _coerce(v, hints[k], f"{name}.{k}"))
        except ConfigError as e:
            problems.extend(e.problems)
    return inst


# ------------------------------------------------------- tiny TOML writer --
_BARE_KEY = re.compile(r"^[A-Za-z0-9_-]+$")


def _toml_key(k: str) -> str:
    return k if _BARE_KEY.match(k) else json.dumps(k)


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            raise ConfigError("cannot serialise non-finite float")
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)   # JSON string escapes are valid TOML basic strings
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, Mapping):
        return "{ " + ", ".join(f"{_toml_key(str(k))} = {_toml_value(x)}" for k, x in v.items()) + " }"
    if v is None:
        raise ConfigError("TOML has no null value")
    return json.dumps(str(v))


def dumps_toml(data: Mapping[str, Mapping[str, Any]], header: str = "") -> str:
    """Serialise ``{section: {key: value}}`` (values: scalars, lists, inline tables)."""
    out = [header.rstrip() + "\n"] if header else []
    for section, values in data.items():
        out.append(f"[{_toml_key(section)}]")
        for k, v in values.items():
            if v is None:
                continue
            out.append(f"{_toml_key(str(k))} = {_toml_value(v)}")
        out.append("")
    return "\n".join(out)


def loads_toml(text: str) -> dict[str, Any]:
    if _toml is not None:
        return _toml.loads(text)
    return _mini_toml(text)  # pragma: no cover


def _mini_toml(text: str) -> dict[str, Any]:  # pragma: no cover - only without tomllib/tomli
    """Minimal parser for the subset written by :func:`dumps_toml` (JSON-compatible values)."""
    result: dict[str, Any] = {}
    cur = result
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = result
            for part in line[1:-1].strip().split("."):
                cur = cur.setdefault(part.strip().strip('"'), {})
            continue
        k, sep, v = line.partition("=")
        if not sep:
            raise ConfigError(f"config.toml line {n}: expected key = value")
        v = v.strip()
        v = re.sub(r"\{\s*([^{}]*)\}", lambda m: "{" + re.sub(
            r'(^|,)\s*([A-Za-z0-9_-]+)\s*=', r'\1"\2":', m.group(1)) + "}", v)
        cur[k.strip().strip('"')] = json.loads(v)
    return result


# ------------------------------------------------------------------ Config --
@dataclass
class Config:
    general: GeneralSettings = field(default_factory=GeneralSettings)
    database: DatabaseSettings = field(default_factory=DatabaseSettings)
    http: HttpSettings = field(default_factory=HttpSettings)
    crawler: CrawlerSettings = field(default_factory=CrawlerSettings)
    workers: WorkerSettings = field(default_factory=WorkerSettings)
    scheduler: SchedulerSettings = field(default_factory=SchedulerSettings)
    search: SearchSettings = field(default_factory=SearchSettings)
    cache: CacheSettings = field(default_factory=CacheSettings)
    ai: AiSettings = field(default_factory=AiSettings)
    api: ApiSettings = field(default_factory=ApiSettings)
    security: SecuritySettings = field(default_factory=SecuritySettings)
    privacy: PrivacySettings = field(default_factory=PrivacySettings)
    notifications: NotificationSettings = field(default_factory=NotificationSettings)
    backups: BackupSettings = field(default_factory=BackupSettings)
    #: Per-connector non-secret options: ``[connectors.<name>]`` tables.
    connectors: dict[str, dict[str, Any]] = field(default_factory=dict)

    paths: AppPaths = field(default_factory=AppPaths.default, repr=False, compare=False)
    path: Path | None = field(default=None, repr=False, compare=False)
    warnings: list[str] = field(default_factory=list, repr=False, compare=False)
    env_overrides: dict[str, str] = field(default_factory=dict, repr=False, compare=False)

    # ---------------------------------------------------------- loading --
    @classmethod
    def load(cls, path: str | os.PathLike | None = None, *, paths: AppPaths | None = None,
             env: Mapping[str, str] | None = None, validate: bool = True) -> "Config":
        paths = paths or AppPaths.default()
        p = Path(path) if path else paths.config_file
        data: dict[str, Any] = {}
        if p.is_file():
            try:
                data = loads_toml(p.read_text(encoding="utf-8"))
            except ConfigError:
                raise
            except Exception as e:  # tomllib.TOMLDecodeError etc.
                raise ConfigError(f"{p}: {e}") from None
        cfg = cls.from_dict(data, paths=paths)
        cfg.path = p
        cfg.apply_env(os.environ if env is None else env)
        if validate:
            cfg.validate()
        return cfg

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, paths: AppPaths | None = None) -> "Config":
        warnings: list[str] = []
        problems: list[str] = []
        kw: dict[str, Any] = {}
        for name, value in data.items():
            if name in SECTIONS:
                if not isinstance(value, Mapping):
                    problems.append(f"[{name}] must be a table")
                    continue
                kw[name] = _section_from_dict(SECTIONS[name], value, name, warnings, problems)
            elif name == "connectors":
                if isinstance(value, Mapping) and all(isinstance(v, Mapping) for v in value.values()):
                    kw["connectors"] = {str(k): dict(v) for k, v in value.items()}
                else:
                    problems.append("[connectors.<name>] entries must be tables")
            else:
                warnings.append(f"unknown section [{name}] (ignored)")
        if problems:
            raise ConfigError(problems)
        cfg = cls(**kw, paths=paths or AppPaths.default())
        cfg.warnings = warnings
        return cfg

    def apply_env(self, env: Mapping[str, str]) -> None:
        for key, value in env.items():
            dotted = None
            if key in ENV_ALIASES:
                dotted = ENV_ALIASES[key]
            elif key.startswith("WCP__") and key.count("__") >= 2:
                _, section, name = key.split("__", 2)
                dotted = f"{section.lower()}.{name.lower()}"
            if dotted:
                self.set(dotted, value)
                self.env_overrides[dotted] = key

    # ------------------------------------------------------------ access --
    def _resolve(self, dotted: str) -> tuple[Any, str, Any]:
        section, _, name = dotted.partition(".")
        if section == "connectors" and name:
            cname, _, opt = name.partition(".")
            if not opt:
                raise ConfigError(f"use connectors.<name>.<option>, got {dotted!r}")
            return self.connectors.setdefault(cname, {}), opt, Any
        if section not in SECTIONS or not name:
            raise ConfigError(f"unknown setting {dotted!r}")
        obj = getattr(self, section)
        hints = _hints(type(obj))
        if name not in hints:
            raise ConfigError(f"unknown setting {dotted!r}")
        return obj, name, hints[name]

    def get(self, dotted: str) -> Any:
        obj, name, _ = self._resolve(dotted)
        return obj.get(name) if isinstance(obj, dict) else getattr(obj, name)

    def set(self, dotted: str, value: Any) -> None:
        """Set a value; strings are coerced to the field's type (``"30"`` -> 30, ``"a,b"`` -> list)."""
        obj, name, tp = self._resolve(dotted)
        if isinstance(obj, dict):
            obj[name] = value
        else:
            setattr(obj, name, _coerce(value, tp, dotted))

    # -------------------------------------------------------- derived ---
    @property
    def database_url(self) -> str:
        if self.database.url:
            return self.database.url
        return "sqlite:///" + self.paths.default_sqlite.as_posix()

    @property
    def backup_dir(self) -> Path:
        return Path(self.backups.dir).expanduser() if self.backups.dir else self.paths.backup_dir

    # ------------------------------------------------------- validation --
    def validate(self) -> "Config":
        p: list[str] = []
        if self.general.log_level.upper() not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            p.append("general.log_level must be DEBUG/INFO/WARNING/ERROR/CRITICAL")
        url = self.database_url
        if not (url.startswith("sqlite") or url.startswith("postgresql")):
            p.append("database.url must be a sqlite:/// or postgresql+psycopg:// URL")
        if self.database.schema and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", self.database.schema):
            p.append("database.schema must be a plain identifier")
        positive = {
            "http.timeout": self.http.timeout, "http.deadline": self.http.deadline,
            "http.per_host_rate": self.http.per_host_rate, "http.max_response_bytes": self.http.max_response_bytes,
            "workers.concurrency": self.workers.concurrency, "workers.poll_interval": self.workers.poll_interval,
            "workers.heartbeat_interval": self.workers.heartbeat_interval,
            "scheduler.tick_interval": self.scheduler.tick_interval, "scheduler.leader_ttl": self.scheduler.leader_ttl,
            "cache.max_bytes": self.cache.max_bytes, "crawler.concurrency": self.crawler.concurrency,
            "crawler.per_host_rate": self.crawler.per_host_rate, "backups.keep": self.backups.keep,
            "security.password_min_length": self.security.password_min_length,
            "security.max_failed_logins": self.security.max_failed_logins,
            "security.argon2_time_cost": self.security.argon2_time_cost,
            "security.argon2_parallelism": self.security.argon2_parallelism,
        }
        for k, v in positive.items():
            if v <= 0:
                p.append(f"{k} must be > 0 (got {v})")
        if self.workers.stale_after <= self.workers.heartbeat_interval:
            p.append("workers.stale_after must be greater than workers.heartbeat_interval")
        if self.scheduler.leader_ttl <= self.scheduler.tick_interval:
            p.append("scheduler.leader_ttl must be greater than scheduler.tick_interval")
        if not 0 <= self.http.max_retries <= 10:
            p.append("http.max_retries must be between 0 and 10")
        if self.http.per_host_burst < 1:
            p.append("http.per_host_burst must be >= 1")
        for h, r in self.http.host_rates.items():
            if r <= 0:
                p.append(f"http.host_rates.{h} must be > 0")
        if not 1 <= self.api.port <= 65535:
            p.append("api.port must be 1-65535")
        if self.api.jwt_algorithm not in ("HS256", "HS384", "HS512"):
            p.append("api.jwt_algorithm must be HS256/HS384/HS512")
        if self.security.password_min_length < 8:
            p.append("security.password_min_length must be at least 8")
        if not 1 <= self.security.password_min_classes <= 4:
            p.append("security.password_min_classes must be 1-4")
        if self.security.argon2_memory_kib < 8 * self.security.argon2_parallelism:
            p.append("security.argon2_memory_kib must be >= 8 * argon2_parallelism")
        if not 2 ** 10 <= self.security.scrypt_n <= 2 ** 20 or self.security.scrypt_n & (self.security.scrypt_n - 1):
            p.append("security.scrypt_n must be a power of two between 2^10 and 2^20 (OWASP minimum 2^17)")
        for k, v in self.privacy.retention_days.items():
            if v < 0:
                p.append(f"privacy.retention_days.{k} must be >= 0 (0 = keep forever)")
        if self.notifications.smtp_security not in ("starttls", "ssl", "none"):
            p.append("notifications.smtp_security must be starttls, ssl or none")
        for i, wh in enumerate(self.notifications.webhooks):
            if not str(wh.get("url", "")).startswith(("https://", "http://")):
                p.append(f"notifications.webhooks[{i}].url must be an http(s) URL")
            if wh.get("format", "json") not in ("json", "slack", "teams"):
                p.append(f"notifications.webhooks[{i}].format must be json, slack or teams")
            if not wh.get("name"):
                p.append(f"notifications.webhooks[{i}] needs a name")
        sev = ("info", "low", "medium", "high", "critical")
        for i, rule in enumerate(self.notifications.rules):
            if str(rule.get("min_severity", "info")).lower() not in sev:
                p.append(f"notifications.rules[{i}].min_severity must be one of {', '.join(sev)}")
        if self.ai.provider not in ("", "ollama", "openai_compatible", "anthropic", "openai"):
            p.append("ai.provider must be '', ollama, openai_compatible, anthropic or openai")
        if self.backups.schedule:
            from .scheduler import CronExpr, CronError
            try:
                CronExpr.parse(self.backups.schedule)
            except CronError as e:
                p.append(f"backups.schedule: {e}")
        if p:
            raise ConfigError(p)
        return self

    # ------------------------------------------------------ persistence --
    def to_dict(self) -> dict[str, dict[str, Any]]:
        d: dict[str, dict[str, Any]] = {name: dataclasses.asdict(getattr(self, name)) for name in SECTIONS}
        for cname, opts in sorted(self.connectors.items()):
            d[f"connectors.{cname}"] = dict(opts)
        return d

    def save(self, path: str | os.PathLike | None = None) -> Path:
        """Write config.toml atomically (owner-only permissions). Environment overrides are *not*
        persisted: values coming from the environment are written as their file/default value."""
        target = Path(path) if path else (self.path or self.paths.config_file)
        data = self.to_dict()
        if self.env_overrides:
            file_cfg = Config.load(target, paths=self.paths, env={}, validate=False) \
                if target.is_file() else Config(paths=self.paths)
            for dotted in self.env_overrides:
                section, _, name = dotted.partition(".")
                if section in data and name in data[section]:
                    data[section][name] = file_cfg.get(dotted)
        # dotted section names must be written as [connectors.name] (a TOML sub-table)
        text = dumps_toml({k: v for k, v in data.items() if not k.startswith("connectors.")},
                          header="# WebCheck Pro configuration (secrets live in the encrypted secret store)")
        for k, v in data.items():
            if k.startswith("connectors."):
                text += f"[connectors.{_toml_key(k.split('.', 1)[1])}]\n"
                text += "".join(f"{_toml_key(str(a))} = {_toml_value(b)}\n" for a, b in v.items()) + "\n"
        write_private_file(target, text.encode("utf-8"))
        self.path = target
        return target
