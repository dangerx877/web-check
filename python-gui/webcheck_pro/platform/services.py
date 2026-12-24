"""The :class:`Platform` facade – one object wiring every foundation service.

    from webcheck_pro.platform import Platform

    platform = Platform.open()          # config file + env, database, migrations, plugins
    try:
        platform.jobs.enqueue("crawler.crawl", {...}, created_by="alice")
    finally:
        platform.close()

Plugins (domain packages) expose ``register(platform)``; :meth:`Platform.load_plugins` imports the known
packages (``webcheck_pro.crawler``, ``vulnintel``, ``research``, ``analysis``, ``ai``, ``api``,
``exports``), ``general.plugins_extra`` and the ``webcheck_pro.plugins`` entry-point group. In
``register`` a plugin registers migrations, job handlers, connectors, permissions, CLI commands, privacy
handlers and ``on_ready`` hooks (run after migrations, e.g. to ensure default schedules).
"""

from __future__ import annotations

import datetime as _dt
import importlib
import logging
import os
import threading
import traceback
from typing import Any, Callable

import httpx

from .audit import AuditLog
from .audit import migration_steps as audit_steps
from .backup import BackupManager
from .cache import Cache, CacheEntryRow
from .cli_registry import CommandRegistry
from .config import Config
from .connectors import ConnectorRegistry
from .crypto import KeyManager, Secret, SecretStore, set_default_keyring
from .db import Database
from .jobs import Job, JobEvent, JobQueue, JobRegistry
from .migrations import GLOBAL_REGISTRY, MigrationRegistry, create_tables
from .notifications import NotificationRecord, NotificationService
from .paths import AppPaths
from .privacy import MODELS as PRIVACY_MODELS
from .privacy import PrivacyService
from .scheduler import Schedule, Scheduler, SchedulerLeader
from .search import SearchIndex
from .search import migration_steps as search_steps
from .security import MODELS as SECURITY_MODELS
from .security import SecurityService

log = logging.getLogger(__name__)

KNOWN_PLUGINS = ["webcheck_pro.crawler", "webcheck_pro.vulnintel", "webcheck_pro.research",
                 "webcheck_pro.analysis", "webcheck_pro.ai", "webcheck_pro.api", "webcheck_pro.exports"]
ENTRY_POINT_GROUP = "webcheck_pro.plugins"


def _platform_migrations(reg: MigrationRegistry) -> None:
    reg.register("platform", 1, [
        create_tables(Job, JobEvent, Schedule, SchedulerLeader, CacheEntryRow, Secret, NotificationRecord,
                      *SECURITY_MODELS, *PRIVACY_MODELS),
        *audit_steps(),
        *search_steps(),
    ], "platform foundation schema")


class Platform:
    """Facade over all foundation services. Create with :meth:`open` or :meth:`for_testing`."""

    def __init__(self, config: Config, *, transport: httpx.BaseTransport | None = None,
                 resolver: Callable[[str], list[str]] | None = None, passphrase: str | None = None):
        from .. import __version__
        self.version = __version__
        self.config = config
        self.paths: AppPaths = config.paths
        self.paths.ensure()
        self.keys = KeyManager(self.paths.key_file, passphrase=passphrase, scrypt_n=config.security.scrypt_n)
        set_default_keyring(self.keys.ring)
        dbc = config.database
        self.db = Database(config.database_url, echo=dbc.echo, pool_size=dbc.pool_size, schema=dbc.schema,
                           busy_timeout_ms=dbc.sqlite_busy_timeout_ms)
        self.migrations = MigrationRegistry()
        _platform_migrations(self.migrations)
        self.audit = AuditLog(self.db, anchor_key=lambda kid: self.keys.ring.raw_key(kid),
                              anchor_file=self.paths.data_dir / "audit_anchors.jsonl")
        rec = self.audit.record
        self.secrets = SecretStore(self.db, audit=rec)
        self.search = SearchIndex(self.db, default_language=config.search.default_language,
                                  max_body_chars=config.search.max_body_chars)
        self.cache = Cache(self.db, max_bytes=config.cache.max_bytes, default_ttl=config.cache.default_ttl)
        wc = config.workers
        self.jobs = JobQueue(self.db, JobRegistry(), backoff_base=wc.retry_backoff_base,
                             backoff_max=wc.retry_backoff_max, audit=rec)
        sc = config.scheduler
        self.scheduler = Scheduler(self.db, self.jobs, tick_interval=sc.tick_interval, leader_ttl=sc.leader_ttl,
                                   misfire_grace=sc.misfire_grace, default_timezone=sc.timezone, audit=rec)
        self.security = SecurityService(self.db, config.security, audit=rec)
        from .http import HttpClientFactory
        self.http = HttpClientFactory(config.http, cache=self.cache, transport=transport, resolver=resolver,
                                      version=__version__)
        self.connectors = ConnectorRegistry(self)
        self.privacy = PrivacyService(self)
        self.notifications = NotificationService(self)
        self.backup = BackupManager(self)
        self.cli = CommandRegistry()
        self.plugins: dict[str, Any] = {}
        self.plugin_errors: dict[str, str] = {}
        self._ready_hooks: list[Callable[["Platform"], None]] = []
        self._ready = False
        self._worker = None
        self._closed = False
        self._lock = threading.Lock()
        self._register_builtin()

    # ------------------------------------------------------------ factory --
    @classmethod
    def open(cls, config: Config | None = None, *, migrate: bool = True, load_plugins: bool = True,
             transport: httpx.BaseTransport | None = None, resolver: Callable[[str], list[str]] | None = None,
             passphrase: str | None = None) -> "Platform":
        """Load config (if not given), connect, load plugins, apply migrations, run ready hooks."""
        cfg = config or Config.load()
        p = cls(cfg, transport=transport, resolver=resolver, passphrase=passphrase)
        try:
            if load_plugins:
                p.load_plugins()
            if migrate:
                p.migrate()
                p.ready()
        except BaseException:
            p.close()
            raise
        return p

    @classmethod
    def for_testing(cls, tmp_path: str | os.PathLike, *, transport: httpx.BaseTransport | None = None,
                    database_url: str | None = None, database_schema: str = "", load_plugins: bool = False,
                    resolver: Callable[[str], list[str]] | None = None, migrate: bool = True,
                    **overrides: Any) -> "Platform":
        """Isolated platform under ``tmp_path``: fast password hashing, no real DNS when a transport is
        injected, generous HTTP rate limits. ``overrides`` are dotted config keys with ``__`` for ``.``
        (``http__per_host_rate=1``)."""
        paths = AppPaths.from_home(tmp_path)
        cfg = Config(paths=paths)
        cfg.path = paths.config_file
        if database_url:
            cfg.database.url = database_url
        cfg.database.schema = database_schema
        sec = cfg.security
        sec.argon2_time_cost, sec.argon2_memory_kib, sec.argon2_parallelism, sec.scrypt_n = 1, 1024, 1, 2 ** 10
        cfg.http.per_host_rate, cfg.http.per_host_burst, cfg.http.backoff_base = 1000.0, 1000, 0.01
        cfg.workers.poll_interval, cfg.workers.retry_backoff_base = 0.05, 0.01
        for k, v in overrides.items():
            cfg.set(k.replace("__", "."), v)
        cfg.validate()
        if resolver is None and transport is not None:
            resolver = lambda host: []  # noqa: E731 - offline tests: never hit real DNS
        p = cls(cfg, transport=transport, resolver=resolver, passphrase="")
        if load_plugins:
            p.load_plugins()
        if migrate:
            p.migrate()
            p.ready()
        return p

    def _notify_safely(self, title: str, message: str, severity: str, category: str) -> None:
        try:
            self.notifications.notify(title, message[:2000], severity=severity, category=category)
        except Exception:  # noqa: BLE001 - a broken channel must not hide the original failure
            log.exception("notification %r failed", title)

    def audit_checkpoint(self, *, actor: str = "system") -> dict[str, Any]:
        """Verify all anchors and the chain since the newest valid anchor; anchor the head only if
        everything verified (never anchor a tampered chain). Raises ``PermanentJobError`` on failure."""
        av = self.audit.verify_anchors()
        cv = self.audit.verify_chain(since=av.last)
        problems = av.problems + cv.problems
        if problems:
            from .jobs import PermanentJobError
            self.audit.record(actor, "audit.verify_failed", "audit_log", "", {"problems": problems[:20]})
            self._notify_safely("Audit log verification failed", "; ".join(problems[:5]), "critical",
                                "platform.audit")
            raise PermanentJobError("audit verification failed: " + "; ".join(problems[:5]))
        rec = self.audit.anchor()
        return {"anchors_checked": av.checked, "entries_checked": cv.checked,
                "anchor": {"id": rec["id"], "hash": rec["hash"]} if rec else None}

    # ------------------------------------------------------------- plugins --
    def plugin_candidates(self) -> list[str]:
        names = list(KNOWN_PLUGINS) + list(self.config.general.plugins_extra)
        try:
            from importlib.metadata import entry_points
            names += [ep.value.split(":")[0] for ep in entry_points(group=ENTRY_POINT_GROUP)]
        except Exception:  # noqa: BLE001
            pass
        disabled = set(self.config.general.disabled_plugins)
        return [n for n in dict.fromkeys(names) if n not in disabled and n.rsplit(".", 1)[-1] not in disabled]

    def load_plugins(self, names: list[str] | None = None) -> dict[str, Any]:
        """Import plugin packages and call their ``register(platform)``. Missing packages are skipped;
        failing ones are recorded in :attr:`plugin_errors` (the platform keeps working)."""
        for name in names or self.plugin_candidates():
            if name in self.plugins:
                continue
            try:
                mod = importlib.import_module(name)
            except ModuleNotFoundError as e:
                if e.name and (name == e.name or name.startswith(e.name + ".")):
                    continue        # plugin not installed
                self.plugin_errors[name] = traceback.format_exc()
                log.error("plugin %s failed to import: %s", name, e)
                continue
            except Exception as e:  # noqa: BLE001
                self.plugin_errors[name] = traceback.format_exc()
                log.error("plugin %s failed to import: %s", name, e)
                continue
            reg = getattr(mod, "register", None)
            if not callable(reg):
                continue
            try:
                reg(self)
            except Exception as e:  # noqa: BLE001
                self.plugin_errors[name] = traceback.format_exc()
                log.error("plugin %s failed to register: %s", name, e)
                continue
            self.plugins[name] = mod
        return self.plugins

    def on_ready(self, fn: Callable[["Platform"], None]) -> None:
        """Run ``fn(platform)`` once the schema is migrated (immediately if already ready)."""
        self._ready_hooks.append(fn)
        if self._ready:
            self._run_hook(fn)

    def _run_hook(self, fn: Callable[["Platform"], None]) -> None:
        try:
            fn(self)
        except Exception:  # noqa: BLE001
            log.exception("on_ready hook %r failed", fn)

    # ----------------------------------------------------------- lifecycle --
    def migrate(self) -> list[tuple[str, int]]:
        self.migrations.merge(GLOBAL_REGISTRY)
        return self.migrations.migrate(self.db.engine)

    def ready(self) -> None:
        if self._ready:
            return
        self._ready = True
        for fn in list(self._ready_hooks):
            self._run_hook(fn)

    def start_background(self, *, worker: bool = True, scheduler: bool | None = None) -> None:
        """In-process worker thread pool + scheduler (desktop GUI)."""
        from .worker import Worker
        if worker and self._worker is None:
            self._worker = Worker(self).start()
        if (self.config.scheduler.enabled if scheduler is None else scheduler):
            self.scheduler.start()

    def stop_background(self) -> None:
        if self._worker is not None:
            self._worker.stop(cancel_running=True)
            self._worker = None
        self.scheduler.stop()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        try:
            self.stop_background()
        except Exception:  # noqa: BLE001
            log.exception("error stopping background services")
        self.http.close()
        self.db.dispose()

    def __enter__(self) -> "Platform":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------ built-ins --
    def _register_builtin(self) -> None:
        jobs = self.jobs

        @jobs.handler("privacy.retention_purge", max_attempts=2, description="Apply data retention policies")
        def _retention(ctx: Any, payload: dict) -> dict:
            return self.privacy.purge_expired(payload.get("data_types"), actor="scheduler")

        @jobs.handler("platform.backup", max_attempts=2, description="Create a backup and prune old ones")
        def _backup(ctx: Any, payload: dict) -> dict:
            ctx.progress(0.1, "creating backup")
            info = self.backup.create(actor="scheduler")
            ctx.progress(0.7, "verifying backup")
            vr = self.backup.verify(info.path)     # restore verification: decrypt, checksums, integrity
            if not vr.ok:
                from .jobs import PermanentJobError
                self._notify_safely("Backup verification failed", "; ".join(vr.problems), "high", "platform.backup")
                raise PermanentJobError("backup verification failed: " + "; ".join(vr.problems)[:2000])
            removed = self.backup.prune()
            return {"path": str(info.path), "size": info.size, "verified": True,
                    "pruned": [p.name for p in removed]}

        @jobs.handler("platform.audit_anchor", max_attempts=1,
                      description="Verify the audit chain since the last anchor, then anchor the new head")
        def _audit_anchor(ctx: Any, payload: dict) -> dict:
            return self.audit_checkpoint(actor="scheduler")

        @jobs.handler("platform.cache_purge", description="Remove expired cache entries")
        def _cache(ctx: Any, payload: dict) -> dict:
            return {"deleted": self.cache.purge_expired()}

        def _purge_jobs(p: "Platform", cutoff: _dt.datetime) -> int:
            return p.jobs.purge(before=cutoff)

        def _purge_cache(p: "Platform", cutoff: _dt.datetime) -> int:
            from sqlalchemy import delete
            n = p.cache.purge_expired()
            with p.db.session_scope() as s:
                n += s.execute(delete(CacheEntryRow).where(CacheEntryRow.created_at < cutoff)).rowcount
            return n

        self.privacy.register_retention_handler("jobs", _purge_jobs, "finished background jobs and their logs")
        self.privacy.register_retention_handler("cache", _purge_cache, "HTTP/API response cache")
        self.privacy.register_retention_handler(
            "backups", lambda p, c: len(p.backup.prune_older_than(c)),
            "backup archives (they hold copies of erased data; the newest archive is always kept)")
        self.privacy.register_retention_handler("notifications", lambda p, c: p.notifications.purge(c),
                                                "notification centre history")

        def _ready(p: "Platform") -> None:
            p.security.sync_roles()
            p.scheduler.ensure("platform.retention", "privacy.retention_purge", cron="23 2 * * *",
                               description="Daily data-retention purge")
            p.scheduler.ensure("platform.audit-anchor", "platform.audit_anchor", cron="41 3 * * *",
                               description="Verify the audit chain incrementally and anchor its head")
            p.scheduler.ensure("platform.cache-purge", "platform.cache_purge", interval=6 * 3600,
                               description="Remove expired cache entries")
            sched = p.config.backups.schedule
            existing = p.scheduler.get("platform.backup")
            if sched and (existing is None or existing.cron != sched):
                p.scheduler.add("platform.backup", "platform.backup", cron=sched, description="Automatic backup")
            elif not sched and existing is not None:
                p.scheduler.remove("platform.backup")
        self.on_ready(_ready)
