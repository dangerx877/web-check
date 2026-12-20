"""Domain-scoped schema migrations (no Alembic, so parallel domain packages never create
multi-head conflicts).

Every domain owns an ordered list of integer-versioned migrations::

    from webcheck_pro.platform.migrations import create_tables, add_column, sql

    platform.migrations.register("crawler", 1, [create_tables(CrawlPage, CrawlSite)], "initial schema")
    platform.migrations.register("crawler", 2, [add_column("crawl_pages", "lang", "VARCHAR(16)")],
                                 "page language")
    platform.migrations.register("crawler", 3, my_python_fn, "backfill",
                                 requires=[("platform", 1)])

An *upgrade* is either a callable ``fn(ctx: MigrationContext)`` or a list of steps (callables, usually
built with the helpers below). All built-in steps are **idempotent**: ``create_tables`` creates tables in
their *current* model shape, and a later ``add_column`` sees the column already exists and skips – so
fresh installs and upgrades converge on the same schema.

Applied migrations are recorded in ``schema_migrations`` (domain, version, checksum, description,
applied_at). The checksum fingerprints the steps (table names, SQL text, column DDL, function names);
editing an applied migration raises :class:`MigrationChecksumError` – add a new version instead.
Each migration runs in its own transaction; on PostgreSQL an advisory lock serialises concurrent
migrators.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence

from sqlalchemy import Column, DateTime, Integer, MetaData, String, Table, Text, inspect, text
from sqlalchemy.engine import Connection, Engine

log = logging.getLogger(__name__)

PLATFORM_DOMAIN = "platform"


class MigrationError(RuntimeError):
    pass


class MigrationChecksumError(MigrationError):
    pass


_meta = MetaData()
schema_migrations = Table(
    "schema_migrations", _meta,
    Column("domain", String(64), primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("checksum", String(64), nullable=False),
    Column("description", Text, nullable=False, default=""),
    Column("applied_at", DateTime(timezone=True), nullable=False),
)


@dataclass
class MigrationContext:
    """Passed to upgrade callables/steps."""
    connection: Connection
    domain: str
    version: int

    @property
    def dialect(self) -> str:
        return self.connection.dialect.name

    def execute(self, sql_text: str, params: dict | None = None) -> Any:
        return self.connection.execute(text(sql_text), params or {})

    def inspector(self):  # fresh each time: DDL in this transaction must be visible
        return inspect(self.connection)

    def has_table(self, name: str) -> bool:
        return self.inspector().has_table(name)

    def has_column(self, table: str, column: str) -> bool:
        if not self.has_table(table):
            return False
        return any(c["name"] == column for c in self.inspector().get_columns(table))

    def has_index(self, table: str, index: str) -> bool:
        if not self.has_table(table):
            return False
        return any(i["name"] == index for i in self.inspector().get_indexes(table))


Step = Callable[[MigrationContext], None]


def _fingerprint(step: Any) -> str:
    fp = getattr(step, "fingerprint", None)
    if fp:
        return str(fp)
    mod = getattr(step, "__module__", "") or ""
    qn = getattr(step, "__qualname__", None) or type(step).__qualname__
    return f"callable:{mod}.{qn}"


def _named(fn: Step, fingerprint: str) -> Step:
    fn.fingerprint = fingerprint  # type: ignore[attr-defined]
    return fn


# --------------------------------------------------------------- helpers --
def create_tables(*models_or_tables: Any) -> Step:
    """Create the tables of the given ORM models / ``Table`` objects if missing (checkfirst)."""
    tables: list[Table] = []
    for m in models_or_tables:
        tables.append(m if isinstance(m, Table) else m.__table__)
    names = sorted(t.name for t in tables)

    def step(ctx: MigrationContext) -> None:
        tables[0].metadata.create_all(ctx.connection, tables=tables, checkfirst=True)
    return _named(step, "create_tables:" + ",".join(names))


def add_column(table: str, column: str, ddl_type: str, *, postgresql: str | None = None,
               sqlite: str | None = None) -> Step:
    """``ALTER TABLE <table> ADD COLUMN <column> <ddl_type>`` unless the column exists.
    ``ddl_type`` may contain defaults/NOT NULL (use a DEFAULT with NOT NULL for existing rows)."""
    def step(ctx: MigrationContext) -> None:
        if ctx.has_column(table, column):
            return
        typ = {"postgresql": postgresql, "sqlite": sqlite}.get(ctx.dialect) or ddl_type
        ctx.execute(f'ALTER TABLE "{table}" ADD COLUMN "{column}" {typ}')
    return _named(step, f"add_column:{table}.{column}:{ddl_type}:{postgresql}:{sqlite}")


def create_index(name: str, table: str, columns: Sequence[str], *, unique: bool = False) -> Step:
    cols = ", ".join(f'"{c}"' for c in columns)

    def step(ctx: MigrationContext) -> None:
        ctx.execute(f'CREATE {"UNIQUE " if unique else ""}INDEX IF NOT EXISTS "{name}" ON "{table}" ({cols})')
    return _named(step, f"create_index:{name}:{table}:{cols}:{unique}")


def sql(default: str | Sequence[str] | None = None, *, sqlite: str | Sequence[str] | None = None,
        postgresql: str | Sequence[str] | None = None) -> Step:
    """Raw DDL/DML, optionally per dialect. Each argument is one statement or a list of statements.
    Dialects without an entry (and no ``default``) are skipped. Make statements idempotent
    (``IF NOT EXISTS``) where possible."""
    def as_list(v: Any) -> list[str]:
        return [] if v is None else ([v] if isinstance(v, str) else list(v))
    per = {"sqlite": as_list(sqlite), "postgresql": as_list(postgresql)}
    dflt = as_list(default)

    def step(ctx: MigrationContext) -> None:
        stmts = per.get(ctx.dialect) or dflt
        for s in stmts:
            ctx.connection.exec_driver_sql(s)
    fp = "sql:" + hashlib.sha256(repr((dflt, per["sqlite"], per["postgresql"])).encode()).hexdigest()
    return _named(step, fp)


# --------------------------------------------------------------- registry --
@dataclass
class Migration:
    domain: str
    version: int
    upgrade: Step | list[Step]
    description: str = ""
    requires: list[tuple[str, int]] = field(default_factory=list)
    checksum_override: str | None = None

    @property
    def steps(self) -> list[Step]:
        return list(self.upgrade) if isinstance(self.upgrade, (list, tuple)) else [self.upgrade]

    @property
    def checksum(self) -> str:
        if self.checksum_override:
            return self.checksum_override
        h = hashlib.sha256()
        h.update(f"{self.domain}\0{self.version}\0".encode())
        for s in self.steps:
            h.update(_fingerprint(s).encode() + b"\0")
        return h.hexdigest()

    def apply(self, conn: Connection) -> None:
        ctx = MigrationContext(conn, self.domain, self.version)
        for s in self.steps:
            s(ctx)


@dataclass
class AppliedMigration:
    domain: str
    version: int
    checksum: str
    description: str
    applied_at: _dt.datetime


class MigrationRegistry:
    """Holds migrations for all domains. ``Platform`` owns one (``platform.migrations``)."""

    def __init__(self) -> None:
        self._migrations: dict[tuple[str, int], Migration] = {}

    def register(self, domain: str, version: int, upgrade: Step | list[Step], description: str = "",
                 *, requires: Iterable[tuple[str, int]] = (), checksum: str | None = None) -> Migration:
        """Register migration ``version`` (positive int, ascending) for ``domain``.
        Re-registering an identical migration is a no-op; a different one with the same key raises."""
        if not domain or not domain.replace("_", "").isalnum():
            raise MigrationError(f"invalid migration domain {domain!r}")
        if not isinstance(version, int) or version < 1:
            raise MigrationError(f"migration version must be a positive int, got {version!r}")
        m = Migration(domain, version, upgrade, description, list(requires), checksum)
        old = self._migrations.get((domain, version))
        if old is not None:
            if old.checksum != m.checksum:
                raise MigrationError(f"conflicting registration for migration {domain}#{version}")
            return old
        self._migrations[(domain, version)] = m
        return m

    def merge(self, other: "MigrationRegistry") -> None:
        for m in other._migrations.values():
            self.register(m.domain, m.version, m.upgrade, m.description, requires=m.requires,
                          checksum=m.checksum_override)

    def domains(self) -> list[str]:
        ds = sorted({d for d, _ in self._migrations})
        if PLATFORM_DOMAIN in ds:
            ds.remove(PLATFORM_DOMAIN)
            ds.insert(0, PLATFORM_DOMAIN)
        return ds

    def for_domain(self, domain: str) -> list[Migration]:
        return sorted((m for (d, _), m in self._migrations.items() if d == domain), key=lambda m: m.version)

    def latest(self) -> dict[str, int]:
        return {d: self.for_domain(d)[-1].version for d in self.domains()}

    # ------------------------------------------------------------ state --
    @staticmethod
    def ensure_table(engine: Engine) -> None:
        with engine.begin() as conn:
            _meta.create_all(conn, checkfirst=True)

    @staticmethod
    def applied(engine: Engine) -> dict[tuple[str, int], AppliedMigration]:
        MigrationRegistry.ensure_table(engine)
        with engine.connect() as conn:
            rows = conn.execute(schema_migrations.select()).all()
        out = {}
        for r in rows:
            ts = r.applied_at
            if isinstance(ts, _dt.datetime) and ts.tzinfo is None:
                ts = ts.replace(tzinfo=_dt.timezone.utc)
            out[(r.domain, r.version)] = AppliedMigration(r.domain, r.version, r.checksum, r.description, ts)
        return out

    def current_versions(self, engine: Engine) -> dict[str, int]:
        """Highest applied version per domain (domains with nothing applied report 0)."""
        versions = {d: 0 for d in self.domains()}
        for (d, v) in self.applied(engine):
            versions[d] = max(versions.get(d, 0), v)
        return versions

    def pending(self, engine: Engine) -> list[Migration]:
        applied = self.applied(engine)
        return [m for d in self.domains() for m in self.for_domain(d) if (d, m.version) not in applied]

    def verify(self, engine: Engine) -> list[str]:
        """Return a list of checksum mismatches between registered and applied migrations."""
        problems = []
        for key, a in self.applied(engine).items():
            m = self._migrations.get(key)
            if m is not None and m.checksum != a.checksum:
                problems.append(f"{key[0]}#{key[1]} was modified after being applied "
                                f"(recorded {a.checksum[:12]}, now {m.checksum[:12]})")
        return problems

    # ---------------------------------------------------------- migrate --
    def migrate(self, engine: Engine, *, domains: Iterable[str] | None = None,
                allow_checksum_mismatch: bool = False) -> list[tuple[str, int]]:
        """Apply all pending migrations (platform first, then other domains alphabetically,
        honouring ``requires``). Returns the list of ``(domain, version)`` applied."""
        problems = self.verify(engine)
        if problems and not allow_checksum_mismatch:
            raise MigrationChecksumError("; ".join(problems))
        wanted = set(domains) if domains is not None else None
        applied_now: list[tuple[str, int]] = []
        done = set(self.applied(engine))
        todo = [m for m in self.pending(engine) if wanted is None or m.domain in wanted]
        while todo:
            progressed = False
            blocked_domains: set[str] = set()
            for m in list(todo):
                if m.domain in blocked_domains:
                    continue   # keep per-domain ordering
                if not all(any(d == rd and v >= rv for d, v in done) for rd, rv in m.requires):
                    blocked_domains.add(m.domain)
                    continue
                if self._apply_one(engine, m):
                    applied_now.append((m.domain, m.version))
                done.add((m.domain, m.version))
                todo.remove(m)
                progressed = True
            if not progressed:
                missing = {f"{m.domain}#{m.version} requires {m.requires}" for m in todo}
                raise MigrationError("unsatisfiable migration requirements: " + "; ".join(sorted(missing)))
        return applied_now

    def _apply_one(self, engine: Engine, m: Migration) -> bool:
        with engine.begin() as conn:
            if conn.dialect.name == "postgresql":
                from .db import lock_key
                conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": lock_key("wcp:migrations")})
            exists = conn.execute(schema_migrations.select().where(
                schema_migrations.c.domain == m.domain, schema_migrations.c.version == m.version)).first()
            if exists is not None:   # another process applied it meanwhile
                return False
            log.info("applying migration %s#%d: %s", m.domain, m.version, m.description)
            try:
                m.apply(conn)
            except Exception as e:
                raise MigrationError(f"migration {m.domain}#{m.version} ({m.description}) failed: {e}") from e
            conn.execute(schema_migrations.insert().values(
                domain=m.domain, version=m.version, checksum=m.checksum, description=m.description,
                applied_at=_dt.datetime.now(_dt.timezone.utc)))
        return True


#: Global registry for modules that register at import time; merged into every Platform's registry.
GLOBAL_REGISTRY = MigrationRegistry()


def register_migration(domain: str, version: int, upgrade: Step | list[Step], description: str = "",
                       **kw: Any) -> Migration:
    """Register into :data:`GLOBAL_REGISTRY` (prefer ``platform.migrations.register`` in plugins)."""
    return GLOBAL_REGISTRY.register(domain, version, upgrade, description, **kw)


def migrate(engine: Engine, registry: MigrationRegistry | None = None, **kw: Any) -> list[tuple[str, int]]:
    return (registry or GLOBAL_REGISTRY).migrate(engine, **kw)


def current_versions(engine: Engine, registry: MigrationRegistry | None = None) -> dict[str, int]:
    return (registry or GLOBAL_REGISTRY).current_versions(engine)
