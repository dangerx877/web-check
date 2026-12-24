"""Database access (SQLAlchemy 2.0) for SQLite (default) and PostgreSQL (``postgresql+psycopg://``).

* :class:`Base` – the single declarative base every domain uses. **Prefix your table names with your
  domain** (``crawl_pages``, ``vuln_cves``...) to avoid collisions.
* Mixins: :class:`IdMixin` (integer PK), :class:`UuidMixin` (string uuid4 PK), :class:`TimestampMixin`.
* Portable column types: :class:`UTCDateTime` (always timezone-aware UTC in Python),
  :data:`JSONType` (JSON on SQLite, JSONB on PostgreSQL).
* :class:`Database` – engine + session factory with sane per-dialect settings. SQLite: WAL journal,
  ``foreign_keys=ON``, ``busy_timeout``, and *write transactions start with* ``BEGIN IMMEDIATE`` so
  read-then-write transactions never fail with ``SQLITE_BUSY_SNAPSHOT`` under concurrency.
  Use ``db.session_scope(readonly=True)`` for pure reads (deferred BEGIN, never blocks writers).
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import re
import threading
import uuid
from typing import Any, Iterator

from sqlalchemy import JSON, BigInteger, DateTime, Integer, MetaData, String, create_engine, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool
from sqlalchemy.types import TypeDecorator

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def utcnow() -> _dt.datetime:
    """Timezone-aware current UTC time (use this everywhere instead of ``datetime.utcnow``)."""
    return _dt.datetime.now(_dt.timezone.utc)


def new_uuid() -> str:
    return uuid.uuid4().hex


class UTCDateTime(TypeDecorator):
    """Stores UTC; returns timezone-aware UTC datetimes on every dialect. Naive inputs are assumed UTC."""
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, _dt.datetime):
            raise TypeError(f"UTCDateTime expects datetime, got {type(value).__name__}")
        if value.tzinfo is None:
            value = value.replace(tzinfo=_dt.timezone.utc)
        value = value.astimezone(_dt.timezone.utc)
        if dialect.name == "sqlite":
            return value.replace(tzinfo=None)
        return value

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):  # raw SQL paths on SQLite
            value = _dt.datetime.fromisoformat(value)
        if value.tzinfo is None:
            return value.replace(tzinfo=_dt.timezone.utc)
        return value.astimezone(_dt.timezone.utc)


#: JSON column: JSON on SQLite, JSONB on PostgreSQL.
JSONType = JSON().with_variant(JSONB(), "postgresql")
#: Integer primary key type: BIGINT on PostgreSQL, INTEGER (rowid alias) on SQLite.
BigIntPK = BigInteger().with_variant(Integer(), "sqlite")


class Base(DeclarativeBase):
    """Declarative base shared by the platform and all domain packages."""
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {_dt.datetime: UTCDateTime(), dict: JSONType, list: JSONType}


class IdMixin:
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)


class UuidMixin:
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_uuid)


class TimestampMixin:
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)
    updated_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow, onupdate=utcnow,
                                                     nullable=False)


# ------------------------------------------------------------------ engine --
def normalize_url(url: str) -> str:
    """``postgres://`` / ``postgresql://`` -> ``postgresql+psycopg://`` (psycopg 3 driver)."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


_SCHEMA_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")
#: Upper bound for the SQLite WAL file after a checkpoint (it otherwise keeps its high-water size).
SQLITE_JOURNAL_SIZE_LIMIT = 64 * 1024 * 1024


def _sqlite_path(url: str) -> str | None:
    u = make_url(url)
    db = u.database
    if not db or db == ":memory:" or (u.query or {}).get("mode") == "memory":
        return None
    return db


class Database:
    """Engine + session factory.

    >>> db = Database("sqlite:///path/to/file.db")
    >>> with db.session_scope() as s:          # commits on success, rolls back on error
    ...     s.add(obj)
    """

    def __init__(self, url: str, *, echo: bool = False, pool_size: int = 5, schema: str = "",
                 busy_timeout_ms: int = 30000):
        self.url = normalize_url(url)
        self.schema = schema
        self._lock = threading.Lock()
        u = make_url(self.url)
        self.dialect_name = u.get_backend_name()
        kw: dict[str, Any] = {"echo": echo, "future": True}
        if self.dialect_name == "sqlite":
            path = _sqlite_path(self.url)
            if path:
                from pathlib import Path
                Path(path).expanduser().parent.mkdir(parents=True, exist_ok=True)
                kw["pool_size"] = max(pool_size, 5)
                kw["max_overflow"] = 20
            else:
                kw["poolclass"] = StaticPool
            kw["connect_args"] = {"check_same_thread": False, "timeout": busy_timeout_ms / 1000}
        elif self.dialect_name == "postgresql":
            if schema and not _SCHEMA_NAME.fullmatch(schema):
                raise ValueError(f"invalid PostgreSQL schema name {schema!r} (letters, digits, _ ; max 63)")
            # pre_ping: drop connections the server/PgBouncer closed; recycle: stay below typical idle
            # timeouts of proxies and load balancers; connect_timeout: fail fast instead of hanging
            # forever when the server is unreachable (libpq waits indefinitely by default).
            kw.update(pool_size=pool_size, max_overflow=pool_size * 2, pool_pre_ping=True, pool_recycle=1800,
                      pool_timeout=30)
            q = u.query or {}
            ca: dict[str, Any] = {}
            if "connect_timeout" not in q:
                ca["connect_timeout"] = 10
            if "application_name" not in q:
                ca["application_name"] = "webcheck-pro"
            if ca:
                kw["connect_args"] = ca
        else:
            raise ValueError(f"unsupported database backend {self.dialect_name!r}")
        self.engine: Engine = create_engine(self.url, **kw)
        if self.dialect_name == "sqlite":
            self._setup_sqlite(busy_timeout_ms, file_backed=bool(_sqlite_path(self.url)))
        else:
            self._setup_postgres(schema)
        self._sessions = sessionmaker(bind=self.engine, expire_on_commit=False, future=True)
        self._ro_sessions = sessionmaker(
            bind=self.engine.execution_options(sqlite_begin="DEFERRED"),
            expire_on_commit=False, future=True)

    # ------------------------------------------------------ dialect setup --
    def _setup_sqlite(self, busy_timeout_ms: int, file_backed: bool) -> None:
        @event.listens_for(self.engine, "connect")
        def _on_connect(dbapi_conn, _record):  # noqa: ANN001
            dbapi_conn.isolation_level = None   # we emit BEGIN ourselves (see "begin" below)
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
            if file_backed:
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA synchronous=NORMAL")      # durable in WAL except on power loss
                cur.execute(f"PRAGMA journal_size_limit={SQLITE_JOURNAL_SIZE_LIMIT}")
            cur.close()

        @event.listens_for(self.engine, "begin")
        def _on_begin(conn: Connection):
            mode = conn.get_execution_options().get("sqlite_begin", "IMMEDIATE")
            conn.exec_driver_sql("BEGIN IMMEDIATE" if mode == "IMMEDIATE" else "BEGIN")

    def _setup_postgres(self, schema: str) -> None:
        if not schema:
            return

        @event.listens_for(self.engine, "connect")
        def _on_connect(dbapi_conn, _record):  # noqa: ANN001
            with dbapi_conn.cursor() as cur:
                cur.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
                cur.execute(f'SET search_path TO "{schema}"')
            dbapi_conn.commit()

    # -------------------------------------------------------------- API --
    @property
    def is_sqlite(self) -> bool:
        return self.dialect_name == "sqlite"

    @property
    def is_postgres(self) -> bool:
        return self.dialect_name == "postgresql"

    @property
    def sqlite_path(self) -> str | None:
        return _sqlite_path(self.url) if self.is_sqlite else None

    def session(self, readonly: bool = False) -> Session:
        """A new ORM session (caller manages commit/close). Prefer :meth:`session_scope`."""
        return (self._ro_sessions if readonly else self._sessions)()

    @contextlib.contextmanager
    def session_scope(self, readonly: bool = False) -> Iterator[Session]:
        """Transactional scope: commit on success, rollback on exception, always close.
        ``readonly=True`` uses a deferred transaction on SQLite (never takes the write lock) and
        rolls back at the end."""
        s = self.session(readonly)
        try:
            yield s
            if readonly:
                s.expunge_all()     # keep loaded attributes usable after the scope (rollback would expire them)
                s.rollback()
            else:
                s.commit()
        except BaseException:
            s.rollback()
            raise
        finally:
            s.close()

    @contextlib.contextmanager
    def connect(self, readonly: bool = False) -> Iterator[Connection]:
        """Core connection inside a transaction (``engine.begin()`` semantics)."""
        eng = self.engine.execution_options(sqlite_begin="DEFERRED") if readonly else self.engine
        with eng.begin() as conn:
            yield conn

    def advisory_lock(self, conn_or_session: Any, key: int) -> None:
        """Serialise a critical section across processes for the rest of the transaction.
        PostgreSQL: ``pg_advisory_xact_lock``; SQLite: the IMMEDIATE transaction already holds
        the database write lock, so this is a no-op."""
        if self.is_postgres:
            from sqlalchemy import text
            conn_or_session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": int(key)})

    def dispose(self) -> None:
        self.engine.dispose()


def lock_key(name: str) -> int:
    """Stable signed 63-bit key for :meth:`Database.advisory_lock`."""
    import hashlib
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big") & 0x7FFF_FFFF_FFFF_FFFF
