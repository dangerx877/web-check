"""Database-backed TTL cache with namespaces and a global size cap (``platform.cache``).

Values may be ``bytes``, ``str`` or anything JSON-serialisable. Entries past their TTL are not
returned by :meth:`Cache.get` but remain available to :meth:`Cache.get_entry(..., allow_stale=True)`
(HTTP revalidation with ETag / Last-Modified) until evicted. When the total size exceeds
``max_bytes``, least-recently-used entries are evicted (expired ones first).

    platform.cache.set("nvd", url, data, ttl=3600)
    data = platform.cache.get("nvd", url)
    value = platform.cache.get_or_set("epss", "CVE-2024-1", lambda: fetch(), ttl=86400)
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import threading
from dataclasses import dataclass
from typing import Any, Callable

from sqlalchemy import Index, Integer, LargeBinary, String, delete, func, select, update
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, Database, JSONType, UTCDateTime, utcnow

_MISSING = object()


class CacheEntryRow(Base):
    __tablename__ = "cache_entries"
    __table_args__ = (Index("ix_cache_entries_access", "last_access"),
                      Index("ix_cache_entries_expires", "expires_at"))

    namespace: Mapped[str] = mapped_column(String(64), primary_key=True)
    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    key: Mapped[str] = mapped_column(String(1000), nullable=False, default="")
    value: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    value_type: Mapped[str] = mapped_column(String(8), nullable=False)      # bytes | text | json
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    meta: Mapped[Any] = mapped_column(JSONType, nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_access: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


@dataclass
class CacheEntry:
    value: Any
    meta: dict[str, Any]
    created_at: _dt.datetime
    expires_at: _dt.datetime | None
    stale: bool


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _encode(value: Any) -> tuple[bytes, str]:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value), "bytes"
    if isinstance(value, str):
        return value.encode("utf-8"), "text"
    return json.dumps(value, separators=(",", ":"), default=str).encode("utf-8"), "json"


def _decode(raw: bytes, typ: str) -> Any:
    if typ == "bytes":
        return bytes(raw)
    if typ == "text":
        return bytes(raw).decode("utf-8")
    return json.loads(bytes(raw).decode("utf-8"))


class Cache:
    ACCESS_TOUCH_INTERVAL = _dt.timedelta(seconds=60)

    def __init__(self, db: Database, *, max_bytes: int = 256_000_000, default_ttl: float | None = 3600.0,
                 clock: Callable[[], _dt.datetime] = utcnow):
        self.db = db
        self.max_bytes = max_bytes
        self.default_ttl = default_ttl
        self.clock = clock
        self._evict_lock = threading.Lock()
        self._writes_since_check = 0

    def get(self, namespace: str, key: str, default: Any = None) -> Any:
        e = self.get_entry(namespace, key)
        return default if e is None else e.value

    def get_entry(self, namespace: str, key: str, *, allow_stale: bool = False) -> CacheEntry | None:
        now = self.clock()
        kh = _hash(key)
        with self.db.session_scope(readonly=True) as s:
            row = s.get(CacheEntryRow, (namespace, kh))
            if row is None:
                return None
            stale = row.expires_at is not None and row.expires_at <= now
            if stale and not allow_stale:
                return None
            entry = CacheEntry(_decode(row.value, row.value_type), dict(row.meta or {}), row.created_at,
                               row.expires_at, stale)
            touch = now - row.last_access > self.ACCESS_TOUCH_INTERVAL
        if touch:
            with self.db.session_scope() as s:
                s.execute(update(CacheEntryRow).where(CacheEntryRow.namespace == namespace,
                                                      CacheEntryRow.key_hash == kh).values(last_access=now))
        return entry

    def set(self, namespace: str, key: str, value: Any, ttl: float | None = _MISSING, *,  # type: ignore[assignment]
            meta: dict[str, Any] | None = None) -> None:
        """Store a value. ``ttl`` seconds (``None`` = never expires; default = ``default_ttl``)."""
        raw, typ = _encode(value)
        if len(raw) > self.max_bytes // 4:
            return   # refuse to let one entry dominate the cache
        ttl = self.default_ttl if ttl is _MISSING else ttl
        now = self.clock()
        exp = now + _dt.timedelta(seconds=ttl) if ttl is not None else None
        kh = _hash(key)
        with self.db.session_scope() as s:
            row = s.get(CacheEntryRow, (namespace, kh))
            if row is None:
                s.add(CacheEntryRow(namespace=namespace, key_hash=kh, key=key[:1000], value=raw, value_type=typ,
                                    size=len(raw), meta=meta, created_at=now, expires_at=exp, last_access=now))
            else:
                row.value, row.value_type, row.size, row.meta = raw, typ, len(raw), meta
                row.created_at, row.expires_at, row.last_access = now, exp, now
        self._writes_since_check += 1
        if self._writes_since_check >= 50 or len(raw) > self.max_bytes // 100:
            self._writes_since_check = 0
            self.enforce_size()

    def touch(self, namespace: str, key: str, ttl: float | None) -> bool:
        """Extend an entry's lifetime (e.g. after an HTTP 304)."""
        now = self.clock()
        exp = now + _dt.timedelta(seconds=ttl) if ttl is not None else None
        with self.db.session_scope() as s:
            return s.execute(update(CacheEntryRow).where(CacheEntryRow.namespace == namespace,
                                                         CacheEntryRow.key_hash == _hash(key))
                             .values(expires_at=exp, last_access=now)).rowcount > 0

    def delete(self, namespace: str, key: str) -> bool:
        with self.db.session_scope() as s:
            return s.execute(delete(CacheEntryRow).where(CacheEntryRow.namespace == namespace,
                                                         CacheEntryRow.key_hash == _hash(key))).rowcount > 0

    def clear(self, namespace: str | None = None) -> int:
        with self.db.session_scope() as s:
            q = delete(CacheEntryRow)
            if namespace:
                q = q.where(CacheEntryRow.namespace == namespace)
            return s.execute(q).rowcount

    def get_or_set(self, namespace: str, key: str, factory: Callable[[], Any],
                   ttl: float | None = _MISSING) -> Any:  # type: ignore[assignment]
        e = self.get_entry(namespace, key)
        if e is not None:
            return e.value
        value = factory()
        self.set(namespace, key, value, ttl)
        return value

    def purge_expired(self, older_than: _dt.timedelta = _dt.timedelta(0)) -> int:
        """Delete entries expired for longer than ``older_than``."""
        cutoff = self.clock() - older_than
        with self.db.session_scope() as s:
            return s.execute(delete(CacheEntryRow).where(CacheEntryRow.expires_at.isnot(None),
                                                         CacheEntryRow.expires_at <= cutoff)).rowcount

    def total_size(self, namespace: str | None = None) -> int:
        with self.db.session_scope(readonly=True) as s:
            q = select(func.coalesce(func.sum(CacheEntryRow.size), 0))
            if namespace:
                q = q.where(CacheEntryRow.namespace == namespace)
            return int(s.execute(q).scalar_one())

    def stats(self) -> dict[str, dict[str, int]]:
        with self.db.session_scope(readonly=True) as s:
            rows = s.execute(select(CacheEntryRow.namespace, func.count(), func.sum(CacheEntryRow.size))
                             .group_by(CacheEntryRow.namespace)).all()
        return {r[0]: {"entries": int(r[1]), "bytes": int(r[2] or 0)} for r in rows}

    def enforce_size(self) -> int:
        """Evict until total size <= 90 % of ``max_bytes``: expired entries first, then LRU."""
        with self._evict_lock:
            total = self.total_size()
            if total <= self.max_bytes:
                return 0
            target = int(self.max_bytes * 0.9)
            evicted = self.purge_expired()
            total = self.total_size()
            while total > target:
                with self.db.session_scope() as s:
                    rows = s.execute(select(CacheEntryRow.namespace, CacheEntryRow.key_hash, CacheEntryRow.size)
                                     .order_by(CacheEntryRow.last_access, CacheEntryRow.created_at).limit(200)).all()
                    if not rows:
                        break
                    for r in rows:
                        s.execute(delete(CacheEntryRow).where(CacheEntryRow.namespace == r.namespace,
                                                              CacheEntryRow.key_hash == r.key_hash))
                        total -= r.size
                        evicted += 1
                        if total <= target:
                            break
            return evicted
