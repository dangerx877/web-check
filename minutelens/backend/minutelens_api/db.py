"""SQLite storage (WAL) through stdlib sqlite3. Every statement is parameterized.

All times are stored as integer UTC milliseconds. Retention is enforced by Database.purge (see RETENTION in
docs/agents/service-api.md and deploy/README.md)."""
from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS devices (
    device_id     TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    created_ms    INTEGER NOT NULL,
    session_cap_ms INTEGER NOT NULL,          -- absolute session end (enrollment + 90 days, SR-02/SR-03)
    last_seen_ms  INTEGER,
    revoked_ms    INTEGER,
    revoke_reason TEXT
);

CREATE TABLE IF NOT EXISTS enrollment_codes (
    code_hash   TEXT PRIMARY KEY,
    device_name TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    expires_ms  INTEGER NOT NULL,
    used_ms     INTEGER,
    revoked_ms  INTEGER,
    device_id   TEXT
);

-- one row per issued access token
CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash  TEXT PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    created_ms  INTEGER NOT NULL,
    expires_ms  INTEGER NOT NULL,
    revoked_ms  INTEGER
);
CREATE INDEX IF NOT EXISTS ix_access_device ON access_tokens(device_id);

-- refresh tokens: one family per device, exactly one 'active' generation; rotated ones are kept until expiry for
-- reuse detection. parent_hash links a generation to the one it replaced (30 s race grace, SR-03).
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash  TEXT PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    generation  INTEGER NOT NULL,
    parent_hash TEXT,
    created_ms  INTEGER NOT NULL,
    expires_ms  INTEGER NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('active','rotated','revoked')),
    rotated_ms  INTEGER
);
CREATE INDEX IF NOT EXISTS ix_refresh_device ON refresh_tokens(device_id);

CREATE TABLE IF NOT EXISTS instruments (
    instrument_id TEXT PRIMARY KEY,
    json          TEXT NOT NULL,
    updated_ms    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS stories (
    story_id            TEXT PRIMARY KEY,
    provider            TEXT NOT NULL,
    provider_story_id   TEXT NOT NULL,
    cluster_id          TEXT NOT NULL,
    headline            TEXT NOT NULL,
    summary             TEXT,
    publisher           TEXT NOT NULL,
    url                 TEXT,                 -- NULL when the provider URL failed validation (SR-13)
    published_ms        INTEGER NOT NULL,
    published_precision TEXT NOT NULL,
    first_received_ms   INTEGER NOT NULL,
    kind                TEXT NOT NULL,
    time_basis          TEXT NOT NULL DEFAULT 'published',
    relevance           REAL NOT NULL,
    provider_symbols    TEXT NOT NULL DEFAULT '[]',
    cik                 TEXT,
    updated_json        TEXT NOT NULL DEFAULT '[]',
    row_updated_ms      INTEGER NOT NULL,
    UNIQUE (provider, provider_story_id)
);
CREATE INDEX IF NOT EXISTS ix_stories_pub ON stories(published_ms DESC);
CREATE INDEX IF NOT EXISTS ix_stories_recv ON stories(first_received_ms);
CREATE INDEX IF NOT EXISTS ix_stories_cluster ON stories(cluster_id);

CREATE TABLE IF NOT EXISTS story_links (
    story_id      TEXT NOT NULL REFERENCES stories(story_id) ON DELETE CASCADE,
    instrument_id TEXT NOT NULL,
    match         TEXT NOT NULL,
    reason        TEXT NOT NULL,
    confidence    REAL NOT NULL,
    PRIMARY KEY (story_id, instrument_id)
);
CREATE INDEX IF NOT EXISTS ix_links_instr ON story_links(instrument_id);

CREATE TABLE IF NOT EXISTS coverage (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    provider  TEXT NOT NULL,
    kind      TEXT NOT NULL CHECK (kind IN ('news','prices')),
    start_ms  INTEGER NOT NULL,
    end_ms    INTEGER NOT NULL,
    status    TEXT NOT NULL CHECK (status IN ('covered','outage')),
    reason    TEXT,
    instrument_id TEXT NOT NULL DEFAULT ''    -- '' = provider-level; else per-instrument price recording (§14)
);

-- Watchlist ids that enrolled devices send on stream connect (§14 recording). Union drives the trade stream.
CREATE TABLE IF NOT EXISTS watched_ids (
    device_id     TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    instrument_id TEXT NOT NULL,
    updated_ms    INTEGER NOT NULL,
    PRIMARY KEY (device_id, instrument_id)
);

CREATE TABLE IF NOT EXISTS bar_cache (
    instrument_id TEXT NOT NULL,
    adjustment    TEXT NOT NULL,
    start_ms      INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    json          TEXT NOT NULL,
    revision      INTEGER NOT NULL,
    stored_ms     INTEGER NOT NULL,
    PRIMARY KEY (instrument_id, adjustment, provider, start_ms)
);

CREATE TABLE IF NOT EXISTS quote_cache (
    instrument_id TEXT NOT NULL,
    provider      TEXT NOT NULL,
    json          TEXT NOT NULL,
    stored_ms     INTEGER NOT NULL,
    PRIMARY KEY (instrument_id, provider)
);
"""


class Database:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            if path != ":memory:":
                self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA secure_delete=ON")
            self.conn.executescript(SCHEMA)
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(coverage)")}
            if "instrument_id" not in cols:     # migrate a pre-§14 database
                self.conn.execute("ALTER TABLE coverage ADD COLUMN instrument_id TEXT NOT NULL DEFAULT ''")
            self.conn.execute("CREATE INDEX IF NOT EXISTS ix_cov2 ON coverage(provider, kind, instrument_id, start_ms)")
        if path != ":memory:":
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)

    @contextlib.contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            else:
                self.conn.execute("COMMIT")

    def execute(self, sql: str, params: tuple | dict = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.conn.execute(sql, params)

    def one(self, sql: str, params: tuple | dict = ()) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute(sql, params).fetchone()

    def all(self, sql: str, params: tuple | dict = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    def purge(self, now_ms: int, *, stories_days: int, coverage_days: int, bars_days: int,
              quotes_days: int, watch_days: int = 30, revoked_device_days: int = 90) -> dict[str, int]:
        day = 86_400_000
        out: dict[str, Any] = {}
        with self.tx() as c:
            out["stories"] = c.execute("DELETE FROM stories WHERE first_received_ms < ?",
                                       (now_ms - stories_days * day,)).rowcount
            out["coverage"] = c.execute("DELETE FROM coverage WHERE end_ms < ?",
                                        (now_ms - coverage_days * day,)).rowcount
            out["bars"] = c.execute("DELETE FROM bar_cache WHERE start_ms < ?",
                                    (now_ms - bars_days * day,)).rowcount
            out["quotes"] = c.execute("DELETE FROM quote_cache WHERE stored_ms < ?",
                                      (now_ms - quotes_days * day,)).rowcount
            out["watched_ids"] = c.execute("DELETE FROM watched_ids WHERE updated_ms < ? OR device_id IN "
                                           "(SELECT device_id FROM devices WHERE revoked_ms IS NOT NULL)",
                                           (now_ms - watch_days * day,)).rowcount
            out["instruments"] = c.execute("DELETE FROM instruments WHERE updated_ms < ?",
                                           (now_ms - stories_days * day,)).rowcount
            # auth material: keep expired rows one day so an expired token is reported as session_expired
            out["access_tokens"] = c.execute("DELETE FROM access_tokens WHERE expires_ms < ?",
                                             (now_ms - day,)).rowcount
            out["refresh_tokens"] = c.execute("DELETE FROM refresh_tokens WHERE expires_ms < ?",
                                              (now_ms - day,)).rowcount
            out["enrollment_codes"] = c.execute("DELETE FROM enrollment_codes WHERE expires_ms < ?",
                                                (now_ms - day,)).rowcount
            # SR-43: device records revoked more than revoked_device_days ago, with everything that refers to them
            cutoff = now_ms - revoked_device_days * day
            old = "SELECT device_id FROM devices WHERE revoked_ms IS NOT NULL AND revoked_ms < ?"
            c.execute(f"DELETE FROM watched_ids WHERE device_id IN ({old})", (cutoff,))  # noqa: S608
            c.execute(f"DELETE FROM access_tokens WHERE device_id IN ({old})", (cutoff,))  # noqa: S608
            c.execute(f"DELETE FROM refresh_tokens WHERE device_id IN ({old})", (cutoff,))  # noqa: S608
            c.execute(f"UPDATE enrollment_codes SET device_id=NULL WHERE device_id IN ({old})", (cutoff,))  # noqa: S608
            out["revoked_devices"] = c.execute(old.replace("SELECT device_id FROM", "DELETE FROM"),
                                               (cutoff,)).rowcount
        return out

    def purge_device(self, device_id: str) -> int:
        """Delete a device and all its token hashes (admin `purge --device`)."""
        with self.tx() as c:
            c.execute("DELETE FROM watched_ids WHERE device_id=?", (device_id,))
            c.execute("DELETE FROM access_tokens WHERE device_id=?", (device_id,))
            c.execute("DELETE FROM refresh_tokens WHERE device_id=?", (device_id,))
            c.execute("UPDATE enrollment_codes SET device_id=NULL WHERE device_id=?", (device_id,))
            return c.execute("DELETE FROM devices WHERE device_id=?", (device_id,)).rowcount

    def wipe_market_data(self) -> None:
        """Delete all cached market/news data (keeps devices). Used by `admin wipe --data`."""
        with self.tx() as c:
            for t in ("story_links", "stories", "coverage", "bar_cache", "quote_cache", "instruments", "watched_ids"):
                c.execute(f"DELETE FROM {t}")  # noqa: S608 - fixed table names

    def close(self) -> None:
        with self._lock:
            self.conn.close()
