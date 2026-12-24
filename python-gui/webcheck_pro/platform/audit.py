"""Tamper-evident, append-only audit log (``platform.audit``).

Each entry stores ``prev_hash`` and ``entry_hash = sha256(canonical JSON of the entry incl. prev_hash)``,
forming a hash chain: modifying, deleting or reordering any entry breaks :meth:`AuditLog.verify_chain`.
Database triggers additionally reject ``UPDATE``/``DELETE`` on ``audit_log``. To detect truncation of
the newest entries, store :meth:`AuditLog.head` somewhere else (e.g. in a report) and pass it to
``verify_chain(expected_head=...)``.

**Anchors** make the chain tamper-evident against someone who can write the database (and could drop
the triggers and recompute every hash, since the chain itself uses no secret): :meth:`AuditLog.anchor`
appends ``{id, hash, ts, kid, mac}`` to a file *outside* the database, the MAC being an HMAC-SHA256
keyed from the master key ring (HKDF, info ``wcp-audit-anchor``). :meth:`AuditLog.verify_anchors`
proves that every anchored head is still in the chain, and ``verify_chain(since=anchor)`` verifies
only the entries after a trusted anchor (incremental verification instead of re-hashing millions of
rows). Ship the anchor file (or the printed head) to a separate system for real independence – the
same idea as Certificate Transparency's signed tree heads (RFC 6962).

Usage::

    platform.audit.record("alice", "crawl.start", "crawl", str(crawl_id), {"seed": url})
    result = platform.audit.verify_chain(); assert result.ok
"""

from __future__ import annotations

import csv
import datetime as _dt
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from sqlalchemy import BigInteger, Index, String, Text, func, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from .db import Base, Database, UTCDateTime, lock_key, utcnow

GENESIS_HASH = "0" * 64
MAX_PROBLEMS = 1000            # verification keeps at most this many problem strings (1M-row logs)
ANCHOR_INFO = b"wcp-audit-anchor"
_SENSITIVE_KEY = re.compile(r"pass(word|phrase)?|secret|token|api[_-]?key|credential|totp|otp|authorization",
                            re.IGNORECASE)


class AuditEntry(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_log_target", "target_type", "target_id"),
                      Index("ix_audit_log_actor_ts", "actor", "ts"),
                      Index("ix_audit_log_action", "action"))

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    ts: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False)
    actor: Mapped[str] = mapped_column(String(200), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target_type: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    target_id: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    @property
    def details(self) -> dict[str, Any]:
        return json.loads(self.details_json or "{}")


IMMUTABILITY_SQL = {
    "sqlite": [
        "CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
        "CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    ],
    "postgresql": [
        "CREATE OR REPLACE FUNCTION wcp_audit_immutable() RETURNS trigger AS $$ "
        "BEGIN RAISE EXCEPTION 'audit_log is append-only'; END; $$ LANGUAGE plpgsql",
        "CREATE OR REPLACE TRIGGER audit_log_immutable BEFORE UPDATE OR DELETE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION wcp_audit_immutable()",
    ],
}
DROP_IMMUTABILITY_SQL = {
    "sqlite": ["DROP TRIGGER IF EXISTS audit_log_no_update", "DROP TRIGGER IF EXISTS audit_log_no_delete"],
    "postgresql": ["DROP TRIGGER IF EXISTS audit_log_immutable ON audit_log"],
}


def migration_steps() -> list:
    from .migrations import create_tables, sql
    return [create_tables(AuditEntry),
            sql(sqlite=IMMUTABILITY_SQL["sqlite"], postgresql=IMMUTABILITY_SQL["postgresql"])]


def sanitize_details(details: Any, _depth: int = 0) -> Any:
    """Drop secret-looking values (keys matching password/secret/token/api_key/...)."""
    if _depth > 8:
        return "…"
    if isinstance(details, dict):
        return {str(k): ("[redacted]" if _SENSITIVE_KEY.search(str(k)) else sanitize_details(v, _depth + 1))
                for k, v in details.items()}
    if isinstance(details, (list, tuple)):
        return [sanitize_details(v, _depth + 1) for v in list(details)[:200]]
    if isinstance(details, str) and len(details) > 4000:
        return details[:4000] + "…"
    return details


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_hash(entry_id: int, ts: _dt.datetime, actor: str, action: str, target_type: str,
                 target_id: str, details_json: str, prev_hash: str) -> str:
    payload = canonical_json({
        "id": int(entry_id), "ts": ts.astimezone(_dt.timezone.utc).isoformat(timespec="microseconds"),
        "actor": actor, "action": action, "target_type": target_type, "target_id": target_id,
        "details": details_json, "prev": prev_hash})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class ChainVerification:
    ok: bool
    checked: int
    head_id: int | None
    head_hash: str
    problems: list[str] = field(default_factory=list)
    first_bad_id: int | None = None


def _anchor_mac(key: bytes, anchor_id: int, anchor_hash: str, ts: str, kid: str) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    k = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=ANCHOR_INFO).derive(key)
    msg = canonical_json({"id": int(anchor_id), "hash": anchor_hash, "ts": ts, "kid": kid}).encode()
    return hmac.new(k, msg, hashlib.sha256).hexdigest()


@dataclass
class AnchorVerification:
    ok: bool
    checked: int
    problems: list[str] = field(default_factory=list)
    last: tuple[int, str] | None = None      # newest anchor whose MAC and chain position verified


class AuditLog:
    def __init__(self, db: Database, *, anchor_key: Callable[[str | None], tuple[str, bytes]] | None = None,
                 anchor_file: str | os.PathLike | None = None):
        """``anchor_key(kid)`` returns ``(kid, key bytes)`` (``kid=None``: the active key)."""
        self.db = db
        self._anchor_key = anchor_key
        self.anchor_file = Path(anchor_file) if anchor_file else None

    def record(self, actor: str, action: str, target_type: str = "", target_id: Any = "",
               details: dict[str, Any] | None = None, *, session: Session | None = None) -> AuditEntry:
        """Append an entry. Pass ``session`` to make the entry part of the caller's transaction
        (atomic with the audited change)."""
        if session is not None:
            return self._append(session, actor, action, target_type, target_id, details)
        with self.db.session_scope() as s:
            return self._append(s, actor, action, target_type, target_id, details)

    def _append(self, s: Session, actor: str, action: str, target_type: str, target_id: Any,
                details: dict[str, Any] | None) -> AuditEntry:
        self.db.advisory_lock(s, lock_key("wcp:audit"))
        last = s.execute(select(AuditEntry.id, AuditEntry.entry_hash).order_by(AuditEntry.id.desc()).limit(1)).first()
        prev = last.entry_hash if last else GENESIS_HASH
        new_id = (last.id + 1) if last else 1
        ts = utcnow()
        dj = canonical_json(sanitize_details(details or {}))
        actor, action = str(actor or "system")[:200], str(action)[:100]
        target_type, target_id = str(target_type or "")[:100], str(target_id if target_id is not None else "")[:500]
        e = AuditEntry(id=new_id, ts=ts, actor=actor, action=action, target_type=target_type, target_id=target_id,
                       details_json=dj, prev_hash=prev,
                       entry_hash=compute_hash(new_id, ts, actor, action, target_type, target_id, dj, prev))
        s.add(e)
        s.flush()
        return e

    def head(self) -> tuple[int | None, str]:
        with self.db.session_scope(readonly=True) as s:
            last = s.execute(select(AuditEntry.id, AuditEntry.entry_hash).order_by(AuditEntry.id.desc()).limit(1)).first()
        return (last.id, last.entry_hash) if last else (None, GENESIS_HASH)

    def count(self) -> int:
        with self.db.session_scope(readonly=True) as s:
            return s.execute(select(func.count()).select_from(AuditEntry)).scalar_one()

    def verify_chain(self, *, expected_head: tuple[int, str] | None = None, batch: int = 10000,
                     since: tuple[int, str] | None = None) -> ChainVerification:
        """Recompute every hash and link. Detects edits, deletions, insertions and reordering;
        with ``expected_head`` also truncation. ``since=(id, hash)`` – a trusted earlier head, e.g. a
        verified anchor – checks that this entry is unchanged and then only verifies newer entries."""
        problems: list[str] = []
        prev = GENESIS_HASH
        expected_id = 1
        checked = 0
        first_bad = None
        last_id: int | None = None
        last_hash = GENESIS_HASH
        cursor = 0
        if since is not None and since[0]:
            sid, shash = int(since[0]), since[1]
            with self.db.session_scope(readonly=True) as s:
                row = s.execute(select(AuditEntry.entry_hash).where(AuditEntry.id == sid)).first()
            if row is None or row.entry_hash != shash:
                problems.append(f"trusted head {sid} is missing or its hash changed")
                first_bad = sid
            prev, expected_id, cursor, last_id, last_hash = shash, sid + 1, sid, sid, shash
        cols = (AuditEntry.id, AuditEntry.ts, AuditEntry.actor, AuditEntry.action, AuditEntry.target_type,
                AuditEntry.target_id, AuditEntry.details_json, AuditEntry.prev_hash, AuditEntry.entry_hash)
        omitted = 0
        while True:
            # plain column rows (no ORM identity map): ~2x faster on million-row logs
            with self.db.session_scope(readonly=True) as s:
                rows = s.execute(select(*cols).where(AuditEntry.id > cursor)
                                 .order_by(AuditEntry.id).limit(batch)).all()
            if not rows:
                break
            for e in rows:
                checked += 1
                bad = []
                if e.id != expected_id:
                    bad.append(f"gap before entry {e.id} (expected id {expected_id})")
                if e.prev_hash != prev:
                    bad.append(f"entry {e.id}: prev_hash does not match previous entry")
                calc = compute_hash(e.id, e.ts, e.actor, e.action, e.target_type, e.target_id, e.details_json,
                                    e.prev_hash)
                if calc != e.entry_hash:
                    bad.append(f"entry {e.id}: content hash mismatch (entry modified)")
                if bad:
                    room = MAX_PROBLEMS - len(problems)
                    problems.extend(bad[:max(0, room)])
                    omitted += max(0, len(bad) - max(0, room))
                    first_bad = first_bad if first_bad is not None else e.id
                prev = e.entry_hash
                expected_id = e.id + 1
                last_id, last_hash = e.id, e.entry_hash
                cursor = e.id
        if omitted:
            problems.append(f"... {omitted} further problems not listed")
        if expected_head is not None:
            hid, hhash = expected_head
            if last_id is None or last_id < hid:
                problems.append(f"log truncated: expected head id {hid}, found {last_id}")
            else:
                with self.db.session_scope(readonly=True) as s:
                    row = s.get(AuditEntry, hid)
                if row is None or row.entry_hash != hhash:
                    problems.append(f"expected head {hid} hash does not match")
        return ChainVerification(not problems, checked, last_id, last_hash, problems, first_bad)

    # ------------------------------------------------------------ anchors --
    def anchor(self, path: str | os.PathLike | None = None) -> dict[str, Any] | None:
        """Append the current head as a MAC-protected anchor line to ``path`` (default:
        :attr:`anchor_file`). Returns the anchor, or None for an empty log."""
        target = Path(path) if path else self.anchor_file
        if target is None or self._anchor_key is None:
            raise ValueError("anchoring needs an anchor file and a key (open the log through a Platform)")
        hid, hhash = self.head()
        if hid is None:
            return None
        kid, key = self._anchor_key(None)
        ts = utcnow().isoformat(timespec="seconds")
        rec = {"id": hid, "hash": hhash, "ts": ts, "kid": kid, "mac": _anchor_mac(key, hid, hhash, ts, kid)}
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return rec

    def read_anchors(self, path: str | os.PathLike | None = None) -> list[dict[str, Any]]:
        target = Path(path) if path else self.anchor_file
        if target is None or not target.is_file():
            return []
        out = []
        with target.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        out.append({"invalid": line[:200]})
        return out

    def verify_anchors(self, path: str | os.PathLike | None = None) -> AnchorVerification:
        """Check every anchor's MAC and that its (id, hash) is still in the chain. Catches a chain that
        was rewritten wholesale (all hashes recomputed) or truncated below an anchored head."""
        if self._anchor_key is None:
            raise ValueError("verifying anchors needs the master key ring")
        anchors = self.read_anchors(path)
        problems: list[str] = []
        last: tuple[int, str] | None = None
        prev_id = 0
        for i, a in enumerate(anchors, 1):
            try:
                aid, ahash, ts, kid, mac = int(a["id"]), str(a["hash"]), str(a["ts"]), str(a["kid"]), str(a["mac"])
            except (KeyError, TypeError, ValueError):
                problems.append(f"anchor line {i} is malformed")
                continue
            try:
                _, key = self._anchor_key(kid)
            except Exception:  # noqa: BLE001 - KeyError for a retired key
                problems.append(f"anchor line {i}: key {kid} is not in the key ring (retired?)")
                continue
            if not hmac.compare_digest(_anchor_mac(key, aid, ahash, ts, kid), mac):
                problems.append(f"anchor line {i}: MAC invalid (anchor file edited)")
                continue
            if aid < prev_id:
                problems.append(f"anchor line {i}: head id went backwards ({aid} < {prev_id})")
            prev_id = max(prev_id, aid)
            with self.db.session_scope(readonly=True) as s:
                row = s.execute(select(AuditEntry.entry_hash).where(AuditEntry.id == aid)).first()
            if row is None:
                problems.append(f"anchor line {i}: entry {aid} no longer exists (log truncated or replaced)")
            elif row.entry_hash != ahash:
                problems.append(f"anchor line {i}: entry {aid} hash differs (history rewritten)")
            else:
                last = (aid, ahash)
        return AnchorVerification(not problems, len(anchors), problems, last)

    def query(self, *, actor: str | None = None, action: str | None = None, target_type: str | None = None,
              target_id: str | None = None, since: _dt.datetime | None = None, until: _dt.datetime | None = None,
              limit: int = 200, offset: int = 0) -> list[AuditEntry]:
        q = select(AuditEntry)
        if actor:
            q = q.where(AuditEntry.actor == actor)
        if action:
            q = q.where(AuditEntry.action.like(action.replace("*", "%")) if "*" in action else AuditEntry.action == action)
        if target_type:
            q = q.where(AuditEntry.target_type == target_type)
        if target_id is not None:
            q = q.where(AuditEntry.target_id == str(target_id))
        if since:
            q = q.where(AuditEntry.ts >= since)
        if until:
            q = q.where(AuditEntry.ts < until)
        q = q.order_by(AuditEntry.id.desc()).limit(max(1, min(limit, 10000))).offset(max(0, offset))
        with self.db.session_scope(readonly=True) as s:
            return list(s.execute(q).scalars().all())

    def iter_all(self, batch: int = 2000) -> Iterable[AuditEntry]:
        cursor = 0
        while True:
            with self.db.session_scope(readonly=True) as s:
                rows = s.execute(select(AuditEntry).where(AuditEntry.id > cursor).order_by(AuditEntry.id)
                                 .limit(batch)).scalars().all()
            if not rows:
                return
            yield from rows
            cursor = rows[-1].id

    def export(self, path: str | Path, fmt: str = "jsonl") -> int:
        """Export the full chain (``jsonl`` keeps hashes so the export itself is verifiable, or ``csv``)."""
        p = Path(path)
        n = 0
        cols = ["id", "ts", "actor", "action", "target_type", "target_id", "details_json", "prev_hash", "entry_hash"]
        with p.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh) if fmt == "csv" else None
            if writer:
                writer.writerow(cols)
            for e in self.iter_all():
                row = {c: getattr(e, c) for c in cols}
                row["ts"] = e.ts.isoformat(timespec="microseconds")
                if writer:
                    writer.writerow([row[c] for c in cols])
                else:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                n += 1
        return n

    @staticmethod
    def verify_export(path: str | Path) -> ChainVerification:
        """Verify a JSONL export offline (no database needed)."""
        prev, expected, checked, problems, first_bad = GENESIS_HASH, 1, 0, [], None
        last_id, last_hash = None, GENESIS_HASH
        with Path(path).open(encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                r = json.loads(line)
                checked += 1
                ts = _dt.datetime.fromisoformat(r["ts"])
                calc = compute_hash(r["id"], ts, r["actor"], r["action"], r["target_type"], r["target_id"],
                                    r["details_json"], r["prev_hash"])
                if r["id"] != expected or r["prev_hash"] != prev or calc != r["entry_hash"]:
                    problems.append(f"entry {r['id']} fails verification")
                    first_bad = first_bad or r["id"]
                prev, expected, last_id, last_hash = r["entry_hash"], r["id"] + 1, r["id"], r["entry_hash"]
        return ChainVerification(not problems, checked, last_id, last_hash, problems, first_bad)
