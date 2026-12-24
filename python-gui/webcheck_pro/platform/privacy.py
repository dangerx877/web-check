"""Privacy & responsible data management (``platform.privacy``).

* **Retention**: ``privacy.retention_days = {data_type: days}`` (0 = keep forever). Domains register a
  purger per data type; the ``privacy.retention_purge`` job (scheduled daily) runs them::

      platform.privacy.register_retention_handler("crawl_pages", purge_old_pages)
      # purge_old_pages(platform, cutoff: datetime) -> int  (rows deleted)

* **Consent** records (subject / source / purpose, granted & revoked timestamps, evidence).
* The audit log is append-only and cannot be erased, so it never receives a data subject's identifier:
  entries reference consent/request ids and a keyed pseudonym (:meth:`PrivacyService.subject_ref`,
  HMAC-SHA256 under a key derived from the master key) that lets an auditor link entries about the same
  subject without storing who it is.
* **Data-subject requests** (erasure / correction / access) with a workflow table; domains register
  executors, e.g. ``register_erasure_handler("research_records", fn)`` where
  ``fn(session, request) -> int`` deletes everything matching ``request.subject`` /
  ``request.identifiers`` and returns the count.
* **Sensitive data detection/redaction** helpers (emails, phones, payment cards, national IDs, IBANs) –
  for *redaction* of logs/exports, never for collection.
* :class:`Provenance` + :class:`VerificationStatus` + :class:`ProvenanceMixin`: every stored fact carries
  where/when/how it was obtained and whether it is verified or unconfirmed.
"""

from __future__ import annotations

import bisect
import datetime as _dt
import enum
import hashlib
import hmac
import logging
import re
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Iterable

from sqlalchemy import Float, Index, String, Text, select
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, BigIntPK, JSONType, UTCDateTime, utcnow

if TYPE_CHECKING:  # pragma: no cover
    from .services import Platform

log = logging.getLogger(__name__)


# ============================================================ provenance ==
class VerificationStatus(str, enum.Enum):
    VERIFIED = "verified"          # confirmed by an authoritative source or a human reviewer
    UNCONFIRMED = "unconfirmed"    # single non-authoritative source / automatic extraction
    DISPUTED = "disputed"          # sources conflict
    RETRACTED = "retracted"        # source withdrew it / corrected by request


@dataclass
class Provenance:
    """Where a fact came from. ``reliability`` is a 0..1 source reliability score."""
    source: str                                 # connector/source name, e.g. "sec_edgar"
    url: str = ""
    retrieved_at: _dt.datetime = field(default_factory=utcnow)
    method: str = "api"                         # api | crawl | import | manual | derived | ai
    reliability: float = 0.5
    license: str = ""
    note: str = ""

    def __post_init__(self) -> None:
        if not 0.0 <= float(self.reliability) <= 1.0:
            raise ValueError("reliability must be within [0, 1]")

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["retrieved_at"] = self.retrieved_at.isoformat()
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Provenance":
        d = dict(d)
        ts = d.get("retrieved_at")
        if isinstance(ts, str):
            d["retrieved_at"] = _dt.datetime.fromisoformat(ts)
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


class ProvenanceMixin:
    """Columns for models storing facts: source attribution, timestamp, method, reliability, status."""
    source: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    source_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    retrieved_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    method: Mapped[str] = mapped_column(String(20), nullable=False, default="api")
    reliability: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    verification: Mapped[str] = mapped_column(String(16), nullable=False, default=VerificationStatus.UNCONFIRMED.value)

    def set_provenance(self, p: Provenance) -> None:
        self.source, self.source_url, self.retrieved_at = p.source, p.url, p.retrieved_at
        self.method, self.reliability = p.method, p.reliability

    @property
    def provenance(self) -> Provenance:
        return Provenance(self.source, self.source_url, self.retrieved_at, self.method, self.reliability)


# ================================================================ models ==
class ConsentRecord(Base):
    __tablename__ = "privacy_consents"
    __table_args__ = (Index("ix_privacy_consents_subject", "subject", "purpose"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    subject: Mapped[str] = mapped_column(String(320), nullable=False)          # person/org identifier
    source: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    purpose: Mapped[str] = mapped_column(String(200), nullable=False)
    granted_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    revoked_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    expires_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="")    # how consent was obtained
    recorded_by: Mapped[str] = mapped_column(String(200), nullable=False, default="system")


class RequestKind(str, enum.Enum):
    ERASURE = "erasure"
    CORRECTION = "correction"
    ACCESS = "access"


class RequestStatus(str, enum.Enum):
    OPEN = "open"
    COMPLETED = "completed"
    PARTIAL = "partial"            # some handlers failed
    REJECTED = "rejected"


class DataSubjectRequest(Base):
    __tablename__ = "privacy_requests"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    subject: Mapped[str] = mapped_column(String(320), nullable=False)
    identifiers: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)  # e.g. {"url": ..., "name": ...}
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")             # correction text etc.
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=RequestStatus.OPEN.value)
    result: Mapped[Any] = mapped_column(JSONType, nullable=True)
    requested_by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    handled_by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    completed_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)


MODELS = (ConsentRecord, DataSubjectRequest)


# ============================================================ redaction ==
@dataclass(frozen=True)
class SensitiveMatch:
    kind: str
    start: int
    end: int
    value: str


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    num = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(num) % 97 == 1


# All patterns use bounded quantifiers without nested repetition (ReDoS-safe on hostile input).
_PATTERNS: list[tuple[str, re.Pattern[str], Callable[[str], bool] | None]] = [
    ("email", re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}(?![\w-])"), None),
    ("credit_card", re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])"),
     lambda v: 13 <= len(re.sub(r"\D", "", v)) <= 19 and _luhn(re.sub(r"\D", "", v))),
    ("iban", re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Z0-9])"), _iban_ok),
    ("us_ssn", re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])"), None),
    ("uk_nino", re.compile(r"(?<![A-Z0-9])(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Z0-9])"), None),
    ("phone", re.compile(r"(?<![\w+])(?:\+\d{1,3}[ .-]?)?(?:\(\d{1,4}\)[ .-]?)?\d{2,4}(?:[ .-]?\d{2,4}){1,4}(?![\w])"),
     lambda v: 7 <= len(re.sub(r"\D", "", v)) <= 15 and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v.strip())
     and (v.strip().startswith(("+", "(")) or re.search(r"[ .-]", v.strip()) is not None)),
]
SENSITIVE_KINDS = tuple(k for k, _, _ in _PATTERNS)
MAX_SCAN_CHARS = 5_000_000


def detect_sensitive(text: str, kinds: Iterable[str] | None = None) -> list[SensitiveMatch]:
    """Find sensitive values (earlier kinds in :data:`SENSITIVE_KINDS` win on overlap)."""
    text = text[:MAX_SCAN_CHARS]
    wanted = set(kinds) if kinds else set(SENSITIVE_KINDS)
    # accepted spans never overlap, so sorted starts/ends answer "overlaps anything?" in O(log n)
    # (a linear scan per match made large inputs quadratic)
    starts: list[int] = []
    ends: list[int] = []
    out: list[SensitiveMatch] = []
    for kind, rx, check in _PATTERNS:
        if kind not in wanted:
            continue
        new: list[tuple[int, int]] = []        # finditer matches never overlap each other
        for m in rx.finditer(text):
            v = m.group()
            if check and not check(v):
                continue
            ms, me = m.start(), m.end()
            i = bisect.bisect_left(starts, me)          # earlier kinds' spans starting before our end
            if i and ends[i - 1] > ms:                  # the closest one still reaches into ours
                continue
            new.append((ms, me))
            out.append(SensitiveMatch(kind, ms, me, v))
        if new:
            merged = sorted(list(zip(starts, ends)) + new)
            starts = [a for a, _ in merged]
            ends = [b for _, b in merged]
    return sorted(out, key=lambda x: x.start)


def redact(text: str, kinds: Iterable[str] | None = None, replacement: str = "[REDACTED:{kind}]") -> str:
    """Replace sensitive values, e.g. ``redact("mail a@b.co") == "mail [REDACTED:email]"``."""
    if not text:
        return text
    matches = detect_sensitive(text, kinds)
    if not matches:
        return text
    parts, pos = [], 0
    for m in matches:
        parts.append(text[pos:m.start])
        parts.append(replacement.format(kind=m.kind))
        pos = m.end
    parts.append(text[pos:])
    return "".join(parts)


# ============================================================== service ==
RetentionHandler = Callable[["Platform", _dt.datetime], int]
RequestHandler = Callable[[Any, DataSubjectRequest], Any]


class PrivacyService:
    def __init__(self, platform: "Platform"):
        self.platform = platform
        self._ref_key: bytes | None = None
        self._retention: dict[str, tuple[RetentionHandler, str]] = {}
        self._erasure: dict[str, RequestHandler] = {}
        self._correction: dict[str, RequestHandler] = {}
        self._access: dict[str, RequestHandler] = {}

    def subject_ref(self, subject: str) -> str:
        """Stable keyed pseudonym of a data subject for the immutable audit log (no plain identifier,
        not reversible by hashing guesses without the master key)."""
        if self._ref_key is None:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            ring = self.platform.keys.ring
            first = next(iter(ring.keys), ring.active)     # key ring keeps insertion (= age) order
            # derive from the oldest retained key so the pseudonym survives rotation (until it is retired)
            self._ref_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                                 info=b"wcp-privacy-subject-ref").derive(ring.keys[first])
        norm = " ".join(subject.split()).casefold()
        return "subj:" + hmac.new(self._ref_key, norm.encode("utf-8"), hashlib.sha256).hexdigest()[:24]

    # ---------------------------------------------------------- retention --
    def register_retention_handler(self, data_type: str, fn: RetentionHandler, description: str = "") -> None:
        self._retention[data_type] = (fn, description)

    def retention_types(self) -> dict[str, dict[str, Any]]:
        days = self.platform.config.privacy.retention_days
        return {k: {"days": int(days.get(k, 0)), "description": d} for k, (_, d) in sorted(self._retention.items())}

    def purge_expired(self, data_types: Iterable[str] | None = None, *, now: _dt.datetime | None = None,
                      actor: str = "system") -> dict[str, int]:
        """Run retention purgers whose retention period is configured (> 0 days)."""
        now = now or utcnow()
        days_cfg = self.platform.config.privacy.retention_days
        wanted = set(data_types) if data_types else None
        results: dict[str, int] = {}
        for dt_name, (fn, _) in sorted(self._retention.items()):
            if wanted is not None and dt_name not in wanted:
                continue
            days = int(days_cfg.get(dt_name, 0) or 0)
            if days <= 0:
                continue
            try:
                results[dt_name] = int(fn(self.platform, now - _dt.timedelta(days=days)) or 0)
            except Exception as e:  # noqa: BLE001
                log.exception("retention purge for %s failed", dt_name)
                results[dt_name] = -1
                self.platform.audit.record(actor, "privacy.purge_error", "data_type", dt_name, {"error": str(e)})
        self.platform.audit.record(actor, "privacy.purge", "retention", "", {"deleted": results})
        return results

    # ------------------------------------------------------------ consent --
    def record_consent(self, subject: str, purpose: str, *, source: str = "", evidence: str = "",
                       expires_at: _dt.datetime | None = None, actor: str = "system") -> int:
        with self.platform.db.session_scope() as s:
            c = ConsentRecord(subject=subject.strip(), purpose=purpose, source=source, evidence=evidence,
                              expires_at=expires_at, recorded_by=actor)
            s.add(c)
            s.flush()
            cid = c.id
        self.platform.audit.record(actor, "consent.grant", "consent", str(cid),
                                   {"subject_ref": self.subject_ref(subject), "purpose": purpose, "source": source})
        return cid

    def revoke_consent(self, subject: str, purpose: str | None = None, *, source: str | None = None,
                       actor: str = "system") -> int:
        now = utcnow()
        with self.platform.db.session_scope() as s:
            q = select(ConsentRecord).where(ConsentRecord.subject == subject.strip(), ConsentRecord.revoked_at.is_(None))
            if purpose:
                q = q.where(ConsentRecord.purpose == purpose)
            if source is not None:
                q = q.where(ConsentRecord.source == source)
            rows = list(s.execute(q).scalars())
            for c in rows:
                c.revoked_at = now
            ids = [c.id for c in rows]
        if rows:
            self.platform.audit.record(actor, "consent.revoke", "consent", ",".join(map(str, ids[:50])),
                                       {"subject_ref": self.subject_ref(subject), "purpose": purpose,
                                        "count": len(rows)})
        return len(rows)

    def has_consent(self, subject: str, purpose: str, *, source: str | None = None,
                    at: _dt.datetime | None = None) -> bool:
        at = at or utcnow()
        with self.platform.db.session_scope(readonly=True) as s:
            q = select(ConsentRecord).where(ConsentRecord.subject == subject.strip(), ConsentRecord.purpose == purpose,
                                            ConsentRecord.granted_at <= at)
            if source is not None:
                q = q.where(ConsentRecord.source == source)
            for c in s.execute(q).scalars():
                if (c.revoked_at is None or c.revoked_at > at) and (c.expires_at is None or c.expires_at > at):
                    return True
        return False

    def list_consents(self, subject: str | None = None) -> list[ConsentRecord]:
        with self.platform.db.session_scope(readonly=True) as s:
            q = select(ConsentRecord).order_by(ConsentRecord.id.desc())
            if subject:
                q = q.where(ConsentRecord.subject == subject.strip())
            return list(s.execute(q).scalars())

    # ----------------------------------------------------------- requests --
    def register_erasure_handler(self, data_type: str, fn: RequestHandler) -> None:
        """``fn(session, request) -> int`` deletes matching data, returns the count."""
        self._erasure[data_type] = fn

    def register_correction_handler(self, data_type: str, fn: RequestHandler) -> None:
        """``fn(session, request) -> int`` applies ``request.details``/``identifiers`` corrections."""
        self._correction[data_type] = fn

    def register_access_handler(self, data_type: str, fn: RequestHandler) -> None:
        """``fn(session, request) -> list[dict]`` returns the data held about the subject."""
        self._access[data_type] = fn

    def submit_request(self, kind: str | RequestKind, subject: str, *, identifiers: dict | None = None,
                       details: str = "", requested_by: str = "") -> int:
        kind = RequestKind(kind).value
        if not subject.strip():
            raise ValueError("subject is required")
        with self.platform.db.session_scope() as s:
            r = DataSubjectRequest(kind=kind, subject=subject.strip(), identifiers=identifiers or {}, details=details,
                                   requested_by=requested_by)
            s.add(r)
            s.flush()
            rid = r.id
        self.platform.audit.record(requested_by or "system", "privacy.request_submit", "privacy_request", str(rid),
                                   {"kind": kind, "subject_ref": self.subject_ref(subject)})
        return rid

    def get_request(self, request_id: int) -> DataSubjectRequest | None:
        with self.platform.db.session_scope(readonly=True) as s:
            return s.get(DataSubjectRequest, request_id)

    def list_requests(self, status: str | None = None) -> list[DataSubjectRequest]:
        with self.platform.db.session_scope(readonly=True) as s:
            q = select(DataSubjectRequest).order_by(DataSubjectRequest.id.desc())
            if status:
                q = q.where(DataSubjectRequest.status == status)
            return list(s.execute(q).scalars())

    def execute_request(self, request_id: int, *, actor: str = "system") -> DataSubjectRequest:
        """Run every registered handler for the request's kind (each in its own transaction) and
        record per-data-type results. A ``partial`` request (some handler failed) can be executed
        again; erasure handlers must therefore be idempotent (deleting nothing the second time)."""
        req = self.get_request(request_id)
        if req is None:
            raise KeyError(request_id)
        if req.status not in (RequestStatus.OPEN.value, RequestStatus.PARTIAL.value):
            raise ValueError(f"request {request_id} is already {req.status}")
        handlers = {"erasure": self._erasure, "correction": self._correction, "access": self._access}[req.kind]
        results: dict[str, Any] = {}
        ok = True
        if req.kind != "access" and not handlers:
            # nothing could act on the request: do not report an erasure/correction as completed
            ok = False
            results["_warning"] = {"error": f"no {req.kind} handlers are registered (plugins not loaded?)"}
        for dt_name, fn in sorted(handlers.items()):
            try:
                with self.platform.db.session_scope() as s:
                    res = fn(s, req)
                results[dt_name] = res if req.kind == "access" else {"affected": int(res or 0)}
            except Exception as e:  # noqa: BLE001
                ok = False
                log.exception("privacy %s handler %s failed", req.kind, dt_name)
                results[dt_name] = {"error": f"{type(e).__name__}: {e}"}
        if req.kind == "erasure":
            try:  # erase consent records of the subject last
                with self.platform.db.session_scope() as s:
                    n = s.query(ConsentRecord).filter(ConsentRecord.subject == req.subject).delete()
                results["privacy_consents"] = {"affected": n}
            except Exception as e:  # noqa: BLE001
                ok = False
                results["privacy_consents"] = {"error": str(e)}
        status = RequestStatus.COMPLETED.value if ok else RequestStatus.PARTIAL.value
        with self.platform.db.session_scope() as s:
            r = s.get(DataSubjectRequest, request_id)
            r.status, r.result, r.handled_by, r.completed_at = status, results, actor, utcnow()
        summary = {k: (v if req.kind != "access" else {"records": len(v) if isinstance(v, list) else 0})
                   for k, v in results.items()}
        if req.status == RequestStatus.PARTIAL.value:
            summary["_rerun"] = {"previous_status": req.status}
        self.platform.audit.record(actor, f"privacy.request_{req.kind}", "privacy_request", str(request_id),
                                   {"status": status, "results": summary})
        return self.get_request(request_id)  # type: ignore[return-value]

    def reject_request(self, request_id: int, reason: str, *, actor: str = "system") -> None:
        with self.platform.db.session_scope() as s:
            r = s.get(DataSubjectRequest, request_id)
            if r is None:
                raise KeyError(request_id)
            r.status, r.result, r.handled_by, r.completed_at = RequestStatus.REJECTED.value, {"reason": reason}, actor, utcnow()
        self.platform.audit.record(actor, "privacy.request_reject", "privacy_request", str(request_id), {"reason": reason})
