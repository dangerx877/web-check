"""``AnalysisService`` – search, entity resolution, conflicts, reliability, history, saved searches.

All state-changing methods take ``actor`` and are audit-logged in the same transaction.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import re
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from rapidfuzz import fuzz
from sqlalchemy import and_, delete, func, or_, select, text
from sqlalchemy.orm import Session

from webcheck_pro.platform.db import utcnow
from webcheck_pro.platform.search import And, Document, Fuzzy, MatchAll, Node, Not, Or, Phrase, Term

from . import geo
from .evaluate import EvalDoc, Evaluator
from .models import (AnalysisAlias, AnalysisCandidate, AnalysisCluster, AnalysisClusterMember, AnalysisConflict,
                     AnalysisFieldValue, AnalysisMergeEvent, AnalysisRecord, AnalysisSavedSearch,
                     AnalysisSearchHistory, AnalysisSourceReliability, AnalysisVocab)
from .query import (ParsedQuery, Proximity, QueryError, SortKey, conjunctive_text_leaves, contains_post, flatten,
                    parse, parse_sort, to_platform_ast, validate, walk)
from .records import (DECISIVE_IDENTIFIERS, IDENTIFIER_FIELDS, NAME_FIELDS, NON_CONFLICT_FIELDS, WEBSITE_FIELDS,
                      FieldValue, Record, RecordProvider, field_severity, host_of, normalize_value, to_jsonable)
from .resolution import (REVIEW_THRESHOLD, ERRecord, find_candidates, guard_transitive_links, normalize_postcode,
                         score_pair)
from .scoring import (AGREEMENT_HALF_LIFE_DAYS, DEFAULT_GRADES, Assertion, admiralty_base,
                      combine_record_confidence, effective_reliability, recency_weight, value_confidence)
from .text import fold, metaphone, normalize_org_name, normalize_text, soundex, spelling_variants, tokens

log = logging.getLogger(__name__)

RECORD_NS = "records."
MAX_WINDOW = 2000
WEIGHTS = {"relevance": 0.6, "similarity": 0.2, "confidence": 0.2}
MAX_EXPANSIONS = 24
PERSONAL_TYPES = {"role", "person", "people", "author"}
SPECIAL_FILTERS = {"country", "state", "city", "near", "bbox", "verified", "confidence", "sort"}


class AnalysisError(ValueError):
    pass


class PolicyError(AnalysisError):
    """Raised when an action would violate the people-data policy."""


class NotFound(AnalysisError):
    pass


def _ek(rec: AnalysisRecord) -> str:
    return f"c:{rec.cluster_id}" if rec.cluster_id else f"r:{rec.id}"


def _iso(d: _dt.datetime | None) -> str | None:
    return d.isoformat() if d else None


@dataclass
class _Group:
    norm: str
    value: Any
    rows: list[AnalysisFieldValue]


class AnalysisService:
    def __init__(self, platform: Any):
        self.platform = platform
        self.db = platform.db
        self._providers: dict[str, RecordProvider] = {}
        self._namespaces: dict[str, str] = {}
        self._alias_cache: tuple[float, dict[str, set[str]]] | None = None
        self._rel_cache: tuple[float, dict[str, float]] | None = None
        self._lock = threading.Lock()

    # ================================================================ plumbing
    def register_provider(self, provider: RecordProvider) -> None:
        self._providers[provider.name] = provider

    def providers(self) -> list[str]:
        return sorted(self._providers)

    def register_namespace(self, record_type: str, namespace: str) -> None:
        """Map a record type name used in searches to an existing full-text namespace (e.g. the
        crawler's pages). Record types ingested here are searchable as ``records.<type>``."""
        self._namespaces[record_type] = namespace

    def _audit(self, s: Session, actor: str, action: str, ttype: str, tid: Any, details: dict | None = None) -> None:
        self.platform.audit.record(actor, action, ttype, str(tid), details or {}, session=s)

    # ============================================================ reliability
    def _reliabilities(self, s: Session | None = None, *, fresh: bool = False) -> dict[str, float]:
        now = time.monotonic()
        if not fresh and self._rel_cache and now - self._rel_cache[0] < 10:
            return self._rel_cache[1]
        def load(sess: Session) -> dict[str, float]:
            return {r.source: r.effective for r in sess.execute(select(AnalysisSourceReliability)).scalars()}
        if s is not None:
            m = load(s)
        else:
            with self.db.session_scope(readonly=True) as sess:
                m = load(sess)
        self._rel_cache = (now, m)
        return m

    def source_reliability(self, source: str, s: Session | None = None) -> float:
        m = self._reliabilities(s)
        if source in m:
            return m[source]
        g, c = DEFAULT_GRADES.get(source, ("F", 6))
        return admiralty_base(g, c)

    def get_reliability(self, source: str) -> dict[str, Any]:
        with self.db.session_scope(readonly=True) as s:
            row = s.get(AnalysisSourceReliability, source)
            return self._rel_dict(source, row)

    def _rel_dict(self, source: str, row: AnalysisSourceReliability | None) -> dict[str, Any]:
        if row is None:
            g, c = DEFAULT_GRADES.get(source, ("F", 6))
            base = admiralty_base(g, c)
            return {"source": source, "grade": g, "credibility": c, "base": base, "override": None, "agree": 0.0,
                    "disagree": 0.0, "effective": base, "configured": False, "note": "", "updated_at": None}
        base = row.base if row.base is not None else admiralty_base(row.grade, row.credibility)
        return {"source": source, "grade": row.grade, "credibility": row.credibility, "base": base,
                "override": row.base, "agree": round(row.agree, 4), "disagree": round(row.disagree, 4),
                "effective": row.effective, "configured": True, "note": row.note, "updated_at": _iso(row.updated_at)}

    def list_reliability(self) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            rows = {r.source: r for r in s.execute(select(AnalysisSourceReliability)).scalars()}
            used = {x for (x,) in s.execute(select(AnalysisFieldValue.source).distinct()) if x}
        names = sorted(set(rows) | used | set(DEFAULT_GRADES))
        return [self._rel_dict(n, rows.get(n)) for n in names]

    def set_reliability(self, source: str, *, grade: str | None = None, credibility: int | None = None,
                        base: float | None = None, note: str | None = None, actor: str = "system") -> dict[str, Any]:
        if not source or len(source) > 100:
            raise AnalysisError("source name required (max 100 characters)")
        if base is not None and not 0.0 <= float(base) <= 1.0:
            raise AnalysisError("base reliability must be within [0, 1]")
        with self.db.session_scope() as s:
            row = s.get(AnalysisSourceReliability, source)
            if row is None:
                g, c = DEFAULT_GRADES.get(source, ("F", 6))
                row = AnalysisSourceReliability(source=source, grade=g, credibility=c, agree=0.0, disagree=0.0)
                s.add(row)
            if grade is not None:
                row.grade = grade.upper()
            if credibility is not None:
                row.credibility = int(credibility)
            admiralty_base(row.grade, row.credibility)            # validates
            if base is not None:
                row.base = float(base)
            if note is not None:
                row.note = note
            b = row.base if row.base is not None else admiralty_base(row.grade, row.credibility)
            row.effective = effective_reliability(b, row.agree or 0.0, row.disagree or 0.0)
            row.updated_by, row.updated_at = actor, utcnow()
            self._audit(s, actor, "analysis.reliability.set", "source", source,
                        {"grade": row.grade, "credibility": row.credibility, "base": row.base})
            out = self._rel_dict(source, row)
        self._rel_cache = None
        return out

    def update_reliability(self, *, actor: str = "system", now: _dt.datetime | None = None) -> dict[str, Any]:
        """Recompute recency-weighted agreement/disagreement of every source against the weighted
        majority value of each resolved entity field, then the effective reliability."""
        now = now or utcnow()
        agree: dict[str, float] = defaultdict(float)
        disagree: dict[str, float] = defaultdict(float)
        with self.db.session_scope(readonly=True) as s:
            q = (select(AnalysisFieldValue, AnalysisRecord.cluster_id, AnalysisRecord.id)
                 .join(AnalysisRecord, AnalysisRecord.id == AnalysisFieldValue.record_id)
                 .where(AnalysisFieldValue.valid_to.is_(None)))
            groups: dict[tuple[str, str], dict[str, list[AnalysisFieldValue]]] = defaultdict(lambda: defaultdict(list))
            for fv, cid, rid in s.execute(q):
                if fv.field in NON_CONFLICT_FIELDS:
                    continue
                ek = f"c:{cid}" if cid else f"r:{rid}"
                groups[(ek, fv.field)][fv.value_norm].append(fv)
        for (_ek_, _f), by_norm in groups.items():
            sources = {r.source for rows in by_norm.values() for r in rows}
            if len(sources) < 2 or len(by_norm) < 1:
                continue
            weight = {n: sum(self.source_reliability(r.source) for r in rows) for n, rows in by_norm.items()}
            majority = max(weight, key=lambda n: (weight[n], n))
            for n, rows in by_norm.items():
                for r in rows:
                    w = recency_weight(r.observed_at, now, AGREEMENT_HALF_LIFE_DAYS, floor=0.0)
                    (agree if n == majority else disagree)[r.source] += w
        updated = 0
        with self.db.session_scope() as s:
            for src in set(agree) | set(disagree):
                row = s.get(AnalysisSourceReliability, src)
                if row is None:
                    g, c = DEFAULT_GRADES.get(src, ("F", 6))
                    row = AnalysisSourceReliability(source=src, grade=g, credibility=c)
                    s.add(row)
                row.agree, row.disagree = round(agree[src], 4), round(disagree[src], 4)
                b = row.base if row.base is not None else admiralty_base(row.grade, row.credibility)
                row.effective = effective_reliability(b, row.agree, row.disagree)
                row.observed_at = now
                updated += 1
            self._audit(s, actor, "analysis.reliability.update", "source", "*", {"sources": updated})
        self._rel_cache = None
        return {"sources": updated}

    # ================================================================ ingest
    def ingest(self, records: Iterable[Record], *, actor: str = "system", replace: bool = True,
               index: bool = True) -> dict[str, int]:
        """Upsert records and their field values (history-preserving). Returns counts."""
        stats = {"records": 0, "created": 0, "values_added": 0, "values_closed": 0}
        batch: list[Record] = []
        for r in records:
            batch.append(r)
            if len(batch) >= 200:
                self._ingest_batch(batch, actor, replace, index, stats)
                batch = []
        if batch:
            self._ingest_batch(batch, actor, replace, index, stats)
        return stats

    def _ingest_batch(self, batch: list[Record], actor: str, replace: bool, index: bool, stats: dict) -> None:
        touched: list[int] = []
        vocab: dict[str, int] = defaultdict(int)
        with self.db.session_scope() as s:
            for r in batch:
                rec = s.execute(select(AnalysisRecord).where(AnalysisRecord.record_type == r.record_type,
                                                             AnalysisRecord.record_key == r.key)).scalar_one_or_none()
                now = r.observed_at or utcnow()
                if rec is None:
                    rec = AnalysisRecord(record_type=r.record_type, record_key=r.key, first_seen=now,
                                         payload={}, identifiers={}, sources=[])
                    s.add(rec)
                    stats["created"] += 1
                rec.title = (r.title or rec.title or "")[:500]
                rec.source = r.source or rec.source
                rec.source_url = r.source_url or rec.source_url
                rec.personal_data = bool(r.personal_data or rec.personal_data)
                rec.text = (r.text or rec.text or "")[:200_000]
                rec.last_seen = now
                s.flush()
                added, closed = self._apply_values(s, rec, r, replace, now)
                stats["values_added"] += added
                stats["values_closed"] += closed
                stats["records"] += 1
                touched.append(rec.id)
                for t in _vocab_tokens(rec.title)[:100]:
                    vocab[t] += 1
            s.flush()
            self._refresh(s, touched, index=index)
            self._bump_vocab(s, vocab)
            self._audit(s, actor, "analysis.ingest", "records", ",".join(map(str, touched[:20])),
                        {"count": len(touched)})

    def _apply_values(self, s: Session, rec: AnalysisRecord, r: Record, replace: bool,
                      now: _dt.datetime) -> tuple[int, int]:
        open_rows = s.execute(select(AnalysisFieldValue).where(AnalysisFieldValue.record_id == rec.id,
                                                               AnalysisFieldValue.valid_to.is_(None))).scalars().all()
        existing: dict[tuple[str, str], list[AnalysisFieldValue]] = defaultdict(list)
        for row in open_rows:
            existing[(row.field, row.source)].append(row)
        incoming: dict[tuple[str, str], dict[str, FieldValue]] = defaultdict(dict)
        for fname, vals in r.field_values().items():
            for fv in vals:
                incoming[(fname, fv.source)][normalize_value(fname, fv.value)] = fv
        added = closed = 0
        for key, by_norm in incoming.items():
            rows = existing.get(key, [])
            for row in rows:
                fv = by_norm.get(row.value_norm)
                if fv is not None:
                    row.observed_at = max(row.observed_at, fv.observed_at)
                    row.verification = fv.verification
                    row.reliability = fv.reliability
                    row.source_url = fv.url or row.source_url
                else:
                    row.valid_to = max(row.valid_from, min(fv2.valid_from or fv2.observed_at for fv2 in by_norm.values()))
                    row.closed_at = now
                    closed += 1
            have = {row.value_norm for row in rows}
            for norm, fv in by_norm.items():
                if norm in have:
                    continue
                s.add(AnalysisFieldValue(record_id=rec.id, field=key[0], value=to_jsonable(fv.value),
                                         value_norm=norm[:1000], source=fv.source[:100], source_url=fv.url,
                                         method=fv.method[:20], verification=fv.verification,
                                         reliability=fv.reliability, note=fv.note, first_observed_at=fv.observed_at,
                                         observed_at=fv.observed_at, valid_from=fv.valid_from or fv.observed_at,
                                         created_at=utcnow()))
                added += 1
        if replace:
            in_sources = {k[1] for k in incoming} | ({r.source} if r.source else set())
            for key, rows in existing.items():
                if key in incoming or key[1] not in in_sources:
                    continue
                for row in rows:
                    row.valid_to, row.closed_at = max(row.valid_from, now), now
                    closed += 1
        return added, closed

    def _bump_vocab(self, s: Session, vocab: Mapping[str, int]) -> None:
        if not vocab:
            return
        rows = [{"term": t[:100], "mp": metaphone(t)[:16], "sx": soundex(t)[:4], "pf": fold(t)[:2], "n": n}
                for t, n in vocab.items()]
        s.execute(text("INSERT INTO analysis_vocab (term, metaphone, soundex, prefix, freq) "
                       "VALUES (:term, :mp, :sx, :pf, :n) ON CONFLICT (term) DO UPDATE SET "
                       "freq = analysis_vocab.freq + excluded.freq"), rows)

    def build_vocabulary(self, namespaces: Sequence[str] | None = None, *, body_chars: int = 20000,
                         progress: Any = None) -> dict[str, int]:
        """(Re)build the fuzzy-expansion vocabulary from the full-text index (titles, fields, body)."""
        counts: dict[str, int] = defaultdict(int)
        with self.db.connect(readonly=True) as conn:
            sql = "SELECT title, fields_text, body FROM search_documents"
            params: dict[str, Any] = {}
            if namespaces:
                sql += " WHERE namespace IN (" + ",".join(f":n{i}" for i in range(len(namespaces))) + ")"
                params = {f"n{i}": n for i, n in enumerate(namespaces)}
            for title, ftext, body in conn.execute(text(sql), params):
                for t in _vocab_tokens(" ".join([title or "", ftext or "", (body or "")[:body_chars]])):
                    if len(t) >= 3:
                        counts[t] += 1
        with self.db.session_scope() as s:
            s.execute(delete(AnalysisVocab))
            items = list(counts.items())
            for i in range(0, len(items), 1000):
                self._bump_vocab(s, dict(items[i:i + 1000]))
        return {"terms": len(counts)}

    # ------------------------------------------------------------- refresh --
    def _value_groups(self, rows: Iterable[AnalysisFieldValue]) -> dict[str, dict[str, _Group]]:
        out: dict[str, dict[str, _Group]] = defaultdict(dict)
        for row in rows:
            g = out[row.field].get(row.value_norm)
            if g is None:
                out[row.field][row.value_norm] = g = _Group(row.value_norm, row.value, [])
            g.rows.append(row)
        return out

    def _field_confidences(self, s: Session, groups: Mapping[str, Mapping[str, _Group]],
                           conflicts: Mapping[str, AnalysisConflict], now: _dt.datetime | None = None
                           ) -> dict[str, list[tuple[_Group, Any]]]:
        """field -> [(group, Confidence)] sorted best first."""
        out: dict[str, list[tuple[_Group, Any]]] = {}
        for fname, by_norm in groups.items():
            conf_row = conflicts.get(fname)
            res_action = (conf_row.resolution or {}).get("action") if conf_row is not None else None
            picked = (conf_row.resolution or {}).get("value_norm") if conf_row is not None else None
            scored = []
            for norm, g in by_norm.items():
                assertions = [Assertion(r.source, r.reliability if r.reliability is not None
                                        else self.source_reliability(r.source, s), r.observed_at, r.verification)
                              for r in g.rows]
                competing: list[Assertion] = []
                resolution = ""
                if conf_row is not None and conf_row.status == "open":
                    competing = [Assertion(r.source, r.reliability if r.reliability is not None
                                           else self.source_reliability(r.source, s), r.observed_at, r.verification)
                                 for n2, g2 in by_norm.items() if n2 != norm for r in g2.rows]
                elif conf_row is not None and conf_row.status == "resolved":
                    if res_action == "pick":
                        resolution = "picked" if picked == norm else "rejected"
                    elif res_action == "all_valid":
                        resolution = "all_valid"
                scored.append((g, value_confidence(assertions, competing, resolution=resolution, now=now)))
            scored.sort(key=lambda x: (-x[1].value, x[0].norm))
            out[fname] = scored
        return out

    def _entity_conflicts(self, s: Session, entity_key: str) -> dict[str, AnalysisConflict]:
        rows = s.execute(select(AnalysisConflict).where(AnalysisConflict.entity_key == entity_key,
                                                        AnalysisConflict.status.in_(("open", "resolved")))
                         .order_by(AnalysisConflict.id)).scalars().all()
        return {r.field: r for r in rows}

    def _refresh(self, s: Session, record_ids: Sequence[int], *, index: bool = True) -> None:
        if not record_ids:
            return
        recs = s.execute(select(AnalysisRecord).where(AnalysisRecord.id.in_(list(record_ids)))).scalars().all()
        rows = s.execute(select(AnalysisFieldValue).where(AnalysisFieldValue.record_id.in_(list(record_ids)),
                                                          AnalysisFieldValue.valid_to.is_(None))).scalars().all()
        by_rec: dict[int, list[AnalysisFieldValue]] = defaultdict(list)
        for r in rows:
            by_rec[r.record_id].append(r)
        docs: list[Document] = []
        for rec in recs:
            groups = self._value_groups(by_rec.get(rec.id, []))
            confs = self._field_confidences(s, groups, self._entity_conflicts(s, _ek(rec)))
            payload: dict[str, Any] = {}
            best_conf: list[float] = []
            verified = False
            for fname, scored in confs.items():
                g, c = scored[0]
                payload[fname] = g.value if len(scored) == 1 else [x[0].value for x in scored] \
                    if all(x[0].rows[0].source == g.rows[0].source for x in scored) else g.value
                best_conf.append(c.value)
                if (fname in NAME_FIELDS or fname in DECISIVE_IDENTIFIERS) and \
                        any(r.verification == "verified" for r in g.rows):
                    verified = True
            rec.payload = to_jsonable(payload)
            rec.identifiers = {f: scored[0][0].norm for f, scored in confs.items() if f in IDENTIFIER_FIELDS}
            name = next((str(payload[f]) for f in ("name", "legal_name", "company_name") if payload.get(f)), rec.title)
            if not rec.title:
                rec.title = str(name)[:500]
            rec.name_norm = normalize_org_name(name).name[:500] if name else ""
            rec.country = geo.record_country(payload) or ""
            rec.subdivision = geo.record_subdivision(payload) or ""
            rec.city = (geo.record_city(payload) or "")[:200]
            pc = next((payload[f] for f in ("postcode", "postal_code", "zip") if payload.get(f)), "")
            if not pc and isinstance(payload.get("address"), Mapping):
                pc = payload["address"].get("postal_code") or payload["address"].get("postcode") or ""
            rec.postcode = normalize_postcode(str(pc))
            web = next((payload[f] for f in WEBSITE_FIELDS if payload.get(f)), "")
            if isinstance(web, list):
                web = web[0] if web else ""
            rec.domain = host_of(str(web))[:255]
            pt = geo.record_point(payload)
            rec.lat, rec.lon = (pt if pt else (None, None))
            rec.confidence = combine_record_confidence(best_conf)
            rec.verified = verified
            rec.sources = sorted({r.source for r in by_rec.get(rec.id, []) if r.source} | ({rec.source} - {""}))
            if index:
                docs.append(self._doc(rec))
        if docs:
            self.platform.search.index_many(docs, session=s)

    def _doc(self, rec: AnalysisRecord) -> Document:
        fields: dict[str, Any] = {}
        for k, v in (rec.payload or {}).items():
            if isinstance(v, (str, int, float, bool)) or (isinstance(v, list) and all(
                    isinstance(x, (str, int, float)) for x in v)):
                fields[k] = v
            elif isinstance(v, Mapping):
                for k2, v2 in v.items():
                    if isinstance(v2, (str, int, float)):
                        fields.setdefault(f"{k}_{k2}", v2)
        fields.update({"record_type": rec.record_type, "record_key": rec.record_key, "source": rec.sources,
                       "verified": rec.verified, "confidence": rec.confidence,
                       "personal_data": rec.personal_data, "analysis_record_id": rec.id})
        if rec.country:
            fields["country"] = rec.country
        if rec.subdivision:
            fields["state"] = rec.subdivision
        if rec.lat is not None:
            fields["lat"], fields["lon"] = rec.lat, rec.lon
        body = " ".join([rec.text or "", json.dumps(rec.payload, ensure_ascii=False, default=str)[:50000]])
        return Document(RECORD_NS + rec.record_type, str(rec.id), rec.title, body, fields)

    # ================================================================ records
    def get_record(self, record_id: int) -> dict[str, Any]:
        with self.db.session_scope(readonly=True) as s:
            rec = s.get(AnalysisRecord, record_id)
            if rec is None:
                raise NotFound(f"record {record_id} not found")
            return self._record_view(s, rec)

    def find_record(self, record_type: str, key: str) -> dict[str, Any] | None:
        with self.db.session_scope(readonly=True) as s:
            rec = s.execute(select(AnalysisRecord).where(AnalysisRecord.record_type == record_type,
                                                         AnalysisRecord.record_key == key)).scalar_one_or_none()
            return self._record_view(s, rec) if rec else None

    def _record_view(self, s: Session, rec: AnalysisRecord, *, facts: bool = True) -> dict[str, Any]:
        d = {"id": rec.id, "record_type": rec.record_type, "key": rec.record_key, "title": rec.title,
             "source": rec.source, "sources": rec.sources, "personal_data": rec.personal_data,
             "cluster_id": rec.cluster_id, "entity": _ek(rec), "confidence": rec.confidence, "verified": rec.verified,
             "country": rec.country, "state": rec.subdivision, "lat": rec.lat, "lon": rec.lon,
             "identifiers": rec.identifiers, "fields": rec.payload, "first_seen": _iso(rec.first_seen),
             "last_seen": _iso(rec.last_seen)}
        if facts:
            d["facts"] = self._facts(s, [rec], _ek(rec))
        return d

    def _facts(self, s: Session, recs: Sequence[AnalysisRecord], entity_key: str) -> dict[str, Any]:
        """Per-field values with provenance and confidence, split into verified / unconfirmed."""
        ids = [r.id for r in recs]
        rows = s.execute(select(AnalysisFieldValue).where(AnalysisFieldValue.record_id.in_(ids),
                                                          AnalysisFieldValue.valid_to.is_(None))).scalars().all()
        confs = self._field_confidences(s, self._value_groups(rows), self._entity_conflicts(s, entity_key))
        verified: dict[str, list] = {}
        unconfirmed: dict[str, list] = {}
        for fname, scored in sorted(confs.items()):
            for g, c in scored:
                variants: list[Any] = []
                for r in g.rows:
                    if r.value not in variants:
                        variants.append(r.value)
                item = {"value": g.value, "variants": variants, "confidence": c.value, "explanation": c.breakdown,
                        "provenance": [{"source": r.source, "value": r.value, "url": r.source_url, "method": r.method,
                                        "observed_at": _iso(r.observed_at), "first_observed_at": _iso(r.first_observed_at),
                                        "valid_from": _iso(r.valid_from), "verification": r.verification,
                                        "record_id": r.record_id} for r in g.rows]}
                is_ver = any(r.verification == "verified" for r in g.rows) or c.value >= 0.95 and any(
                    "conflict resolution" in a for a in c.breakdown.get("adjustments", []))
                (verified if is_ver else unconfirmed).setdefault(fname, []).append(item)
        return {"verified": verified, "unconfirmed": unconfirmed}

    def entity(self, entity_key: str) -> dict[str, Any]:
        """Resolved entity view: member records + consolidated facts (all source values kept)."""
        with self.db.session_scope(readonly=True) as s:
            recs = self._entity_records(s, entity_key)
            if not recs:
                raise NotFound(f"entity {entity_key} not found")
            return {"entity": entity_key, "records": [self._record_view(s, r, facts=False) for r in recs],
                    "facts": self._facts(s, recs, entity_key),
                    "conflicts": [self._conflict_dict(c) for c in s.execute(
                        select(AnalysisConflict).where(AnalysisConflict.entity_key == entity_key)
                        .order_by(AnalysisConflict.id)).scalars()]}

    def _entity_records(self, s: Session, entity_key: str) -> list[AnalysisRecord]:
        kind, _, num = entity_key.partition(":")
        try:
            n = int(num)
        except ValueError:
            raise AnalysisError(f"invalid entity key {entity_key!r} (use c:<cluster> or r:<record>)") from None
        if kind == "c":
            return list(s.execute(select(AnalysisRecord).where(AnalysisRecord.cluster_id == n)
                                  .order_by(AnalysisRecord.id)).scalars())
        if kind == "r":
            r = s.get(AnalysisRecord, n)
            return [r] if r else []
        raise AnalysisError(f"invalid entity key {entity_key!r}")

    def entity_of(self, record_id: int) -> str:
        with self.db.session_scope(readonly=True) as s:
            rec = s.get(AnalysisRecord, record_id)
            if rec is None:
                raise NotFound(f"record {record_id} not found")
            return _ek(rec)

    # ================================================================ history
    def history(self, entity: str | int, field: str | None = None, as_of: _dt.datetime | str | None = None,
                *, include_closed: bool = True) -> list[dict[str, Any]]:
        """Field-level history of an entity (``"c:12"``, ``"r:5"`` or a record id). With ``as_of`` only
        the values valid at that instant are returned."""
        from .query import parse_date
        if isinstance(as_of, str):
            parsed = parse_date(as_of)
            if parsed is None:
                raise AnalysisError(f"invalid as_of date {as_of!r}")
            as_of = parsed
        key = f"r:{entity}" if isinstance(entity, int) else entity
        with self.db.session_scope(readonly=True) as s:
            ids = [r.id for r in self._entity_records(s, key)]
            if not ids:
                raise NotFound(f"entity {key} not found")
            q = select(AnalysisFieldValue).where(AnalysisFieldValue.record_id.in_(ids))
            if field:
                q = q.where(AnalysisFieldValue.field == field.lower())
            if as_of is not None:
                q = q.where(AnalysisFieldValue.valid_from <= as_of,
                            or_(AnalysisFieldValue.valid_to.is_(None), AnalysisFieldValue.valid_to > as_of))
            elif not include_closed:
                q = q.where(AnalysisFieldValue.valid_to.is_(None))
            rows = s.execute(q.order_by(AnalysisFieldValue.field, AnalysisFieldValue.valid_from,
                                        AnalysisFieldValue.id)).scalars().all()
            return [self._fv_dict(r) for r in rows]

    @staticmethod
    def _fv_dict(r: AnalysisFieldValue) -> dict[str, Any]:
        return {"id": r.id, "record_id": r.record_id, "field": r.field, "value": r.value, "source": r.source,
                "source_url": r.source_url, "method": r.method, "verification": r.verification,
                "valid_from": _iso(r.valid_from), "valid_to": _iso(r.valid_to), "observed_at": _iso(r.observed_at),
                "first_observed_at": _iso(r.first_observed_at), "current": r.valid_to is None}

    def changes(self, since: _dt.datetime, *, record_type: str | None = None, field: str | None = None,
                limit: int = 500) -> list[dict[str, Any]]:
        """Change feed: values added or superseded since ``since`` (newest last)."""
        with self.db.session_scope(readonly=True) as s:
            q = (select(AnalysisFieldValue, AnalysisRecord.record_type, AnalysisRecord.title)
                 .join(AnalysisRecord, AnalysisRecord.id == AnalysisFieldValue.record_id)
                 .where(or_(AnalysisFieldValue.created_at > since, AnalysisFieldValue.closed_at > since)))
            if record_type:
                q = q.where(AnalysisRecord.record_type == record_type)
            if field:
                q = q.where(AnalysisFieldValue.field == field.lower())
            out = []
            for fv, rt, title in s.execute(q.order_by(AnalysisFieldValue.id).limit(max(1, min(limit, 10000)))):
                d = self._fv_dict(fv)
                d.update(record_type=rt, title=title,
                         change="superseded" if fv.closed_at and fv.closed_at > since else "added")
                out.append(d)
            return out

    # ================================================================ aliases
    def add_alias(self, terms: Sequence[str], *, group: str | None = None, kind: str = "synonym",
                  actor: str = "system") -> dict[str, Any]:
        terms = [t.strip() for t in terms if t and t.strip()]
        if len(terms) < (1 if group else 2):
            raise AnalysisError("an alias group needs at least two terms")
        if kind not in ("synonym", "abbreviation", "org_alias", "spelling"):
            raise AnalysisError("kind must be synonym, abbreviation, org_alias or spelling")
        gkey = (group or normalize_text(terms[0]))[:200]
        with self.db.session_scope() as s:
            have = {r.term_norm for r in s.execute(select(AnalysisAlias).where(AnalysisAlias.group_key == gkey)).scalars()}
            for t in terms:
                tn = normalize_text(t)[:200]
                if tn and tn not in have:
                    s.add(AnalysisAlias(group_key=gkey, term=t[:200], term_norm=tn, kind=kind, created_by=actor))
                    have.add(tn)
            self._audit(s, actor, "analysis.alias.add", "alias_group", gkey, {"terms": terms, "kind": kind})
        self._alias_cache = None
        return {"group": gkey, "terms": sorted(have)}

    def remove_alias(self, group: str, term: str | None = None, *, actor: str = "system") -> int:
        with self.db.session_scope() as s:
            q = delete(AnalysisAlias).where(AnalysisAlias.group_key == group)
            if term:
                q = q.where(AnalysisAlias.term_norm == normalize_text(term))
            n = s.execute(q).rowcount
            self._audit(s, actor, "analysis.alias.remove", "alias_group", group, {"term": term, "removed": n})
        self._alias_cache = None
        return n

    def list_aliases(self) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            groups: dict[str, dict] = {}
            for r in s.execute(select(AnalysisAlias).order_by(AnalysisAlias.group_key, AnalysisAlias.id)).scalars():
                g = groups.setdefault(r.group_key, {"group": r.group_key, "kind": r.kind, "terms": []})
                g["terms"].append(r.term)
            return list(groups.values())

    def _aliases(self) -> dict[str, set[str]]:
        now = time.monotonic()
        if self._alias_cache and now - self._alias_cache[0] < 30:
            return self._alias_cache[1]
        by_group: dict[str, set[str]] = defaultdict(set)
        with self.db.session_scope(readonly=True) as s:
            for g, tn in s.execute(select(AnalysisAlias.group_key, AnalysisAlias.term_norm)):
                by_group[g].add(tn)
        m: dict[str, set[str]] = defaultdict(set)
        for terms in by_group.values():
            for t in terms:
                m[t] |= terms
        self._alias_cache = (now, dict(m))
        return self._alias_cache[1]

    def alias_variants(self, term: str) -> set[str]:
        return set(self._aliases().get(normalize_text(term), set())) - {normalize_text(term)}

    def fuzzy_variants(self, word: str, distance: int = 1) -> set[str]:
        """Spelling variants, alias terms and vocabulary words within ``distance`` edits or with the same
        Metaphone code (Smyth → smith, Mueller → müller/muller)."""
        from rapidfuzz.distance import Levenshtein
        w = fold(word)
        out = spelling_variants(word) | self.alias_variants(word)
        mp = metaphone(word)
        try:
            with self.db.session_scope(readonly=True) as s:
                cands = s.execute(select(AnalysisVocab.term, AnalysisVocab.freq).where(
                    or_(AnalysisVocab.metaphone == mp, AnalysisVocab.prefix == w[:2]) if mp else
                    AnalysisVocab.prefix == w[:2]).order_by(AnalysisVocab.freq.desc()).limit(2000)).all()
        except Exception:  # noqa: BLE001 - vocabulary table not migrated yet
            cands = []
        scored = []
        for term, freq in cands:
            d = Levenshtein.distance(term, w, score_cutoff=max(distance, 2))
            if d <= distance or (mp and metaphone(term) == mp and d <= distance + 1):
                scored.append((d, -freq, term))
        out |= {t for _, _, t in sorted(scored)[:MAX_EXPANSIONS]}
        return {v for v in out if v}

    def expand(self, ast: Node) -> Node:
        """Platform search expander: Fuzzy → OR of variants; Term/Phrase → OR with user aliases."""
        try:
            aliases = self._aliases()
        except Exception:  # noqa: BLE001 - tables not migrated yet
            return ast
        from .query import transform as _transform

        def fn(n: Node) -> Node:
            if isinstance(n, Fuzzy):
                variants = sorted(self.fuzzy_variants(n.text, n.distance) | {fold(n.text)})[:MAX_EXPANSIONS]
                kids = tuple(Term(v, n.field) if " " not in v else Phrase(v, n.field) for v in variants)
                return kids[0] if len(kids) == 1 else Or(kids)
            if isinstance(n, (Term, Phrase)) and not (isinstance(n, Term) and n.prefix) and aliases:
                alts = aliases.get(normalize_text(n.text))
                if alts and len(alts) > 1:
                    kids = [n] + [Term(a, n.field) if " " not in a else Phrase(a, n.field)
                                  for a in sorted(alts) if a != normalize_text(n.text)]
                    return Or(tuple(kids[:MAX_EXPANSIONS]))
            return n
        return _transform(ast, fn)

    # ================================================================ search
    def parse(self, query: str) -> dict[str, Any]:
        """``{"ok", "ast", "normalized", "sort", "warnings", "errors": [{"message","position","hint","context"}]}``"""
        return validate(query)

    def _namespaces_for(self, record_types: Sequence[str] | None) -> list[str] | None:
        if not record_types:
            return None
        out = []
        for rt in record_types:
            if rt in self._namespaces:
                out.append(self._namespaces[rt])
            elif rt.startswith(RECORD_NS) or "." in rt or ":" in rt:
                out.append(rt)
            else:
                out.append(RECORD_NS + rt)
                if rt not in ("organisation", "organization"):
                    out.append(rt)          # also a raw namespace of another domain (e.g. "crawl")
        return out

    def _filter_nodes(self, filters: Mapping[str, Any] | None) -> list[Node]:
        nodes: list[Node] = []
        for k, v in (filters or {}).items():
            kl = k.lower()
            vals = v if isinstance(v, (list, tuple, set)) else [v]
            if kl in ("min_confidence", "confidence_min"):
                nodes.append(parse(f"confidence:>={float(v)}").ast)
                continue
            parts = []
            for x in vals:
                if isinstance(x, bool):
                    x = "true" if x else "false"
                sx = str(x).replace('"', " ")
                parts.append(parse(f'{kl}:"{sx}"').ast if kl in SPECIAL_FILTERS or " " in sx
                             else Term(sx, kl))
            if parts:
                nodes.append(parts[0] if len(parts) == 1 else Or(tuple(parts)))
        return nodes

    def search(self, query: str = "", record_types: Sequence[str] | None = None,
               filters: Mapping[str, Any] | None = None, sort: str | Sequence[str] | None = None,
               page: int = 1, page_size: int = 20, *, actor: str | None = None) -> dict[str, Any]:
        """Run a query. Returns ``{"total", "total_is_estimate", "page", "page_size", "query",
        "normalized", "expanded", "sort", "warnings", "took_ms", "results": [...]}``; each result has
        ``namespace, id, record_id, entity, title, title_html, snippet_html, score, confidence, verified,
        explanation, provenance, facts, fields, updated_at``. Raises :class:`QueryError` on bad syntax."""
        t0 = time.perf_counter()
        pq: ParsedQuery = parse(query or "")
        sort_keys = list(pq.sort)
        if sort:
            for sk in ([sort] if isinstance(sort, str) else sort):
                sort_keys.append(parse_sort(sk))
        page = max(1, int(page))
        page_size = max(1, min(int(page_size), 200))
        full = flatten(And, [pq.ast, *self._filter_nodes(filters)])
        fts_ast = to_platform_ast(full)
        namespaces = self._namespaces_for(record_types)
        need_python = contains_post(full) or any(isinstance(n, Proximity) for n in walk(full))
        # results are always re-ranked (relevance + similarity + confidence), so fetch a window
        want = page * page_size
        window = min(MAX_WINDOW, max(want + 100, 200))
        hits, fts_total = [], 0
        offset = 0
        while offset < window:
            res = self.platform.search.search(fts_ast, namespaces=namespaces, limit=min(1000, window - offset),
                                              offset=offset)
            fts_total = res.total
            hits.extend(res.items)
            if len(res.items) < min(1000, window - offset):
                break
            offset += len(res.items)
        expanded = self.platform.search.expand(fts_ast)
        # --- load analysis-record metadata and (if needed) bodies
        rec_ids = [int(h.doc_id) for h in hits if h.namespace.startswith(RECORD_NS) and h.doc_id.isdigit()]
        recs: dict[int, AnalysisRecord] = {}
        if rec_ids:
            with self.db.session_scope(readonly=True) as s:
                for i in range(0, len(rec_ids), 500):
                    for r in s.execute(select(AnalysisRecord).where(AnalysisRecord.id.in_(rec_ids[i:i + 500]))).scalars():
                        recs[r.id] = r
        trusted = conjunctive_text_leaves(full)
        untrusted_text = any(isinstance(n, (Term, Phrase, Fuzzy)) and id(n) not in trusted and
                             (n.field is None or n.field in ("title", "body")) for n in walk(full))
        bodies: dict[tuple[str, str], str] = {}
        if need_python and (untrusted_text or any(isinstance(n, Proximity) for n in walk(full))):
            bodies = self._bodies([(h.namespace, h.doc_id) for h in hits])
        ev = Evaluator(trusted=trusted, fuzzy_variants=self.fuzzy_variants)
        matched = []
        for h in hits:
            rec = recs.get(int(h.doc_id)) if h.namespace.startswith(RECORD_NS) and h.doc_id.isdigit() else None
            conf, verified, sources = self._hit_quality(h, rec)
            doc = EvalDoc(title=h.title, body=bodies.get((h.namespace, h.doc_id)), fields=h.fields,
                          confidence=conf, verified=verified, sources=tuple(sources), updated_at=h.updated_at)
            if need_python and not ev.matches(full, doc):
                continue
            matched.append((h, rec, conf, verified, sources))
        total = len(matched) if need_python else fts_total
        estimate = need_python and fts_total > len(hits)
        # --- scoring
        max_score = max((h.score for h, *_ in matched), default=0.0)
        qtext = " ".join(n.text if not isinstance(n, Proximity) else " ".join(n.words)
                         for n in walk(pq.ast) if isinstance(n, (Term, Phrase, Fuzzy, Proximity))
                         and (n.field is None or n.field in ("title", "body", "name")))
        near = next((n for n in walk(full) if type(n).__name__ == "GeoNear"), None)
        scored = []
        n_hits = len(matched) or 1
        for rank, (h, rec, conf, verified, sources) in enumerate(matched):
            relevance = (h.score / max_score) if max_score > 0 else 1.0 - rank / n_hits
            sim = fuzz.token_set_ratio(fold(qtext), fold(h.title)) / 100.0 if qtext and h.title else 0.0
            final = WEIGHTS["relevance"] * relevance + WEIGHTS["similarity"] * sim + WEIGHTS["confidence"] * (conf or 0)
            dist = None
            if near is not None:
                p = geo.record_point(h.fields)
                dist = geo.haversine_km(near.lat, near.lon, *p) if p else None
            scored.append({"h": h, "rec": rec, "conf": conf, "verified": verified, "sources": sources,
                           "score": round(final, 6), "relevance": round(relevance, 4), "similarity": round(sim, 4),
                           "distance_km": dist})
        scored = self._sort(scored, sort_keys)
        page_items = scored[(page - 1) * page_size: page * page_size]
        results = self._render(page_items)
        took = round((time.perf_counter() - t0) * 1000, 2)
        out = {"total": total, "total_is_estimate": estimate, "page": page, "page_size": page_size,
               "query": query, "normalized": pq.normalized, "expanded": _fmt(expanded),
               "sort": [str(k) for k in sort_keys] or ["-relevance"], "warnings": pq.warnings, "took_ms": took,
               "results": results}
        if actor:
            self._log_search(actor, query, pq.normalized, record_types, total, took)
        return out

    def _bodies(self, keys: list[tuple[str, str]]) -> dict[tuple[str, str], str]:
        out: dict[tuple[str, str], str] = {}
        by_ns: dict[str, list[str]] = defaultdict(list)
        for ns, d in keys:
            by_ns[ns].append(d)
        with self.db.connect(readonly=True) as conn:
            for ns, ids in by_ns.items():
                for i in range(0, len(ids), 500):
                    chunk = ids[i:i + 500]
                    params = {"ns": ns, **{f"d{j}": v for j, v in enumerate(chunk)}}
                    q = text("SELECT doc_id, body FROM search_documents WHERE namespace = :ns AND doc_id IN ("
                             + ",".join(f":d{j}" for j in range(len(chunk))) + ")")
                    for doc_id, body in conn.execute(q, params):
                        out[(ns, doc_id)] = body or ""
        return out

    def _hit_quality(self, h: Any, rec: AnalysisRecord | None) -> tuple[float, bool, list[str]]:
        if rec is not None:
            return rec.confidence, rec.verified, list(rec.sources or [])
        f = h.fields or {}
        src = f.get("source")
        sources = [str(x) for x in src] if isinstance(src, list) else ([str(src)] if src else [])
        verified = bool(f.get("verified") is True or str(f.get("verification", "")).lower() == "verified")
        conf = f.get("confidence")
        try:
            conf = float(conf) if conf is not None and not isinstance(conf, bool) else None
        except (TypeError, ValueError):
            conf = None
        if conf is None:
            conf = max((self.source_reliability(x) for x in sources), default=0.5)
            if verified:
                conf = max(conf, 0.95)
        return round(conf, 4), verified, sources

    @staticmethod
    def _sort(items: list[dict], keys: list[SortKey]) -> list[dict]:
        if not keys:
            return sorted(items, key=lambda x: -x["score"])
        def keyfn(x: dict, k: SortKey) -> Any:
            h = x["h"]
            if k.key in ("relevance", "score"):
                return x["score"]
            if k.key == "confidence":
                return x["conf"] or 0.0
            if k.key in ("date", "updated"):
                return h.updated_at.timestamp() if h.updated_at else 0.0
            if k.key in ("name", "title"):
                return fold(h.title or "")
            if k.key == "distance":
                return x["distance_km"] if x["distance_km"] is not None else float("inf")
            v = (h.fields or {}).get(k.key)
            from .query import coerce_value
            c = coerce_value(v)
            if isinstance(c, _dt.datetime):
                return c.timestamp()
            return c if c is not None else (fold(str(v)) if v is not None else None)
        out = list(items)
        for k in reversed(keys):
            present = [x for x in out if keyfn(x, k) is not None]
            missing = [x for x in out if keyfn(x, k) is None]
            try:
                present.sort(key=lambda x: keyfn(x, k), reverse=k.descending)
            except TypeError:
                present.sort(key=lambda x: str(keyfn(x, k)), reverse=k.descending)
            out = present + missing
        return out

    def _render(self, items: list[dict]) -> list[dict[str, Any]]:
        rec_objs = [x["rec"] for x in items if x["rec"] is not None]
        facts: dict[int, dict] = {}
        if rec_objs:
            with self.db.session_scope(readonly=True) as s:
                for r in rec_objs:
                    facts[r.id] = self._facts(s, [r], _ek(r))
        out = []
        for x in items:
            h, rec = x["h"], x["rec"]
            prov: list[dict] = []
            if rec is not None:
                f = facts.get(rec.id, {})
                for bucket in ("verified", "unconfirmed"):
                    for fname, vals in f.get(bucket, {}).items():
                        for v in vals:
                            for p in v["provenance"]:
                                prov.append({"field": fname, **p})
            else:
                f = None
                fs = h.fields or {}
                prov = [{"field": "*", "source": s_, "url": fs.get("url") or fs.get("source_url") or "",
                         "observed_at": _iso(h.updated_at)} for s_ in x["sources"]] or \
                       [{"field": "*", "source": h.namespace, "url": fs.get("url", ""), "observed_at": _iso(h.updated_at)}]
            out.append({
                "namespace": h.namespace, "id": h.doc_id, "record_id": rec.id if rec else None,
                "entity": _ek(rec) if rec else None, "record_type": rec.record_type if rec else h.namespace,
                "title": h.title, "title_html": h.title_html, "snippet_html": h.snippet_html, "snippet": h.snippet,
                "score": x["score"], "confidence": x["conf"], "verified": x["verified"],
                "distance_km": round(x["distance_km"], 3) if x["distance_km"] is not None else None,
                "explanation": {"relevance": x["relevance"], "similarity": x["similarity"],
                                "confidence": x["conf"], "weights": WEIGHTS,
                                "formula": "score = 0.6*relevance + 0.2*title_similarity + 0.2*confidence"},
                "provenance": prov, "facts": f, "fields": h.fields, "updated_at": _iso(h.updated_at)})
        return out

    def _log_search(self, actor: str, query: str, normalized: str, record_types: Any, total: int, took: float) -> None:
        try:
            with self.db.session_scope() as s:
                s.add(AnalysisSearchHistory(username=actor[:150], query=query or "", normalized=normalized or "",
                                            record_types=list(record_types or []), result_count=int(total),
                                            took_ms=float(took)))
        except Exception:  # noqa: BLE001 - history must never break a search
            log.exception("could not record search history")

    def search_history(self, username: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            q = select(AnalysisSearchHistory)
            if username:
                q = q.where(AnalysisSearchHistory.username == username)
            rows = s.execute(q.order_by(AnalysisSearchHistory.id.desc()).limit(max(1, min(limit, 1000)))).scalars()
            return [{"id": r.id, "username": r.username, "query": r.query, "normalized": r.normalized,
                     "record_types": r.record_types, "result_count": r.result_count, "took_ms": r.took_ms,
                     "created_at": _iso(r.created_at)} for r in rows]

    def clear_search_history(self, username: str, *, actor: str = "system") -> int:
        with self.db.session_scope() as s:
            n = s.execute(delete(AnalysisSearchHistory).where(AnalysisSearchHistory.username == username)).rowcount
            self._audit(s, actor, "analysis.history.clear", "user", username, {"deleted": n})
        return n

    # ======================================================= entity resolution
    def resolve(self, entity_type: str = "organisation", *, actor: str = "system",
                review_threshold: float = REVIEW_THRESHOLD) -> int:
        """Queue the candidate-generation job; returns the job id."""
        return self.platform.jobs.enqueue("analysis.resolve", {"entity_type": entity_type,
                                                              "review_threshold": review_threshold},
                                          created_by=actor, dedupe_key=f"analysis-resolve-{entity_type}")

    def resolve_now(self, entity_type: str = "organisation", *, actor: str = "system",
                    review_threshold: float = REVIEW_THRESHOLD, ctx: Any = None, job_id: int | None = None
                    ) -> dict[str, int]:
        """Generate candidates: decisive identifier matches are linked automatically; all other pairs
        at/above ``review_threshold`` are queued for human verification (never merged)."""
        if entity_type in PERSONAL_TYPES:
            raise PolicyError(f"records of type {entity_type!r} describe individuals and are never resolved")
        progress = (lambda f, m=None: ctx.progress(f, m)) if ctx else (lambda f, m=None: None)
        progress(0.0, "loading records")
        with self.db.session_scope(readonly=True) as s:
            recs = s.execute(select(AnalysisRecord).where(AnalysisRecord.record_type == entity_type)).scalars().all()
            ers = [ERRecord(r.id, r.source, (r.payload or {}).get("name") or r.title,
                            {k: v for k, v in (r.identifiers or {}).items()}, r.country, r.postcode, r.domain,
                            normalize_text(_addr_text(r.payload)), r.city, r.personal_data, r.cluster_id,
                            _jurisdiction(r.payload))
                   for r in recs]
            decided = {(a, b): st for a, b, st in s.execute(select(AnalysisCandidate.record_a_id,
                                                                     AnalysisCandidate.record_b_id,
                                                                     AnalysisCandidate.status))}
        excluded = sum(1 for e in ers if e.personal_data)
        progress(0.1, f"blocking {len(ers)} records")
        pairs = find_candidates(ers, review_threshold=review_threshold,
                                progress=lambda f: progress(0.1 + 0.6 * f, "scoring pairs"))
        blocked = guard_transitive_links(pairs, ers)
        progress(0.7, f"{len(pairs)} candidate pairs")
        queued = updated = linked = 0
        auto_links: list[tuple[int, int, int]] = []
        with self.db.session_scope() as s:
            for p in pairs:
                st = decided.get((p.a, p.b))
                if st in ("confirmed", "rejected", "auto_linked"):
                    continue
                expl = p.explanation()
                if st == "pending":
                    s.execute(AnalysisCandidate.__table__.update().where(
                        and_(AnalysisCandidate.record_a_id == p.a, AnalysisCandidate.record_b_id == p.b)
                    ).values(score=p.score, explanation=expl, blocking_keys=p.blocking_keys, decisive=p.decisive,
                             updated_at=utcnow()))
                    updated += 1
                    if not p.decisive:
                        continue
                cand = None
                if st is None:
                    cand = AnalysisCandidate(entity_type=entity_type, record_a_id=p.a, record_b_id=p.b, score=p.score,
                                             decisive=p.decisive, explanation=expl, blocking_keys=p.blocking_keys,
                                             status="pending", job_id=job_id)
                    s.add(cand)
                    s.flush()
                    queued += 0 if p.decisive else 1
                if p.decisive:
                    cid = cand.id if cand else s.execute(select(AnalysisCandidate.id).where(
                        AnalysisCandidate.record_a_id == p.a, AnalysisCandidate.record_b_id == p.b)).scalar_one()
                    auto_links.append((p.a, p.b, cid))
            self._audit(s, actor, "analysis.resolve", "entity_type", entity_type,
                        {"pairs": len(pairs), "queued": queued, "auto_links": len(auto_links)})
        for i, (a, b, cid) in enumerate(auto_links):
            self.merge([a, b], actor=actor, reason="decisive identifier match", link_type="identifier",
                       candidate_id=cid, _status="auto_linked")
            linked += 1
            if i % 50 == 0:
                progress(0.7 + 0.3 * i / max(1, len(auto_links)), "linking identifier matches")
        progress(1.0, "done")
        return {"records": len(ers), "excluded_personal": excluded, "pairs": len(pairs), "queued": queued,
                "updated": updated, "auto_linked": linked, "auto_link_blocked": len(blocked)}

    def list_candidates(self, status: str | None = "pending", entity_type: str | None = None, *,
                        limit: int = 50, offset: int = 0, min_score: float | None = None) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            q = select(AnalysisCandidate)
            if status:
                q = q.where(AnalysisCandidate.status == status)
            if entity_type:
                q = q.where(AnalysisCandidate.entity_type == entity_type)
            if min_score is not None:
                q = q.where(AnalysisCandidate.score >= min_score)
            rows = s.execute(q.order_by(AnalysisCandidate.score.desc(), AnalysisCandidate.id)
                             .limit(max(1, min(limit, 1000))).offset(max(0, offset))).scalars().all()
            return [self._cand_dict(s, c) for c in rows]

    def count_candidates(self, status: str = "pending") -> int:
        with self.db.session_scope(readonly=True) as s:
            return s.execute(select(func.count()).select_from(AnalysisCandidate)
                             .where(AnalysisCandidate.status == status)).scalar_one()

    def get_candidate(self, candidate_id: int) -> dict[str, Any]:
        with self.db.session_scope(readonly=True) as s:
            c = s.get(AnalysisCandidate, candidate_id)
            if c is None:
                raise NotFound(f"candidate {candidate_id} not found")
            return self._cand_dict(s, c)

    def _cand_dict(self, s: Session, c: AnalysisCandidate) -> dict[str, Any]:
        a, b = s.get(AnalysisRecord, c.record_a_id), s.get(AnalysisRecord, c.record_b_id)
        return {"id": c.id, "entity_type": c.entity_type, "score": c.score, "decisive": c.decisive,
                "status": c.status, "explanation": c.explanation, "reviewer": c.reviewer,
                "reviewed_at": _iso(c.reviewed_at), "note": c.note, "created_at": _iso(c.created_at),
                "record_a": self._record_view(s, a, facts=False) if a else None,
                "record_b": self._record_view(s, b, facts=False) if b else None}

    def confirm_candidate(self, candidate_id: int, *, actor: str, note: str = "") -> dict[str, Any]:
        """Human confirmation: merges the pair (reversible with :meth:`unmerge`)."""
        with self.db.session_scope(readonly=True) as s:
            c = s.get(AnalysisCandidate, candidate_id)
            if c is None:
                raise NotFound(f"candidate {candidate_id} not found")
            if c.status != "pending":
                raise AnalysisError(f"candidate {candidate_id} is {c.status}, not pending")
            pair = [c.record_a_id, c.record_b_id]
        return self.merge(pair, actor=actor, reason=note or "confirmed in review queue", link_type="review",
                          candidate_id=candidate_id, _status="confirmed", _note=note)

    def reject_candidate(self, candidate_id: int, *, actor: str, note: str = "") -> dict[str, Any]:
        with self.db.session_scope() as s:
            c = s.get(AnalysisCandidate, candidate_id)
            if c is None:
                raise NotFound(f"candidate {candidate_id} not found")
            if c.status != "pending":
                raise AnalysisError(f"candidate {candidate_id} is {c.status}, not pending")
            c.status, c.reviewer, c.reviewed_at, c.note = "rejected", actor, utcnow(), note
            self._audit(s, actor, "analysis.candidate.reject", "candidate", candidate_id, {"note": note})
        return self.get_candidate(candidate_id)

    def reopen_candidate(self, candidate_id: int, *, actor: str) -> dict[str, Any]:
        with self.db.session_scope() as s:
            c = s.get(AnalysisCandidate, candidate_id)
            if c is None:
                raise NotFound(f"candidate {candidate_id} not found")
            if c.status != "rejected":
                raise AnalysisError("only rejected candidates can be reopened (unmerge confirmed ones)")
            c.status, c.reviewer, c.reviewed_at = "pending", "", None
            self._audit(s, actor, "analysis.candidate.reopen", "candidate", candidate_id)
        return self.get_candidate(candidate_id)

    def merge(self, record_ids: Sequence[int], *, actor: str, reason: str = "", link_type: str = "manual",
              candidate_id: int | None = None, principal: Any = None, _status: str | None = None,
              _note: str = "") -> dict[str, Any]:
        """Merge records (and the clusters they belong to) into one cluster. Source values are never
        modified; the before/after membership is stored so :meth:`unmerge` can restore it."""
        ids = sorted({int(x) for x in record_ids})
        if len(ids) < 2:
            raise AnalysisError("merge needs at least two records")
        now = utcnow()
        with self.db.session_scope() as s:
            recs = s.execute(select(AnalysisRecord).where(AnalysisRecord.id.in_(ids))).scalars().all()
            if len(recs) != len(ids):
                raise NotFound("some records do not exist")
            cluster_ids = sorted({r.cluster_id for r in recs if r.cluster_id})
            if cluster_ids:
                recs = s.execute(select(AnalysisRecord).where(or_(AnalysisRecord.id.in_(ids),
                                                                  AnalysisRecord.cluster_id.in_(cluster_ids)))).scalars().all()
            types = {r.record_type for r in recs}
            if len(types) > 1:
                raise AnalysisError("cannot merge records of different types")
            if types & PERSONAL_TYPES:
                raise PolicyError("records describing individuals are never merged")
            if any(r.personal_data for r in recs) and len({r.source for r in recs}) > 1:
                raise PolicyError("records containing personal data are never merged across sources")
            before = {str(r.id): r.cluster_id for r in recs}
            if cluster_ids:
                target = s.get(AnalysisCluster, cluster_ids[0])
            else:
                target = AnalysisCluster(entity_type=types.pop(), label=recs[0].title[:500], created_by=actor)
                s.add(target)
                s.flush()
            ev = AnalysisMergeEvent(action="merge", entity_type=target.entity_type, cluster_id=target.id,
                                    before=before, candidate_id=candidate_id, link_type=link_type, reason=reason,
                                    actor=actor, created_at=now)
            s.add(ev)
            s.flush()
            for r in recs:
                if r.cluster_id == target.id:
                    continue
                if r.cluster_id:
                    s.execute(AnalysisClusterMember.__table__.update().where(and_(
                        AnalysisClusterMember.record_id == r.id, AnalysisClusterMember.removed_at.is_(None))
                    ).values(removed_at=now, removed_by=actor))
                r.cluster_id = target.id
                s.add(AnalysisClusterMember(cluster_id=target.id, record_id=r.id, link_type=link_type,
                                            candidate_id=candidate_id, merge_event_id=ev.id, added_by=actor, added_at=now))
            for cid in cluster_ids[1:]:
                c = s.get(AnalysisCluster, cid)
                if c is not None:
                    c.status = "dissolved"
            target.status = "active"
            ev.after = {str(r.id): target.id for r in recs}
            if candidate_id is not None and _status:
                c = s.get(AnalysisCandidate, candidate_id)
                if c is not None:
                    c.status, c.reviewer, c.reviewed_at = _status, actor, now
                    c.note = _note or c.note
            # pending candidates now inside one cluster are moot
            self._supersede_entities(s, [f"r:{r.id}" for r in recs] + [f"c:{c}" for c in cluster_ids[1:]])
            s.flush()
            self._detect_entity(s, f"c:{target.id}")
            self._refresh(s, [r.id for r in recs])
            self._audit(s, actor, "analysis.merge", "cluster", target.id,
                        {"records": [r.id for r in recs], "event": ev.id, "link_type": link_type,
                         "candidate": candidate_id, "reason": reason})
            result = {"cluster_id": target.id, "entity": f"c:{target.id}", "event_id": ev.id,
                      "records": sorted(r.id for r in recs)}
            research_ids = _research_org_ids(recs)
        if research_ids and len(research_ids) > 1 and getattr(self.platform, "research", None) is not None:
            # research-backed records: the confirmed merge is applied to the research store as well
            # (research merges are permanent – facts move to the kept organisation).
            from webcheck_pro.platform.security import Principal
            pr = principal or Principal.system(actor)
            keep = min(research_ids)
            for other in sorted(research_ids):
                if other != keep:
                    self.platform.research.merge_organisations(keep, other, principal=pr,
                                                               reason=reason or "analysis entity resolution")
            result["research_merged_into"] = keep
        return result

    def unmerge(self, event_id: int, *, actor: str, reason: str = "") -> dict[str, Any]:
        """Revert a merge event exactly (requires that later merges touching these records were reverted)."""
        now = utcnow()
        with self.db.session_scope() as s:
            ev = s.get(AnalysisMergeEvent, event_id)
            if ev is None or ev.action != "merge":
                raise NotFound(f"merge event {event_id} not found")
            if ev.reverted_by:
                raise AnalysisError(f"merge event {event_id} was already reverted")
            ids = [int(k) for k in ev.after]
            recs = {r.id: r for r in s.execute(select(AnalysisRecord).where(AnalysisRecord.id.in_(ids))).scalars()}
            rids = _research_org_ids(list(recs.values()))
            if len(rids) > 1 and getattr(self.platform, "research", None) is not None:
                raise AnalysisError("this merge was applied to the research store, where merges are permanent; "
                                    "correct individual facts with the research package instead")
            for k, cid in ev.after.items():
                r = recs.get(int(k))
                if r is not None and r.cluster_id != cid:
                    raise AnalysisError("records changed cluster after this merge; unmerge the later events first")
            for k, cid in ev.before.items():
                r = recs.get(int(k))
                if r is None:
                    continue
                s.execute(AnalysisClusterMember.__table__.update().where(and_(
                    AnalysisClusterMember.record_id == r.id, AnalysisClusterMember.removed_at.is_(None))
                ).values(removed_at=now, removed_by=actor))
                r.cluster_id = cid
                if cid:
                    c = s.get(AnalysisCluster, cid)
                    if c is not None:
                        c.status = "active"
                    s.add(AnalysisClusterMember(cluster_id=cid, record_id=r.id, link_type="restore",
                                                merge_event_id=ev.id, added_by=actor, added_at=now))
            s.flush()
            for cid in {ev.cluster_id, *[c for c in ev.before.values() if c]}:
                if cid is None:
                    continue
                left = s.execute(select(func.count()).select_from(AnalysisRecord)
                                 .where(AnalysisRecord.cluster_id == cid)).scalar_one()
                c = s.get(AnalysisCluster, cid)
                if c is not None and left < 2:
                    c.status = "dissolved"
                    if left == 1:
                        s.execute(AnalysisRecord.__table__.update().where(AnalysisRecord.cluster_id == cid)
                                  .values(cluster_id=None))
            undo = AnalysisMergeEvent(action="unmerge", entity_type=ev.entity_type, cluster_id=ev.cluster_id,
                                      before=ev.after, after={str(r.id): r.cluster_id for r in recs.values()},
                                      candidate_id=ev.candidate_id, reason=reason, actor=actor, created_at=now)
            s.add(undo)
            s.flush()
            ev.reverted_by = undo.id
            if ev.candidate_id:
                c = s.get(AnalysisCandidate, ev.candidate_id)
                if c is not None:
                    c.status = "pending" if c.status == "confirmed" else ("rejected" if c.status == "auto_linked"
                                                                          else c.status)
                    c.note = (c.note + f" | unmerged by {actor}: {reason}").strip(" |")
                    c.reviewer, c.reviewed_at = actor, now
            self._supersede_entities(s, [f"c:{ev.cluster_id}"])
            s.flush()
            entities = {_ek(r) for r in recs.values()}
            for ek in entities:
                self._detect_entity(s, ek)
            self._refresh(s, list(recs))
            self._audit(s, actor, "analysis.unmerge", "merge_event", event_id,
                        {"undo_event": undo.id, "records": ids, "reason": reason})
            return {"event_id": undo.id, "restored": {str(r.id): r.cluster_id for r in recs.values()}}

    def split(self, record_id: int, *, actor: str, reason: str = "") -> dict[str, Any]:
        """Remove one record from its cluster."""
        now = utcnow()
        with self.db.session_scope() as s:
            r = s.get(AnalysisRecord, record_id)
            if r is None or not r.cluster_id:
                raise AnalysisError("record is not part of a cluster")
            cid = r.cluster_id
            ev = AnalysisMergeEvent(action="split", entity_type=r.record_type, cluster_id=cid,
                                    before={str(r.id): cid}, after={str(r.id): None}, reason=reason, actor=actor,
                                    created_at=now)
            s.add(ev)
            s.execute(AnalysisClusterMember.__table__.update().where(and_(
                AnalysisClusterMember.record_id == r.id, AnalysisClusterMember.removed_at.is_(None))
            ).values(removed_at=now, removed_by=actor))
            r.cluster_id = None
            s.flush()
            rest = s.execute(select(AnalysisRecord).where(AnalysisRecord.cluster_id == cid)).scalars().all()
            if len(rest) < 2:
                for x in rest:
                    x.cluster_id = None
                c = s.get(AnalysisCluster, cid)
                if c is not None:
                    c.status = "dissolved"
            self._supersede_entities(s, [f"c:{cid}"])
            s.flush()
            for ek in {f"r:{r.id}", *(_ek(x) for x in rest)}:
                self._detect_entity(s, ek)
            self._refresh(s, [r.id, *(x.id for x in rest)])
            self._audit(s, actor, "analysis.split", "record", record_id, {"cluster": cid, "reason": reason})
            return {"event_id": ev.id, "cluster_id": cid}

    def merge_events(self, cluster_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            q = select(AnalysisMergeEvent)
            if cluster_id:
                q = q.where(AnalysisMergeEvent.cluster_id == cluster_id)
            return [{"id": e.id, "action": e.action, "cluster_id": e.cluster_id, "before": e.before, "after": e.after,
                     "candidate_id": e.candidate_id, "link_type": e.link_type, "reason": e.reason, "actor": e.actor,
                     "reverted_by": e.reverted_by, "created_at": _iso(e.created_at)}
                    for e in s.execute(q.order_by(AnalysisMergeEvent.id.desc()).limit(limit)).scalars()]

    def _supersede_entities(self, s: Session, entity_keys: Sequence[str]) -> None:
        if entity_keys:
            s.execute(AnalysisConflict.__table__.update().where(and_(
                AnalysisConflict.entity_key.in_(list(entity_keys)), AnalysisConflict.status == "open")
            ).values(status="superseded", updated_at=utcnow()))

    # ============================================================== conflicts
    def detect_conflicts(self, record_type: str | None = None, *, actor: str = "system") -> dict[str, int]:
        """Scan all entities (clusters and unclustered records) for conflicting field values."""
        with self.db.session_scope(readonly=True) as s:
            q = select(AnalysisRecord.id, AnalysisRecord.cluster_id)
            if record_type:
                q = q.where(AnalysisRecord.record_type == record_type)
            keys = sorted({f"c:{c}" if c else f"r:{i}" for i, c in s.execute(q)})
        stats = {"entities": len(keys), "open": 0}
        for i in range(0, len(keys), 200):
            with self.db.session_scope() as s:
                touched: list[int] = []
                for ek in keys[i:i + 200]:
                    stats["open"] += self._detect_entity(s, ek)
                    touched += [r.id for r in self._entity_records(s, ek)]
                s.flush()
                self._refresh(s, touched)
        with self.db.session_scope() as s:
            self._audit(s, actor, "analysis.conflicts.detect", "record_type", record_type or "*", stats)
        return stats

    def _detect_entity(self, s: Session, entity_key: str) -> int:
        recs = self._entity_records(s, entity_key)
        if not recs:
            return 0
        etype = recs[0].record_type
        rows = s.execute(select(AnalysisFieldValue).where(AnalysisFieldValue.record_id.in_([r.id for r in recs]),
                                                          AnalysisFieldValue.valid_to.is_(None))).scalars().all()
        by_field: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        rows_by_field: dict[str, list[AnalysisFieldValue]] = defaultdict(list)
        for r in rows:
            if r.field in NON_CONFLICT_FIELDS or not r.value_norm:
                continue
            by_field[r.field][r.source or f"record:{r.record_id}"].add(r.value_norm)
            rows_by_field[r.field].append(r)
        existing = {c.field: c for c in s.execute(select(AnalysisConflict).where(
            AnalysisConflict.entity_key == entity_key, AnalysisConflict.status.in_(("open", "resolved")))).scalars()}
        n_open = 0
        seen_fields = set()
        for fname, per_source in by_field.items():
            srcs = list(per_source.items())
            conflict = any(not (a[1] & b[1]) for i, a in enumerate(srcs) for b in srcs[i + 1:])
            if not conflict:
                continue
            seen_fields.add(fname)
            norms = sorted({n for vs in per_source.values() for n in vs})
            fp = hashlib.sha256(json.dumps([fname, norms]).encode()).hexdigest()
            values = []
            for n in norms:
                grp = [r for r in rows_by_field[fname] if r.value_norm == n]
                values.append({"value": grp[0].value, "value_norm": n, "sources": [
                    {"source": r.source, "record_id": r.record_id, "url": r.source_url,
                     "observed_at": _iso(r.observed_at), "verification": r.verification,
                     "reliability": r.reliability if r.reliability is not None else self.source_reliability(r.source, s)}
                    for r in grp]})
            cur = existing.get(fname)
            if cur is not None and cur.fingerprint == fp:
                cur.values = to_jsonable(values)
                n_open += cur.status == "open"
                continue
            if cur is not None:
                cur.status = "superseded"
            s.add(AnalysisConflict(entity_key=entity_key, entity_type=etype, field=fname, values=to_jsonable(values),
                                   fingerprint=fp, severity=field_severity(fname), status="open"))
            n_open += 1
        for fname, cur in existing.items():
            if fname not in seen_fields and cur.status == "open":
                cur.status = "superseded"
        return n_open

    def list_conflicts(self, status: str | None = "open", *, severity: str | None = None,
                       entity: str | None = None, record_type: str | None = None, limit: int = 100,
                       offset: int = 0) -> list[dict[str, Any]]:
        order = {"high": 0, "medium": 1, "low": 2}
        with self.db.session_scope(readonly=True) as s:
            q = select(AnalysisConflict)
            if status:
                q = q.where(AnalysisConflict.status == status)
            if severity:
                q = q.where(AnalysisConflict.severity == severity)
            if entity:
                q = q.where(AnalysisConflict.entity_key == entity)
            if record_type:
                q = q.where(AnalysisConflict.entity_type == record_type)
            rows = s.execute(q.order_by(AnalysisConflict.id.desc()).limit(max(1, min(limit, 1000))).offset(offset)).scalars()
            out = [self._conflict_dict(c) for c in rows]
        return sorted(out, key=lambda c: (order.get(c["severity"], 3), -c["id"]))

    @staticmethod
    def _conflict_dict(c: AnalysisConflict) -> dict[str, Any]:
        return {"id": c.id, "entity": c.entity_key, "entity_type": c.entity_type, "field": c.field,
                "values": c.values, "severity": c.severity, "status": c.status, "resolution": c.resolution,
                "notes": c.notes, "resolved_by": c.resolved_by, "resolved_at": _iso(c.resolved_at),
                "created_at": _iso(c.created_at)}

    def resolve_conflict(self, conflict_id: int, action: str, *, actor: str, value: Any = None,
                         note: str = "") -> dict[str, Any]:
        """``action``: ``pick`` (``value`` = one of the conflicting values), ``all_valid`` (e.g. historical
        values; no penalty), ``dismiss``, ``annotate`` (adds ``note``, stays open), ``reopen``."""
        if action not in ("pick", "all_valid", "dismiss", "annotate", "reopen"):
            raise AnalysisError("action must be pick, all_valid, dismiss, annotate or reopen")
        with self.db.session_scope() as s:
            c = s.get(AnalysisConflict, conflict_id)
            if c is None:
                raise NotFound(f"conflict {conflict_id} not found")
            now = utcnow()
            if action == "annotate":
                if not note:
                    raise AnalysisError("annotate needs a note")
                c.notes = [*(c.notes or []), {"by": actor, "at": now.isoformat(), "note": note}]
            elif action == "reopen":
                c.status, c.resolution, c.resolved_by, c.resolved_at = "open", {}, "", None
            else:
                if c.status not in ("open",):
                    raise AnalysisError(f"conflict {conflict_id} is {c.status}")
                res: dict[str, Any] = {"action": action, "note": note}
                if action == "pick":
                    norms = {v["value_norm"]: v for v in c.values}
                    vn = normalize_value(c.field, value) if value is not None else None
                    if vn not in norms:
                        raise AnalysisError("value must be one of the conflicting values")
                    res.update(value=norms[vn]["value"], value_norm=vn)
                c.status = "dismissed" if action == "dismiss" else "resolved"
                c.resolution, c.resolved_by, c.resolved_at = res, actor, now
                if note:
                    c.notes = [*(c.notes or []), {"by": actor, "at": now.isoformat(), "note": note}]
            s.flush()
            self._refresh(s, [r.id for r in self._entity_records(s, c.entity_key)])
            self._audit(s, actor, f"analysis.conflict.{action}", "conflict", conflict_id,
                        {"value": to_jsonable(value), "note": note, "field": c.field, "entity": c.entity_key})
            return self._conflict_dict(c)

    # ========================================================= saved searches
    def create_saved_search(self, name: str, query: str, *, owner: str, record_types: Sequence[str] | None = None,
                            filters: Mapping[str, Any] | None = None, sort: str = "", schedule: str = "",
                            notify: bool = True) -> dict[str, Any]:
        parse(query)                                   # validate now (raises QueryError)
        if not name or len(name) > 200:
            raise AnalysisError("name required (max 200 characters)")
        if schedule:
            from webcheck_pro.platform.scheduler import CronExpr
            CronExpr.parse(schedule)
        with self.db.session_scope() as s:
            if s.execute(select(AnalysisSavedSearch.id).where(AnalysisSavedSearch.owner == owner,
                                                              AnalysisSavedSearch.name == name)).first():
                raise AnalysisError(f"saved search {name!r} already exists")
            ss = AnalysisSavedSearch(name=name, owner=owner, query=query, record_types=list(record_types or []),
                                     filters=to_jsonable(dict(filters or {})), sort=sort or "", schedule=schedule,
                                     notify=notify, seen_ids=[])
            s.add(ss)
            s.flush()
            self._audit(s, owner, "analysis.saved_search.create", "saved_search", ss.id, {"name": name, "query": query})
            sid = ss.id
        self._sync_schedule(sid, schedule, owner)
        return self.get_saved_search(sid)

    def _sync_schedule(self, sid: int, schedule: str, actor: str) -> None:
        name = f"analysis.saved_search.{sid}"
        if schedule:
            self.platform.scheduler.add(name, "analysis.run_saved_search", {"id": sid}, cron=schedule,
                                        description=f"Re-run saved search {sid}", created_by=actor)
        elif self.platform.scheduler.get(name) is not None:
            self.platform.scheduler.remove(name, actor=actor)

    def update_saved_search(self, sid: int, *, actor: str, **changes: Any) -> dict[str, Any]:
        allowed = {"name", "query", "record_types", "filters", "sort", "schedule", "notify", "enabled"}
        bad = set(changes) - allowed
        if bad:
            raise AnalysisError(f"unknown fields: {sorted(bad)}")
        if "query" in changes:
            parse(changes["query"])
        with self.db.session_scope() as s:
            ss = s.get(AnalysisSavedSearch, sid)
            if ss is None:
                raise NotFound(f"saved search {sid} not found")
            for k, v in changes.items():
                setattr(ss, k, to_jsonable(v) if k in ("filters", "record_types") else v)
            if "query" in changes or "filters" in changes or "record_types" in changes:
                ss.seen_ids, ss.last_run_at = [], None
            sched = ss.schedule if ss.enabled else ""
            self._audit(s, actor, "analysis.saved_search.update", "saved_search", sid, to_jsonable(changes))
        self._sync_schedule(sid, sched, actor)
        return self.get_saved_search(sid)

    def delete_saved_search(self, sid: int, *, actor: str) -> bool:
        with self.db.session_scope() as s:
            ss = s.get(AnalysisSavedSearch, sid)
            if ss is None:
                return False
            s.delete(ss)
            self._audit(s, actor, "analysis.saved_search.delete", "saved_search", sid)
        self._sync_schedule(sid, "", actor)
        return True

    def get_saved_search(self, sid: int) -> dict[str, Any]:
        with self.db.session_scope(readonly=True) as s:
            ss = s.get(AnalysisSavedSearch, sid)
            if ss is None:
                raise NotFound(f"saved search {sid} not found")
            return self._ss_dict(ss)

    def list_saved_searches(self, owner: str | None = None) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            q = select(AnalysisSavedSearch)
            if owner:
                q = q.where(AnalysisSavedSearch.owner == owner)
            return [self._ss_dict(x) for x in s.execute(q.order_by(AnalysisSavedSearch.name)).scalars()]

    @staticmethod
    def _ss_dict(ss: AnalysisSavedSearch) -> dict[str, Any]:
        return {"id": ss.id, "name": ss.name, "owner": ss.owner, "query": ss.query, "record_types": ss.record_types,
                "filters": ss.filters, "sort": ss.sort, "schedule": ss.schedule, "notify": ss.notify,
                "enabled": ss.enabled, "last_run_at": _iso(ss.last_run_at), "last_result_count": ss.last_result_count,
                "last_new_count": ss.last_new_count, "created_at": _iso(ss.created_at)}

    def run_saved_search(self, sid: int, *, actor: str = "scheduler", max_results: int = 500) -> dict[str, Any]:
        """Execute; results not seen in earlier runs are reported as new (and notified, except on the
        first run, which establishes the baseline)."""
        with self.db.session_scope(readonly=True) as s:
            ss = s.get(AnalysisSavedSearch, sid)
            if ss is None:
                raise NotFound(f"saved search {sid} not found")
            spec = self._ss_dict(ss)
            seen = set(ss.seen_ids or [])
            first = ss.last_run_at is None
        res = self.search(spec["query"], spec["record_types"] or None, spec["filters"] or None,
                          spec["sort"] or None, page=1, page_size=min(200, max_results))
        items = list(res["results"])
        page = 2
        while len(items) < min(res["total"], max_results) and page <= 10:
            more = self.search(spec["query"], spec["record_types"] or None, spec["filters"] or None,
                               spec["sort"] or None, page=page, page_size=200)["results"]
            if not more:
                break
            items += more
            page += 1
        ids = [f"{r['namespace']}:{r['id']}" for r in items]
        new = [r for r, i in zip(items, ids) if i not in seen]
        with self.db.session_scope() as s:
            ss = s.get(AnalysisSavedSearch, sid)
            ss.seen_ids = list(dict.fromkeys([*ids, *(ss.seen_ids or [])]))[:5000]
            ss.last_run_at, ss.last_result_count, ss.last_new_count = utcnow(), res["total"], len(new)
            self._audit(s, actor, "analysis.saved_search.run", "saved_search", sid,
                        {"total": res["total"], "new": len(new)})
        notified = False
        if new and not first and spec["notify"]:
            titles = ", ".join(r["title"] for r in new[:5])
            self.platform.notifications.notify(
                f"Saved search '{spec['name']}': {len(new)} new result(s)", titles, severity="info",
                category="analysis.saved_search", data={"saved_search_id": sid, "new": [i for i in ids if i not in seen][:50]})
            notified = True
        return {"id": sid, "total": res["total"], "new_count": len(new), "baseline": first, "notified": notified,
                "new": [{"namespace": r["namespace"], "id": r["id"], "title": r["title"]} for r in new[:100]]}

    # ================================================================ sync ==
    def sync(self, providers: Sequence[str] | None = None, *, since: _dt.datetime | None = None,
             actor: str = "system", ctx: Any = None) -> dict[str, Any]:
        out: dict[str, Any] = {}
        names = list(providers or self._providers)
        for i, name in enumerate(names):
            p = self._providers.get(name)
            if p is None:
                out[name] = {"error": "unknown provider"}
                continue
            if ctx:
                ctx.check_cancelled()
                ctx.progress(i / max(1, len(names)), f"syncing {name}")
            out[name] = self.ingest(p.iter_records(self.platform, since), actor=actor)
            retire = getattr(p, "retired_keys", None)
            if callable(retire):
                out[name]["retired"] = self.retire_records(p.record_type, list(retire(self.platform)), actor=actor)
        return out

    def retire_records(self, record_type: str, keys: Sequence[str], *, actor: str = "system") -> int:
        """Delete analysis records whose upstream record no longer exists (e.g. merged in research)."""
        if not keys:
            return 0
        n = 0
        with self.db.session_scope() as s:
            for i in range(0, len(keys), 500):
                for rec in s.execute(select(AnalysisRecord).where(AnalysisRecord.record_type == record_type,
                                                                  AnalysisRecord.record_key.in_(keys[i:i + 500]))).scalars():
                    self.platform.search.delete(RECORD_NS + record_type, str(rec.id), session=s)
                    s.delete(rec)
                    n += 1
            if n:
                self._audit(s, actor, "analysis.retire", "records", record_type, {"count": n})
        return n


def _research_org_ids(recs: Iterable[AnalysisRecord]) -> list[int]:
    """Research organisation ids when *all* records come from the research store (key ``research:<id>``)."""
    out = []
    for r in recs:
        k = r.record_key or ""
        if r.record_type != "organisation" or not k.startswith("research:") or not k[9:].isdigit():
            return []
        out.append(int(k[9:]))
    return out


def _vocab_tokens(text_: str) -> list[str]:
    """Folded tokens plus the original (lower-cased, accented) spelling when it differs – PostgreSQL's
    full-text index does not fold accents, so expansions must be able to produce "müller"."""
    import re as _re
    out: list[str] = []
    for raw in _re.findall(r"[^\W_]+", (text_ or "").casefold()):
        if not 2 <= len(raw) <= 60 or raw.isdigit():
            continue
        f = fold(raw)
        out.append(f)
        if f != raw:
            out.append(raw)
    return out


def _jurisdiction(payload: Mapping[str, Any] | None) -> str:
    """Registry jurisdiction code of a record (OpenCorporates style ``gb`` / ``us_de``), lower case."""
    for k in ("jurisdiction_code", "jurisdiction", "registered_jurisdiction", "registry_jurisdiction"):
        v = (payload or {}).get(k)
        if isinstance(v, list):
            v = v[0] if v else ""
        if isinstance(v, str) and v.strip():
            return re.sub(r"[^a-z0-9_]+", "_", v.strip().lower())[:40]
    return ""


def _addr_text(payload: Mapping[str, Any] | None) -> str:
    if not payload:
        return ""
    a = payload.get("address")
    if isinstance(a, Mapping):
        return " ".join(str(v) for k, v in a.items() if isinstance(v, (str, int)) and k not in ("country",))
    if isinstance(a, list):
        a = a[0] if a else ""
        if isinstance(a, Mapping):
            return " ".join(str(v) for v in a.values() if isinstance(v, (str, int)))
    return str(a or "")


def _fmt(node: Node) -> str:
    from .query import format_query
    try:
        return format_query(node)
    except Exception:  # noqa: BLE001
        return ""


__all__ = ["AnalysisService", "AnalysisError", "PolicyError", "NotFound", "QueryError"]
