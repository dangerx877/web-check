"""Hybrid retrieval over ``platform.search`` (BM25 / ts_rank) + optional embeddings.

Pipeline: question -> keyword query (AST) -> full-text candidates (documents) -> chunking with stable
chunk ids and source pointers -> chunk-level BM25 + document rank + (optional) cosine similarity of
cached embeddings -> reciprocal-rank fusion -> re-ranking (query-term coverage, per-document cap).
"""

from __future__ import annotations

import datetime as _dt
import logging
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence

from ..platform.search import Node, Or, Phrase, SearchHit, Term, parse_query, to_query_string
from .citations import STOP
from .config import AIConfig
from .models import AiEmbedding, pack_vector, unpack_vector
from .streaming import CancelToken
from .tokens import chunk_text, content_hash, stable_chunk_id
from .vectors import cosine_many

log = logging.getLogger(__name__)

_QWORD = re.compile(r"CVE-\d{4}-\d{4,7}|CWE-\d{1,5}|[A-Za-z0-9][A-Za-z0-9._\-]*[A-Za-z0-9]|[A-Za-z0-9]", re.IGNORECASE)
_PHRASE = re.compile(r'"([^"]{2,200})"')
_TOK = re.compile(r"\w+", re.UNICODE)
QSTOP = STOP | frozenset("""what who whom whose which when where why how is are was were be do does did
the a an of in on at to for by with about from as list show tell give find me please known any all
there their it its this that those these is was can could would should explain describe summarise summarize
""".split())
_SUFFIXES = ("ies", "es", "ing", "ed", "s")
NAMESPACE_RELIABILITY = {"vuln": 0.9, "research": 0.75, "scan": 0.7, "crawl": 0.6, "inline": 0.5}


def _truthy(v: Any) -> bool:
    return v is True or str(v).strip().lower() in ("1", "true", "yes")


@dataclass
class RetrievedChunk:
    chunk_id: str
    namespace: str
    doc_id: str
    title: str
    url: str
    retrieved_at: str
    text: str
    start: int
    end: int
    fields: dict[str, Any] = field(default_factory=dict)
    scores: dict[str, float] = field(default_factory=dict)
    score: float = 0.0
    personal_data: bool = False
    reliability: float | None = None

    def pointer(self) -> dict[str, Any]:
        return {"chunk_id": self.chunk_id, "namespace": self.namespace, "doc_id": self.doc_id, "url": self.url,
                "title": self.title, "retrieved_at": self.retrieved_at, "char_start": self.start,
                "char_end": self.end}

    def to_dict(self, quote_chars: int = 400) -> dict[str, Any]:
        q = self.text if len(self.text) <= quote_chars else self.text[:quote_chars].rsplit(" ", 1)[0] + " …"
        return {**self.pointer(), "quote": q, "score": round(self.score, 4),
                "scores": {k: round(v, 4) for k, v in self.scores.items()},
                "personal_data": self.personal_data, "reliability": self.reliability}


@dataclass
class RetrievalResult:
    chunks: list[RetrievedChunk]
    query: str
    keywords: list[str]
    total_hits: int
    term_coverage: float            # share of query keywords found in the selected chunks
    embeddings_used: bool = False
    embedding_error: str = ""

    @property
    def empty(self) -> bool:
        return not self.chunks

    @property
    def personal_data(self) -> bool:
        return any(c.personal_data for c in self.chunks)


def _stem(w: str) -> str:
    for suf in _SUFFIXES:
        if len(w) > len(suf) + 3 and w.endswith(suf):
            return w[: -len(suf)]
    return w


def extract_keywords(question: str, limit: int = 16) -> tuple[list[str], list[str]]:
    """(keywords, phrases) from a natural-language question."""
    phrases = [p.strip() for p in _PHRASE.findall(question or "") if p.strip()]
    rest = _PHRASE.sub(" ", question or "")
    out: list[str] = []
    for w in _QWORD.findall(rest):
        lw = w.lower().strip("._-")
        if not lw or lw in QSTOP or (len(lw) < 2 and not lw.isdigit()):
            continue
        if lw not in out:
            out.append(lw)
    return out[:limit], phrases[:4]


def keyword_query(question: str) -> Node | None:
    kws, phrases = extract_keywords(question)
    leaves: list[Node] = [Phrase(p) for p in phrases]
    for k in kws:
        if re.fullmatch(r"(?i)cve-\d{4}-\d{4,7}|cwe-\d{1,5}", k):
            leaves.append(Phrase(k.upper()))
        elif re.fullmatch(r"[a-z]+", k) and len(k) >= 5:
            leaves.append(Term(_stem(k), prefix=True))
        elif re.fullmatch(r"\w+", k):
            leaves.append(Term(k))
        else:
            parts = [p for p in _TOK.findall(k) if p]
            if len(parts) > 1:
                leaves.append(Phrase(" ".join(parts)))
            elif parts:
                leaves.append(Term(parts[0]))
    if not leaves:
        return None
    return leaves[0] if len(leaves) == 1 else Or(tuple(leaves))


def _norm_terms(text: str) -> list[str]:
    return [t.lower() for t in _TOK.findall(text or "")]


def _bm25(chunks_terms: list[list[str]], q_terms: list[str], k1: float = 1.2, b: float = 0.75) -> list[float]:
    n = len(chunks_terms)
    if not n or not q_terms:
        return [0.0] * n
    avg = sum(len(t) for t in chunks_terms) / n or 1.0
    df: Counter = Counter()
    for terms in chunks_terms:
        for q in set(q_terms):
            if any(t.startswith(q) for t in set(terms)):
                df[q] += 1
    scores = []
    for terms in chunks_terms:
        tf = Counter()
        for t in terms:
            for q in q_terms:
                if t.startswith(q):
                    tf[q] += 1
        s = 0.0
        for q in set(q_terms):
            if not tf[q]:
                continue
            idf = math.log(1 + (n - df[q] + 0.5) / (df[q] + 0.5))
            s += idf * tf[q] * (k1 + 1) / (tf[q] + k1 * (1 - b + b * len(terms) / avg))
        scores.append(s)
    return scores


def _iso(v: Any) -> str:
    if isinstance(v, _dt.datetime):
        return v.astimezone(_dt.timezone.utc).isoformat()
    return str(v or "")


class Retriever:
    def __init__(self, platform: Any, config: AIConfig, provider: Any = None):
        self.platform = platform
        self.config = config
        self.provider = provider

    # -------------------------------------------------------------- docs --
    def document_chunks(self, namespace: str, doc_id: str, *, updated_at: Any = None) -> list[RetrievedChunk]:
        doc = self.platform.search.get(namespace, doc_id)
        if doc is None:
            return []
        return self.chunk_document(namespace, doc.doc_id, doc.title, doc.body, doc.fields, updated_at)

    def chunk_document(self, namespace: str, doc_id: str, title: str, body: str, fields: dict | None,
                       updated_at: Any = None) -> list[RetrievedChunk]:
        fields = dict(fields or {})
        url = str(fields.get("url") or (doc_id if str(doc_id).startswith(("http://", "https://")) else ""))
        retrieved = _iso(fields.get("retrieved_at") or fields.get("fetched_at") or updated_at)
        personal = (_truthy(fields.get("personal_data")) or str(fields.get("data_class", "")).lower() == "personal"
                    or namespace in self.config.personal_namespaces)
        rel = fields.get("reliability")
        try:
            rel = float(rel) if rel is not None else NAMESPACE_RELIABILITY.get(namespace)
        except (TypeError, ValueError):
            rel = NAMESPACE_RELIABILITY.get(namespace)
        text = body or ""
        out = []
        for ch in chunk_text(text, self.config.chunk_tokens, self.config.chunk_overlap):
            out.append(RetrievedChunk(stable_chunk_id(namespace, doc_id, ch), namespace, doc_id, title or "", url,
                                      retrieved, ch.text, ch.start, ch.end, fields, personal_data=personal,
                                      reliability=rel))
        if not out and title:
            out.append(RetrievedChunk(stable_chunk_id(namespace, doc_id, chunk_text(title)[0]), namespace, doc_id,
                                      title, url, retrieved, title, 0, 0, fields, personal_data=personal,
                                      reliability=rel))
        return out

    # ---------------------------------------------------------- retrieve --
    def retrieve(self, question: str, *, namespaces: Sequence[str] | None = None,
                 filters: dict[str, Any] | None = None, query: str | Node | None = None, top_k: int | None = None,
                 doc_ids: Iterable[Any] | None = None, max_docs: int = 20, max_per_doc: int = 3,
                 cancel: CancelToken | None = None, can_embed: Callable[[RetrievedChunk], bool] | None = None
                 ) -> RetrievalResult:
        top_k = top_k or self.config.top_k
        kws, phrases = extract_keywords(question)
        q_terms = [_stem(t) for k in kws for t in _norm_terms(k)] + [t for p in phrases for t in _norm_terms(p)]
        q_terms = list(dict.fromkeys(t for t in q_terms if t not in QSTOP))
        candidates: list[tuple[RetrievedChunk, int]] = []      # (chunk, doc rank)
        total = 0
        query_str = ""
        if doc_ids:
            for rank, ref in enumerate(doc_ids):
                ns, did = (ref if isinstance(ref, (tuple, list)) else str(ref).split(":", 1))
                for c in self.document_chunks(ns, did):
                    candidates.append((c, rank))
            total = len({(c.namespace, c.doc_id) for c, _ in candidates})
            query_str = ""
        else:
            ast: Node | None
            if query is not None:
                ast = parse_query(query) if isinstance(query, str) else query
            else:
                ast = keyword_query(question)
            if ast is None:
                return RetrievalResult([], "", kws, 0, 0.0)
            query_str = to_query_string(ast)
            ns = list(namespaces) if namespaces else None
            res = self.platform.search.search(ast, namespaces=ns, filters=filters or None, limit=max_docs)
            total = res.total
            for rank, hit in enumerate(res.items):
                if cancel is not None:
                    cancel.raise_if_cancelled()
                for c in self._hit_chunks(hit):
                    c.scores["doc"] = hit.score
                    candidates.append((c, rank))
        if not candidates:
            return RetrievalResult([], query_str, kws, total, 0.0)
        chunks = [c for c, _ in candidates]
        terms = [_norm_terms(c.title + " " + c.text) for c in chunks]
        bm = _bm25(terms, q_terms)
        for c, s in zip(chunks, bm):
            c.scores["bm25"] = s
        # rankings
        lex_rank = {id(c): r for r, c in enumerate(sorted(chunks, key=lambda c: -c.scores["bm25"]))}
        doc_rank = {id(c): r for c, r in candidates}
        vec_rank: dict[int, int] = {}
        emb_used, emb_err = False, ""
        if self._embeddings_enabled():
            try:
                sims = self._vector_scores(question, chunks, can_embed)
                if sims:
                    emb_used = True
                    for c in chunks:
                        if id(c) in sims:
                            c.scores["vector"] = sims[id(c)]
                    ordered = sorted((c for c in chunks if id(c) in sims), key=lambda c: -sims[id(c)])
                    vec_rank = {id(c): r for r, c in enumerate(ordered)}
            except Exception as e:  # noqa: BLE001 - vectors are an optional signal
                emb_err = str(e) or type(e).__name__
                log.warning("embedding retrieval failed: %s", emb_err)
        K = 60.0
        for ci, c in enumerate(chunks):
            fused = 1.0 / (K + lex_rank[id(c)]) + 0.5 / (K + doc_rank[id(c)])
            weight_max = 1.0 / K + 0.5 / K
            if vec_rank:
                if id(c) in vec_rank:
                    fused += 1.0 / (K + vec_rank[id(c)])
                weight_max += 1.0 / K
            cov = self._coverage(terms[ci], q_terms)
            c.scores["term_coverage"] = cov
            c.scores["fused"] = fused / weight_max
            if q_terms and c.scores["bm25"] <= 0 and not c.scores.get("vector"):
                c.score = 0.0
            else:
                c.score = c.scores["fused"] * (0.5 + 0.5 * cov) if q_terms else c.scores["fused"]
        ranked = sorted(chunks, key=lambda c: (-c.score, c.namespace, c.doc_id, c.start))
        picked: list[RetrievedChunk] = []
        per_doc: Counter = Counter()
        seen_text: set[str] = set()
        for c in ranked:
            if len(picked) >= top_k:
                break
            if q_terms and c.score <= 0:
                continue
            key = (c.namespace, c.doc_id)
            if per_doc[key] >= max_per_doc:
                continue
            h = content_hash(c.text)
            if h in seen_text:
                continue
            seen_text.add(h)
            per_doc[key] += 1
            picked.append(c)
        found = set()
        for c in picked:
            toks = set(_norm_terms(c.title + " " + c.text))
            found |= {q for q in q_terms if any(t.startswith(q) for t in toks)}
        coverage = (len(found) / len(q_terms)) if q_terms else (1.0 if picked else 0.0)
        return RetrievalResult(picked, query_str, kws, total, coverage, emb_used, emb_err)

    @staticmethod
    def _coverage(terms: list[str], q_terms: list[str]) -> float:
        if not q_terms:
            return 0.0
        toks = set(terms)
        return sum(1 for q in q_terms if any(t.startswith(q) for t in toks)) / len(q_terms)

    def _hit_chunks(self, hit: SearchHit) -> list[RetrievedChunk]:
        doc = self.platform.search.get(hit.namespace, hit.doc_id)
        if doc is None:
            return []
        return self.chunk_document(hit.namespace, doc.doc_id, doc.title, doc.body, doc.fields, hit.updated_at)

    # -------------------------------------------------------- embeddings --
    def _embeddings_enabled(self) -> bool:
        p = self.provider
        return bool(p is not None and getattr(p, "supports_embeddings", False) and self.config.embedding_model)

    def _vector_scores(self, question: str, chunks: list[RetrievedChunk],
                       can_embed: Callable[[RetrievedChunk], bool] | None) -> dict[int, float]:
        from .safety import redact_for_provider
        model = self.config.embedding_model
        allowed = [c for c in chunks if can_embed is None or can_embed(c)]
        if not allowed:
            return {}
        vecs = self.embeddings_for(allowed, model)
        qv = self.provider.embed([redact_for_provider(question)], model)[0]
        have = [c for c in allowed if c.chunk_id in vecs]
        sims = cosine_many(qv, [vecs[c.chunk_id] for c in have])
        return {id(c): max(0.0, s) for c, s in zip(have, sims)}

    def embeddings_for(self, chunks: list[RetrievedChunk], model: str, batch: int = 32) -> dict[str, list[float]]:
        """Return chunk_id -> vector, computing and caching missing / stale embeddings."""
        from sqlalchemy import select
        from .safety import redact_for_provider
        ids = list(dict.fromkeys(c.chunk_id for c in chunks))
        out: dict[str, list[float]] = {}
        hashes = {c.chunk_id: content_hash(c.text) for c in chunks}
        with self.platform.db.session_scope(readonly=True) as s:
            for i in range(0, len(ids), 500):
                rows = s.execute(select(AiEmbedding).where(AiEmbedding.model == model,
                                                           AiEmbedding.chunk_id.in_(ids[i:i + 500]))).scalars().all()
                for r in rows:
                    if r.content_hash == hashes.get(r.chunk_id):
                        out[r.chunk_id] = unpack_vector(r.vector)
        missing = [c for c in {c.chunk_id: c for c in chunks}.values() if c.chunk_id not in out]
        for i in range(0, len(missing), batch):
            part = missing[i:i + batch]
            vecs = self.provider.embed([redact_for_provider(c.text) for c in part], model)
            with self.platform.db.session_scope() as s:
                for c, v in zip(part, vecs):
                    out[c.chunk_id] = v
                    row = s.execute(select(AiEmbedding).where(AiEmbedding.model == model,
                                                              AiEmbedding.chunk_id == c.chunk_id)).scalar_one_or_none()
                    if row is None:
                        row = AiEmbedding(chunk_id=c.chunk_id, model=model)
                        s.add(row)
                    row.namespace, row.doc_id = c.namespace[:64], str(c.doc_id)[:512]
                    row.content_hash, row.dim, row.vector = hashes[c.chunk_id], len(v), pack_vector(v)
        return out
