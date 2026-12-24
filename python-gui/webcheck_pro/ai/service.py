"""``AIService`` – the AI features used by GUI, API and CLI.

Every generated statement is validated against the retrieved sources (see :mod:`.citations`); when no
model is configured, LLM features raise :class:`AINotConfigured` (deterministic features still work and
report ``llm_status``). Nothing is ever simulated.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import logging
import re
import threading
import time
from collections import deque
from typing import Any, Callable, Iterable, Sequence

from . import prompts
from .anomaly import detect, series_from_index
from .citations import INSUFFICIENT, content_words, validate_citations
from .confidence import score_confidence
from .config import AIConfig
from .consolidate import cluster_texts
from .entities import LLM_SCHEMA, extract_rules, merge_entities, validate_llm_entities
from .errors import (AIError, AIInvalidOutput, AINotConfigured, AIPrivacyRefused, AIRateLimited)
from .jsonutil import parse_and_validate
from .providers import ChatResult, LLMProvider, Message, build_provider
from .retrieval import NAMESPACE_RELIABILITY, RetrievedChunk, Retriever
from .safety import (contains_personal_identifiers, new_nonce, redact_for_provider, sanitize_output,
                     sanitize_untrusted, system_prompt, wrap_document)
from .streaming import CancelToken, as_cancel_token
from .tokens import TokenBudget, estimate_tokens

log = logging.getLogger(__name__)
NO_MODEL = "no model configured"


MIN_WORDS, MAX_WORDS = 20, 2000


def _clamp_words(n: Any, lo: int = MIN_WORDS, hi: int = MAX_WORDS) -> int:
    """Bound user-supplied answer lengths (they are formatted into prompts and drive output size)."""
    try:
        v = int(n)
    except (TypeError, ValueError):
        raise ValueError("max_words must be an integer") from None
    return max(lo, min(hi, v))


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


class _RequestBudget:
    """Sliding-window requests-per-minute limit + concurrency cap (shared per process)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._times: deque[float] = deque()

    def acquire(self, per_minute: float) -> None:
        with self._lock:
            now = time.monotonic()
            while self._times and now - self._times[0] > 60:
                self._times.popleft()
            if per_minute > 0 and len(self._times) >= per_minute:
                raise AIRateLimited(f"AI request budget of {per_minute:g}/minute exhausted; retry shortly")
            self._times.append(now)


_BUDGET = _RequestBudget()
_SEMAPHORES: dict[int, threading.BoundedSemaphore] = {}


class AIService:
    def __init__(self, platform: Any, *, provider: LLMProvider | None = None):
        self.platform = platform
        self._provider_override = provider
        self._provider: LLMProvider | None = None
        self._provider_key: tuple | None = None

    # ------------------------------------------------------------ setup --
    @property
    def config(self) -> AIConfig:
        return AIConfig.from_platform_config(self.platform.config)

    def provider(self, required: bool = True) -> LLMProvider | None:
        if self._provider_override is not None:
            return self._provider_override
        cfg = self.config
        key = (cfg.provider, cfg.model, cfg.base_url, cfg.api_key_secret, cfg.timeout)
        if self._provider is None or self._provider_key != key:
            try:
                self._provider = build_provider(cfg, self.platform)
                self._provider_key = key
            except AINotConfigured:
                self._provider = None
                if required:
                    raise
        return self._provider

    def retriever(self, provider: LLMProvider | None = None) -> Retriever:
        return Retriever(self.platform, self.config, provider)

    def _privacy_check(self, provider: LLMProvider, personal: bool) -> None:
        cfg = self.config
        if provider.is_local:
            return
        if not cfg.allow_cloud:
            raise AIPrivacyRefused(f"{provider.name} sends data off this machine; set ai.allow_cloud = true "
                                   "to permit cloud AI providers")
        if personal and cfg.privacy_mode == "local_only" and not cfg.allow_cloud_personal_data:
            raise AIPrivacyRefused("input contains personal data; privacy mode 'local_only' forbids sending it "
                                   f"to the cloud provider {provider.name} (use a local model, or an admin may set "
                                   "connectors.ai.allow_cloud_personal_data = true)")

    def _can_send(self, provider: LLMProvider | None) -> Callable[[RetrievedChunk], bool]:
        def ok(c: RetrievedChunk) -> bool:
            if provider is None:
                return False
            try:
                self._privacy_check(provider, c.personal_data)
                return True
            except AIPrivacyRefused:
                return False
        return ok

    # -------------------------------------------------------------- llm --
    def _llm(self, op: str, system: str, user: str, *, personal: bool, actor: str = "system",
             json_schema: dict | None = None, max_tokens: int | None = None, stream: bool = False,
             on_delta: Callable[[str], None] | None = None, cancel: CancelToken | None = None,
             n_sources: int = 0, audit_text: str = "") -> ChatResult:
        provider = self.provider()
        self._privacy_check(provider, personal)
        cfg = self.config
        user = redact_for_provider(user)
        budget = cfg.max_context_tokens - (max_tokens or cfg.max_output_tokens)
        if estimate_tokens(system) + estimate_tokens(user) > max(256, budget) and provider.is_local:
            log.info("prompt for %s exceeds the configured context budget; the model may truncate it", op)
        _BUDGET.acquire(cfg.requests_per_minute)
        sem = _SEMAPHORES.setdefault(max(1, cfg.max_concurrent), threading.BoundedSemaphore(max(1, cfg.max_concurrent)))
        t0 = time.monotonic()
        err = ""
        res: ChatResult | None = None
        with sem:
            try:
                res = provider.chat([Message("user", user)], system=system, max_tokens=max_tokens, stream=stream,
                                    on_delta=on_delta, cancel=cancel, json_schema=json_schema)
                return res
            except AIError as e:
                err = f"{type(e).__name__}: {e}"
                raise
            finally:
                details: dict[str, Any] = {
                    "provider": provider.name, "model": provider.model, "local": provider.is_local,
                    "personal_data": personal, "n_sources": n_sources, "stream": stream,
                    "latency_s": round(time.monotonic() - t0, 3),
                    "prompt_sha256": hashlib.sha256((system + "\x00" + user).encode("utf-8")).hexdigest(),
                    "prompt_tokens_est": estimate_tokens(system) + estimate_tokens(user)}
                if res is not None:
                    details.update(res.usage.to_dict(), stop_reason=res.stop_reason, truncated=res.truncated,
                                   response_chars=len(res.text))
                if err:
                    details["error"] = err[:300]
                if audit_text and not personal:
                    details["input"] = redact_for_provider(audit_text)[:300]
                try:
                    self.platform.audit.record(actor, f"ai.{op}", "ai_model", f"{provider.name}:{provider.model}",
                                               details)
                except Exception:  # noqa: BLE001 - auditing must not break the feature
                    log.exception("audit record failed")

    @staticmethod
    def _sources_block(chunks: Sequence[RetrievedChunk], nonce: str, budget: TokenBudget | None = None
                       ) -> tuple[str, list[RetrievedChunk]]:
        parts, used = [], []
        for i, c in enumerate(chunks, 1):
            block = wrap_document(i, c.text, nonce, title=c.title, source=c.url or f"{c.namespace}:{c.doc_id}",
                                  retrieved_at=c.retrieved_at)
            if budget is not None and not budget.take(block):
                break
            parts.append(block)
            used.append(c)
        return "\n\n".join(parts), used

    def _context_budget(self, extra: int = 600) -> TokenBudget:
        cfg = self.config
        return TokenBudget(max(400, cfg.max_context_tokens - cfg.max_output_tokens - extra))

    @staticmethod
    def _citation_list(chunks: Sequence[RetrievedChunk], ids: Iterable[int]) -> list[dict[str, Any]]:
        out = []
        for i in sorted(set(ids)):
            if 1 <= i <= len(chunks):
                out.append({"id": i, **chunks[i - 1].to_dict()})
        return out

    @staticmethod
    def _agreement(report: Any, chunks: Sequence[RetrievedChunk]) -> float:
        claims = [s for s in report.sentences if s.claim and s.citations]
        if not claims:
            return 0.0
        vals = []
        for s in claims:
            docs = {(chunks[i - 1].namespace, chunks[i - 1].doc_id) for i in s.citations if 1 <= i <= len(chunks)}
            vals.append(min(1.0, len(docs) / 2))
        return sum(vals) / len(vals)

    def _confidence(self, report: Any, chunks: Sequence[RetrievedChunk], term_coverage: float) -> dict[str, Any]:
        cited = [chunks[i - 1] for i in report.cited_ids if 1 <= i <= len(chunks)]
        mean_score = (sum(c.score for c in chunks) / len(chunks)) if chunks else 0.0
        rel = [c.reliability if c.reliability is not None else 0.5 for c in cited]
        return score_confidence(retrieval=0.7 * term_coverage + 0.3 * min(1.0, mean_score),
                                citation_coverage=report.coverage, reliabilities=rel,
                                agreement=self._agreement(report, chunks), support=report.mean_support if cited else None,
                                invalid_citations=len(report.invalid_ids))

    @staticmethod
    def _empty_confidence(reason: str) -> dict[str, Any]:
        c = score_confidence(retrieval=0, citation_coverage=0, reliabilities=[], agreement=0)
        c["explanation"] = reason
        return c

    # ----------------------------------------------------------- status --
    def status(self) -> dict[str, Any]:
        from .vectors import HAVE_NUMPY
        cfg = self.config
        out: dict[str, Any] = {"configured": cfg.configured, "provider": cfg.provider or None, "model": cfg.model or None,
                               "base_url": cfg.base_url or None, "local": cfg.is_local if cfg.provider else None,
                               "privacy_mode": cfg.privacy_mode, "allow_cloud": cfg.allow_cloud,
                               "allow_cloud_personal_data": cfg.allow_cloud_personal_data,
                               "embedding_model": cfg.embedding_model or None, "numpy": HAVE_NUMPY,
                               "problems": cfg.problems(), "health": None}
        if not cfg.configured:
            probs = cfg.problems()
            out["message"] = "; ".join(probs) if probs and probs[0].startswith(NO_MODEL) else NO_MODEL
            return out
        try:
            p = self.provider()
        except AINotConfigured as e:
            out["configured"] = False
            out["message"] = str(e)
            return out
        out["health"] = p.health()
        out["message"] = out["health"].get("message", "")
        return out

    # -------------------------------------------------------------- ask --
    def ask(self, question: str, scope: dict | None = None, *, stream: bool = False,
            on_delta: Callable[[str], None] | None = None, cancel: Any = None, actor: str = "system",
            progress: Callable[[float, str], None] | None = None, max_words: int = 250) -> dict[str, Any]:
        """Citation-backed answer over indexed documents.
        ``scope``: ``{"namespaces": [...], "filters": {...}, "doc_ids": ["ns:id", ...], "query": "..."}``."""
        question = (question or "").strip()
        max_words = _clamp_words(max_words)
        if not question:
            raise ValueError("question is empty")
        if len(question) > 4000:
            raise ValueError("question too long (max 4000 characters)")
        token = as_cancel_token(cancel)
        provider = self.provider()
        scope = dict(scope or {})
        if scope.get("workspace_id"):
            scope.setdefault("filters", {})["workspace"] = str(scope["workspace_id"])
        _p(progress, 0.1, "retrieving evidence")
        rr = self.retriever(provider).retrieve(question, namespaces=scope.get("namespaces") or None,
                                               filters=scope.get("filters"), query=scope.get("query"),
                                               doc_ids=scope.get("doc_ids"), top_k=scope.get("top_k"), cancel=token,
                                               can_embed=self._can_send(provider))
        base = {"question": question, "query_used": rr.query, "keywords": rr.keywords, "total_hits": rr.total_hits,
                "provider": provider.name, "model": provider.model, "embeddings_used": rr.embeddings_used}
        if rr.empty:
            return {**base, "answer": f"{INSUFFICIENT}: no indexed documents match the question.", "citations": [],
                    "sources": [], "insufficient_evidence": True, "unsupported_sentences": [],
                    "invalid_citation_ids": [], "personal_data": False,
                    "confidence": self._empty_confidence("no evidence retrieved")}
        nonce = new_nonce()
        block, used = self._sources_block(rr.chunks, nonce, self._context_budget(estimate_tokens(question) + 600))
        personal = any(c.personal_data for c in used)
        sys_p = system_prompt(prompts.ASK.format(max_words=max_words), nonce)
        user = f"Sources:\n{block}\n\nQuestion: {sanitize_untrusted(question)}"
        _p(progress, 0.4, f"asking {provider.name}:{provider.model}")
        res = self._llm("ask", sys_p, user, personal=personal, actor=actor, stream=stream, on_delta=on_delta,
                        cancel=token, n_sources=len(used), audit_text=question)
        _p(progress, 0.9, "validating citations")
        report = validate_citations(sanitize_output(res.text), {i: c.title + " " + c.text for i, c in enumerate(used, 1)})
        conf = self._confidence(report, used, rr.term_coverage) if not report.insufficient else \
            self._empty_confidence("the model found the evidence insufficient or produced no cited claims")
        return {**base, "answer": report.text, "citations": self._citation_list(used, report.cited_ids),
                "sources": [{"id": i, **c.to_dict()} for i, c in enumerate(used, 1)],
                "insufficient_evidence": report.insufficient, "unsupported_sentences": report.unsupported,
                "weakly_supported_sentences": report.weak, "invalid_citation_ids": report.invalid_ids,
                "personal_data": personal, "confidence": conf, "usage": res.usage.to_dict(),
                "truncated": res.truncated, "citation_check": report.to_dict()}

    # ------------------------------------------------------ nl -> query --
    NL_SCHEMA = {"type": "object", "additionalProperties": False,
                 "required": ["query", "namespaces", "filters", "explanation"],
                 "properties": {"query": {"type": "string", "minLength": 1, "maxLength": 500},
                                "namespaces": {"type": "array", "maxItems": 10, "items": {"type": "string"}},
                                "filters": {"type": "object", "additionalProperties": {"type": "string",
                                                                                       "maxLength": 200}},
                                "explanation": {"type": "string", "maxLength": 1000}}}

    def validate_nl_query(self, raw: str, known_namespaces: Sequence[str]) -> dict[str, Any]:
        """Parse + validate model output for :meth:`nl_to_query`; raises :class:`AIInvalidOutput`."""
        obj = parse_and_validate(raw, self.NL_SCHEMA)
        bad_ns = [n for n in obj["namespaces"] if n not in known_namespaces]
        probs = [f"unknown namespace {n!r}" for n in bad_ns]
        for k in obj["filters"]:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,63}", k):
                probs.append(f"invalid filter field {k!r}")
        q = obj["query"].strip()
        if "\n" in q or "\x00" in q:
            probs.append("query must be a single line")
        dialect = "platform"
        ast = None
        try:
            from ..analysis.query import parse as aparse, to_platform_ast  # type: ignore
            pq = aparse(q)
            ast, dialect, relaxed = to_platform_ast(pq.ast), "analysis", pq.has_post_filters
            normalized = pq.normalized
        except ImportError:
            from ..platform.search import parse_query, to_query_string
            try:
                ast = parse_query(q)
                normalized, relaxed = to_query_string(ast), False
            except Exception as e:  # noqa: BLE001
                probs.append(f"query does not parse: {e}")
        except Exception as e:  # noqa: BLE001 - analysis QueryError etc.
            probs.append(f"query does not parse: {e}")
        if probs:
            raise AIInvalidOutput("generated query rejected: " + "; ".join(probs), raw=raw[:2000], problems=probs)
        from ..platform.search import MatchAll
        if isinstance(ast, MatchAll):
            raise AIInvalidOutput("generated query matches everything", raw=raw[:2000])
        return {"query": q, "normalized": normalized, "namespaces": obj["namespaces"], "filters": obj["filters"],
                "explanation": sanitize_output(obj["explanation"]), "dialect": dialect, "relaxed_post_filters": relaxed,
                "_ast": ast}

    def nl_to_query(self, text: str, *, execute: bool = True, limit: int = 20, actor: str = "system",
                    namespaces: Sequence[str] | None = None) -> dict[str, Any]:
        text = (text or "").strip()
        if not text:
            raise ValueError("request is empty")
        known = list(namespaces or self.config.namespaces)
        fields = "host, url, lang, tags, severity, cve, cwe, vendor, product, country, city, industry, source"
        extra = ""
        try:
            import importlib
            importlib.import_module("webcheck_pro.analysis.query")
            extra = ("; also field>value / field:[a TO b] ranges, \"a b\"~5 proximity, near:(lat,lon,10km) geo, "
                     "verified:true, sort:field")
        except ImportError:
            pass
        nonce = new_nonce()
        sys_p = system_prompt(prompts.NL_QUERY.format(fields=fields, namespaces=", ".join(known), extra=extra), nonce)
        user = f"Request: {sanitize_untrusted(text)}"
        last: AIInvalidOutput | None = None
        for attempt in range(2):
            try:
                res = self._llm("nl_query", sys_p, user, personal=False, actor=actor, json_schema=self.NL_SCHEMA,
                                max_tokens=400, audit_text=text)
                q = self.validate_nl_query(res.text, known)
                break
            except AIInvalidOutput as e:
                last = e
                user = (f"Request: {sanitize_untrusted(text)}\n\nYour previous output was rejected: "
                        f"{'; '.join(e.problems[:5]) or str(e)}. Return only the JSON object.")
        else:
            raise last  # type: ignore[misc]
        ast = q.pop("_ast")
        out = {**q, "request": text, "query_used": q["query"], "results": None, "total": None}
        if execute:
            res2 = self.platform.search.search(ast, namespaces=q["namespaces"] or None, filters=q["filters"] or None,
                                               limit=limit)
            out["total"] = res2.total
            out["results"] = [{"namespace": h.namespace, "doc_id": h.doc_id, "title": h.title, "snippet": h.snippet,
                               "score": h.score, "fields": h.fields} for h in res2.items]
        return out

    # -------------------------------------------------------- summarize --
    def summarize(self, doc_ids: Sequence[Any] | None = None, text: str | None = None, *, title: str = "",
                  max_words: int = 200, personal_data: bool | None = None, actor: str = "system", cancel: Any = None,
                  progress: Callable[[float, str], None] | None = None) -> dict[str, Any]:
        token = as_cancel_token(cancel)
        max_words = _clamp_words(max_words)
        provider = self.provider()
        r = self.retriever(None)
        chunks: list[RetrievedChunk] = []
        if doc_ids:
            for ref in doc_ids:
                ns, did = ref if isinstance(ref, (tuple, list)) else str(ref).split(":", 1)
                got = r.document_chunks(ns, did)
                if not got:
                    raise ValueError(f"document {ns}:{did} not found in the index")
                chunks += got
        if text:
            did = "text-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
            got = r.chunk_document("inline", did, title, text, {"personal_data": bool(personal_data)})
            chunks += got
        if not chunks:
            raise ValueError("nothing to summarise (give doc_ids or text)")
        personal = bool(personal_data) or any(c.personal_data for c in chunks) or \
            (personal_data is None and contains_personal_identifiers(text or ""))
        sources = {i: c.text for i, c in enumerate(chunks, 1)}
        budget_tokens = self._context_budget(800).total
        nonce = new_nonce()
        total = sum(estimate_tokens(c.text) + 40 for c in chunks)
        usage = {"input_tokens": 0, "output_tokens": 0}

        def run(op: str, sys_p: str, user: str, n: int) -> str:
            res = self._llm(op, sys_p, user, personal=personal, actor=actor, cancel=token, n_sources=n)
            usage["input_tokens"] += res.usage.input_tokens
            usage["output_tokens"] += res.usage.output_tokens
            return sanitize_output(res.text)
        method = "single"
        if total <= budget_tokens:
            _p(progress, 0.3, "summarising")
            blocks = "\n\n".join(wrap_document(i, c.text, nonce, title=c.title) for i, c in enumerate(chunks, 1))
            out = run("summarize", system_prompt(prompts.SUMMARIZE.format(max_words=max_words), nonce),
                      f"Passages:\n{blocks}", len(chunks))
        else:
            method = "map_reduce"
            groups, cur, cur_t = [], [], 0
            for i, c in enumerate(chunks, 1):
                t = estimate_tokens(c.text) + 40
                if cur and cur_t + t > budget_tokens:
                    groups.append(cur)
                    cur, cur_t = [], 0
                cur.append(i)
                cur_t += t
            if cur:
                groups.append(cur)
            partials = []
            for gi, g in enumerate(groups):
                if token is not None:
                    token.raise_if_cancelled()
                _p(progress, 0.1 + 0.7 * gi / len(groups), f"map {gi + 1}/{len(groups)}")
                blocks = "\n\n".join(wrap_document(i, sources[i], nonce, title=chunks[i - 1].title) for i in g)
                part = run("summarize.map", system_prompt(prompts.SUMMARIZE.format(max_words=max(80, max_words // 2)),
                                                          nonce), f"Passages:\n{blocks}", len(g))
                rep = validate_citations(part, {i: sources[i] for i in g})
                if not rep.insufficient:
                    partials.append(rep.text)
            if not partials:
                out = f"{INSUFFICIENT}: no passage yielded a cited summary."
            else:
                _p(progress, 0.85, "reduce")
                blocks = "\n\n".join(wrap_document(k, p, nonce, title="partial summary")
                                     for k, p in enumerate(partials, 1))
                out = run("summarize.reduce", system_prompt(prompts.REDUCE.format(max_words=max_words), nonce),
                          f"Partial summaries:\n{blocks}", len(partials))
        rep = validate_citations(out, sources)
        conf = self._confidence(rep, chunks, 1.0) if not rep.insufficient else self._empty_confidence("no cited content")
        return {"summary": rep.text, "method": method, "citations": self._citation_list(chunks, rep.cited_ids),
                "chunks": len(chunks), "unsupported_sentences": rep.unsupported, "invalid_citation_ids": rep.invalid_ids,
                "insufficient_evidence": rep.insufficient, "confidence": conf, "personal_data": personal,
                "provider": provider.name, "model": provider.model, "usage": usage}

    # ------------------------------------------------------- entities --
    def extract_entities(self, text: str | None = None, doc: Any = None, *, use_llm: bool | None = None,
                         actor: str = "system") -> dict[str, Any]:
        source = None
        personal_doc = False
        if doc is not None:
            ns, did = doc if isinstance(doc, (tuple, list)) else str(doc).split(":", 1)
            d = self.platform.search.get(ns, did)
            if d is None:
                raise ValueError(f"document {ns}:{did} not found in the index")
            text = (d.title + "\n" + d.body) if d.title else d.body
            source = {"namespace": ns, "doc_id": did}
            personal_doc = str(d.fields.get("personal_data", "")).lower() in ("1", "true", "yes")
        text = text or ""
        rule_ents = extract_rules(text)
        llm_ents, rejected, status, used = [], [], "", False
        provider = self.provider(required=False)
        if use_llm is False:
            status = "disabled"
        elif provider is None:
            status = NO_MODEL
            if use_llm:
                raise AINotConfigured(NO_MODEL + ": " + "; ".join(self.config.problems()))
        else:
            nonce = new_nonce()
            personal = personal_doc or any(e.personal_data for e in rule_ents) or contains_personal_identifiers(text)
            try:
                res = self._llm("extract_entities", system_prompt(prompts.ENTITIES, nonce),
                                wrap_document(1, text[:60_000], nonce), personal=personal, actor=actor,
                                json_schema=LLM_SCHEMA, max_tokens=1500)
                obj = parse_and_validate(res.text, LLM_SCHEMA)
                llm_ents, rejected = validate_llm_entities(obj["entities"], text)
                used, status = True, "ok"
            except AIInvalidOutput as e:
                status = f"llm output rejected: {e}"
            except AIPrivacyRefused as e:
                status = f"llm skipped: {e}"
        ents = merge_entities(rule_ents, llm_ents)
        return {"entities": [e.to_dict() for e in ents], "llm_used": used, "llm_status": status,
                "rejected": rejected, "source": source,
                "personal_data": any(e.personal_data for e in ents)}

    # ---------------------------------------------------------- report --
    def generate_report(self, topic: str | None = None, workspace_id: str | None = None, *,
                        namespaces: Sequence[str] | None = None, max_words: int = 700, save: bool = True,
                        actor: str = "system", cancel: Any = None,
                        progress: Callable[[float, str], None] | None = None) -> dict[str, Any]:
        if not (topic or workspace_id):
            raise ValueError("give a topic or a workspace_id")
        max_words = _clamp_words(max_words, hi=3000)
        token = as_cancel_token(cancel)
        provider = self.provider()
        filters = {"workspace": str(workspace_id)} if workspace_id else None
        question = topic or ""
        _p(progress, 0.1, "retrieving evidence")
        rr = self.retriever(provider).retrieve(question, namespaces=namespaces, filters=filters,
                                               query="workspace:" + str(workspace_id) if (workspace_id and not topic) else None,
                                               top_k=max(12, self.config.top_k * 2), max_docs=40, cancel=token,
                                               can_embed=self._can_send(provider))
        title = f"Research report: {topic or 'workspace ' + str(workspace_id)}"
        report: dict[str, Any] = {"kind": "ai_report", "title": title, "topic": topic or "",
                                  "workspace_id": workspace_id or "", "generated_at": _now(),
                                  "provider": provider.name, "model": provider.model, "query_used": rr.query}
        if rr.empty:
            report.update(sections=[], citations=[], sources=[], insufficient_evidence=True, personal_data=False,
                          markdown=f"# {title}\n\n{INSUFFICIENT}: no indexed documents match the topic.\n",
                          confidence=self._empty_confidence("no evidence retrieved"), unsupported_sentences=[])
            return report
        nonce = new_nonce()
        block, used = self._sources_block(rr.chunks, nonce, self._context_budget(900))
        personal = any(c.personal_data for c in used)
        _p(progress, 0.4, "writing report")
        res = self._llm("report", system_prompt(prompts.REPORT.format(max_words=max_words), nonce),
                        f"Sources:\n{block}\n\nTopic: {sanitize_untrusted(question or 'the workspace contents')}",
                        personal=personal, actor=actor, cancel=token, n_sources=len(used),
                        max_tokens=max(self.config.max_output_tokens, 1500), audit_text=question)
        rep = validate_citations(sanitize_output(res.text), {i: c.title + " " + c.text for i, c in enumerate(used, 1)})
        sections = split_sections(rep.text)
        conf = self._confidence(rep, used, rr.term_coverage) if not rep.insufficient else \
            self._empty_confidence("no cited claims")
        sources = [{"id": i, **c.to_dict()} for i, c in enumerate(used, 1)]
        report.update(sections=sections, citations=self._citation_list(used, rep.cited_ids), sources=sources,
                      insufficient_evidence=rep.insufficient, unsupported_sentences=rep.unsupported,
                      invalid_citation_ids=rep.invalid_ids, personal_data=personal, confidence=conf,
                      usage=res.usage.to_dict())
        report["markdown"] = report_to_markdown(report)
        if save:
            from .models import AiReport
            with self.platform.db.session_scope() as s:
                row = AiReport(title=title[:500], topic=topic or "", workspace_id=str(workspace_id or "")[:100],
                               provider=provider.name, model=provider.model[:200], created_by=actor[:200],
                               personal_data=personal, content={k: v for k, v in report.items() if k != "markdown"})
                s.add(row)
                s.flush()
                report["id"] = row.id
                self.platform.audit.record(actor, "ai.report.save", "ai_report", row.id, {"title": title[:200]},
                                           session=s)
        _p(progress, 1.0, "done")
        return report

    def export_report(self, report: dict[str, Any], fmt: str, dest: Any = None) -> bytes | None:
        """Export a generated report: ``md``/``json`` natively, ``pdf``/``xlsx``/``csv`` via
        :mod:`webcheck_pro.exports` (when installed)."""
        import json
        fmt = fmt.lower().lstrip(".")
        if fmt in ("md", "markdown"):
            data = report_to_markdown(report).encode("utf-8")
        elif fmt == "json" and dest is None:
            data = json.dumps({k: v for k, v in report.items()}, indent=2, default=str).encode("utf-8")
        else:
            try:
                from .. import exports
            except ImportError:
                raise AIError(f"format {fmt!r} needs the webcheck_pro.exports package") from None
            register_export_adapter()
            return exports.export_report(report, fmt, dest, kind="ai_report", title=report.get("title"))
        if dest is None:
            return data
        if hasattr(dest, "write"):
            dest.write(data)
            return None
        from pathlib import Path
        Path(dest).write_bytes(data)
        return None

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        from sqlalchemy import select
        from .models import AiReport
        with self.platform.db.session_scope(readonly=True) as s:
            rows = s.execute(select(AiReport).order_by(AiReport.created_at.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "title": r.title, "topic": r.topic, "workspace_id": r.workspace_id,
                     "model": r.model, "created_by": r.created_by, "created_at": r.created_at.isoformat()} for r in rows]

    # ------------------------------------------------------ fact check --
    FC_SCHEMA = {"type": "object", "additionalProperties": False, "required": ["assessments"],
                 "properties": {"assessments": {"type": "array", "maxItems": 50, "items": {
                     "type": "object", "additionalProperties": False,
                     "required": ["source", "verdict", "quote", "rationale"],
                     "properties": {"source": {"type": "integer", "minimum": 1},
                                    "verdict": {"type": "string", "enum": ["supports", "refutes", "insufficient"]},
                                    "quote": {"type": "string", "maxLength": 600},
                                    "rationale": {"type": "string", "maxLength": 1000}}}}}}

    def fact_check(self, claim: str, scope: dict | None = None, *, actor: str = "system", cancel: Any = None,
                   max_sources: int = 6) -> dict[str, Any]:
        claim = (claim or "").strip()
        if not claim:
            raise ValueError("claim is empty")
        token = as_cancel_token(cancel)
        provider = self.provider()
        scope = dict(scope or {})
        rr = self.retriever(provider).retrieve(claim, namespaces=scope.get("namespaces"), filters=scope.get("filters"),
                                               doc_ids=scope.get("doc_ids"), top_k=max_sources * 2, max_per_doc=2,
                                               cancel=token, can_embed=self._can_send(provider))
        # one source = one document (its best chunks)
        docs: dict[tuple[str, str], list[RetrievedChunk]] = {}
        for c in rr.chunks:
            docs.setdefault((c.namespace, c.doc_id), []).append(c)
        groups = list(docs.values())[:max_sources]
        base = {"claim": claim, "query_used": rr.query, "provider": provider.name, "model": provider.model}
        if not groups:
            return {**base, "verdict": "insufficient", "assessments": [], "aggregate": {"support": 0, "refute": 0},
                    "confidence": self._empty_confidence("no evidence retrieved")}
        nonce = new_nonce()
        texts = ["\n…\n".join(c.text for c in g) for g in groups]
        block = "\n\n".join(wrap_document(i, t, nonce, title=g[0].title, source=g[0].url or g[0].doc_id)
                            for i, (t, g) in enumerate(zip(texts, groups), 1))
        personal = any(c.personal_data for g in groups for c in g)
        res = self._llm("fact_check", system_prompt(prompts.FACT_CHECK, nonce),
                        f"Sources:\n{block}\n\nClaim: {sanitize_untrusted(claim)}", personal=personal, actor=actor,
                        json_schema=self.FC_SCHEMA, cancel=token, n_sources=len(groups), audit_text=claim)
        obj = parse_and_validate(res.text, self.FC_SCHEMA)
        by_src: dict[int, dict] = {}
        for a in obj["assessments"]:
            if 1 <= a["source"] <= len(groups) and a["source"] not in by_src:
                by_src[a["source"]] = a
        assessments = []
        sup = ref = 0.0
        domains_sup: set[str] = set()
        for i, g in enumerate(groups, 1):
            a = by_src.get(i, {"verdict": "insufficient", "quote": "", "rationale": "not assessed by the model"})
            verdict, quote, flags = a["verdict"], a["quote"].strip(), []
            if verdict != "insufficient" and not _quote_in(quote, texts[i - 1]):
                flags.append("quote_not_found_in_source")
                verdict = "insufficient"
            rel = g[0].reliability if g[0].reliability is not None else NAMESPACE_RELIABILITY.get(g[0].namespace, 0.5)
            if verdict == "supports":
                sup += rel
                domains_sup.add(_domain(g[0]))
            elif verdict == "refutes":
                ref += rel
            assessments.append({"source": i, **g[0].to_dict(), "verdict": verdict,
                                "quote": quote if verdict != "insufficient" else "",
                                "rationale": sanitize_output(a.get("rationale", ""))[:1000], "reliability": rel,
                                "flags": flags})
        if sup + ref < 0.5:
            verdict = "insufficient"
        elif sup >= 2 * ref:
            verdict = "supported"
        elif ref >= 2 * sup:
            verdict = "refuted"
        else:
            verdict = "conflicting"
        decided = [a for a in assessments if a["verdict"] != "insufficient"]
        agreement = abs(sup - ref) / (sup + ref) if sup + ref else 0.0
        conf = score_confidence(retrieval=rr.term_coverage, citation_coverage=len(decided) / len(assessments),
                                reliabilities=[a["reliability"] for a in decided], agreement=agreement)
        conf["independent_supporting_domains"] = len(domains_sup)
        return {**base, "verdict": verdict, "assessments": assessments,
                "aggregate": {"support": round(sup, 4), "refute": round(ref, 4)}, "confidence": conf,
                "personal_data": personal}

    def fact_check_job(self, claim: str, scope: dict | None = None, *, actor: str = "system", cancel: Any = None,
                       progress: Callable[[float, str], None] | None = None) -> dict[str, Any]:
        _p(progress, 0.1, "fact checking")
        return self.fact_check(claim, scope, actor=actor, cancel=cancel)

    # ---------------------------------------------------- consolidation --
    def consolidate(self, items: Sequence[Any], *, use_llm: bool | None = None, actor: str = "system",
                    max_hamming: int = 10, min_jaccard: float = 0.6) -> dict[str, Any]:
        """Cluster near-duplicate passages/facts. Items: strings or dicts with ``text`` (+ any source
        metadata, ``personal_data``). Each cluster cites all its members (1-based item numbers)."""
        norm = [{"text": it} if isinstance(it, str) else dict(it) for it in items]
        texts = [str(d.get("text", "")) for d in norm]
        clusters = cluster_texts(texts, max_hamming=max_hamming, min_jaccard=min_jaccard)
        provider = self.provider(required=False) if use_llm is not False else None
        if use_llm and provider is None:
            raise AINotConfigured(NO_MODEL)
        status = "ok" if provider else ("disabled" if use_llm is False else NO_MODEL)
        for cl in clusters:
            if len(cl.members) < 2 or provider is None:
                continue
            nonce = new_nonce()
            local_ids = {k: m for k, m in enumerate(cl.members, 1)}
            block = "\n\n".join(wrap_document(k, texts[m], nonce) for k, m in local_ids.items())
            personal = any(str(norm[m].get("personal_data", "")).lower() in ("1", "true", "yes") for m in cl.members)
            try:
                res = self._llm("consolidate", system_prompt(prompts.CONSOLIDATE, nonce), f"Passages:\n{block}",
                                personal=personal, actor=actor, max_tokens=400, n_sources=len(cl.members))
            except AIPrivacyRefused as e:
                status = f"llm skipped for some clusters: {e}"
                continue
            rep = validate_citations(sanitize_output(res.text), {k: texts[m] for k, m in local_ids.items()})
            if not rep.insufficient:
                stmt = re.sub(r"\[([\d,\s]+)\]", lambda mm: "[" + ", ".join(
                    str(local_ids[int(x)] + 1) for x in re.findall(r"\d+", mm.group(1)) if int(x) in local_ids) + "]",
                    rep.text)
                cl.statement, cl.method = stmt, "llm"
        return {"clusters": [dict(c.to_dict(), sources=[norm[m] for m in c.members]) for c in clusters],
                "duplicates_found": sum(1 for c in clusters if len(c.members) > 1), "llm_status": status}

    # --------------------------------------------------------- anomalies --
    def detect_anomalies(self, series: Sequence[Any] | None = None, scope: dict | None = None, *,
                         threshold: float = 3.5, window: int | None = None, explain: bool | None = None,
                         actor: str = "system") -> dict[str, Any]:
        scope = dict(scope or {})
        if series is None:
            ns = scope.get("namespace")
            if not ns:
                raise ValueError("give a series or scope={'namespace': ...}")
            series = series_from_index(self.platform, ns, days=int(scope.get("days", 90)),
                                       date_field=scope.get("date_field"))
        rep = detect(series, threshold=threshold, window=window)
        out = {**rep.to_dict(), "series_length": rep.n, "explanation": None, "explanation_kind": None,
               "llm_status": ""}
        provider = self.provider(required=False) if explain is not False else None
        if explain and provider is None:
            raise AINotConfigured(NO_MODEL)
        if not rep.anomalies:
            out["llm_status"] = "nothing to explain"
        elif provider is None:
            out["llm_status"] = "disabled" if explain is False else NO_MODEL
        else:
            metric = sanitize_untrusted(str(scope.get("metric") or scope.get("namespace") or "metric"), 200)
            facts = "\n".join(f"- {a.label}: value {a.value:g} vs median {a.expected:g} (robust z={a.to_dict()['score']}, "
                              f"{a.direction})" for a in rep.anomalies[:30])
            user = (f"Metric: {metric}\nSeries length: {rep.n}; median {rep.stats.get('median'):g}, "
                    f"MAD {rep.stats.get('mad'):g}; method {rep.method}, threshold {threshold}.\n"
                    f"Detected anomalies:\n{facts}")
            res = self._llm("anomaly_explain", system_prompt(prompts.ANOMALY.format(max_words=150), new_nonce()),
                            user, personal=False, actor=actor, max_tokens=500)
            out.update(explanation=sanitize_output(res.text), explanation_kind="model_hypothesis", llm_status="ok")
        return out


# ------------------------------------------------------------------ helpers --
def _p(progress: Callable[[float, str], None] | None, f: float, msg: str) -> None:
    if progress is not None:
        try:
            progress(f, msg)
        except TypeError:
            progress(f)  # type: ignore[call-arg]


def _ws(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip().lower().strip("\"'“”‘’")


def _quote_in(quote: str, text: str) -> bool:
    q = _ws(quote).rstrip(".…")
    return len(q) >= 8 and q in _ws(text)


def _domain(c: RetrievedChunk) -> str:
    import urllib.parse
    return (urllib.parse.urlsplit(c.url).hostname or c.namespace) if c.url else f"{c.namespace}:{c.doc_id}"


def split_sections(markdown: str) -> list[dict[str, Any]]:
    sections, cur = [], {"heading": "", "content": []}
    for line in markdown.splitlines():
        m = re.match(r"^#{1,3}\s+(.{1,200})$", line.strip())
        if m:
            if cur["heading"] or "".join(cur["content"]).strip():
                sections.append(cur)
            cur = {"heading": m.group(1).strip(), "content": []}
        else:
            cur["content"].append(line)
    if cur["heading"] or "".join(cur["content"]).strip():
        sections.append(cur)
    out = []
    for s in sections:
        body = "\n".join(s["content"]).strip()
        ids = sorted({int(x) for grp in re.findall(r"\[([\d,\s]+)\]", body) for x in re.findall(r"\d+", grp)})
        out.append({"heading": s["heading"], "content": body, "citations": ids})
    return out


def report_to_markdown(report: dict[str, Any]) -> str:
    lines = [f"# {report.get('title', 'Report')}", "",
             f"_Generated {report.get('generated_at', '')} by {report.get('provider', '')}:{report.get('model', '')}"
             f" – confidence {report.get('confidence', {}).get('score', 0):.2f} "
             f"({report.get('confidence', {}).get('level', '')})_", ""]
    for s in report.get("sections", []):
        if s.get("heading"):
            lines += [f"## {s['heading']}", ""]
        lines += [s.get("content", ""), ""]
    if report.get("unsupported_sentences"):
        lines += ["## Removed unsupported statements", ""] + [f"- {x}" for x in report["unsupported_sentences"]] + [""]
    lines += ["## Sources", ""]
    for src in report.get("sources", []):
        loc = src.get("url") or f"{src.get('namespace')}:{src.get('doc_id')}"
        lines.append(f"[{src['id']}] {src.get('title') or loc} – {loc} (retrieved {src.get('retrieved_at') or 'n/a'})")
    return "\n".join(lines).strip() + "\n"


_ADAPTER_DONE = False


def register_export_adapter() -> None:
    """Teach :mod:`webcheck_pro.exports` the ``ai_report`` kind (PDF/XLSX/CSV)."""
    global _ADAPTER_DONE
    if _ADAPTER_DONE:
        return
    try:
        from ..exports import register_adapter
        from ..exports.common import ReportDocument, TableSpec
    except ImportError:
        return

    def adapter(rep: Any, title: str | None = None, metadata: Any = None, **_: Any) -> Any:
        conf = rep.get("confidence", {})
        return ReportDocument(
            title=title or rep.get("title", "AI research report"), kind="ai_report",
            subtitle=rep.get("topic", ""),
            summary={"Model": f"{rep.get('provider')}:{rep.get('model')}", "Confidence": conf.get("score"),
                     "Confidence level": conf.get("level"), "Sources": len(rep.get("sources", [])),
                     "Insufficient evidence": rep.get("insufficient_evidence")},
            metadata=dict(metadata or {}),
            tables=[TableSpec("Sections", [{"heading": s["heading"], "content": s["content"],
                                            "citations": ", ".join(map(str, s["citations"]))}
                                           for s in rep.get("sections", [])], ["heading", "content", "citations"]),
                    TableSpec("Sources", [{k: s.get(k) for k in ("id", "title", "url", "namespace", "doc_id",
                                                                 "retrieved_at", "quote")}
                                          for s in rep.get("sources", [])],
                              ["id", "title", "url", "namespace", "doc_id", "retrieved_at", "quote"])],
            source=rep)
    register_adapter("ai_report", adapter)
    _ADAPTER_DONE = True
