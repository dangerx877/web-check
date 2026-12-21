"""AI-assisted research for WebCheck Pro: local-first LLM providers, citation-backed RAG over the
platform search index, summarisation, entity extraction, fact checking, consolidation, anomaly
detection and explainable confidence. See ``docs/AI.md``."""

from __future__ import annotations

from typing import Any

from .config import AIConfig
from .errors import (AICancelled, AIError, AIInvalidOutput, AINotConfigured, AIPrivacyRefused, AIProviderError,
                     AIRateLimited, AITimeout, AIUnsupported)
from .providers import (AnthropicProvider, ChatResult, LLMProvider, Message, OllamaProvider,
                        OpenAICompatibleProvider, build_provider)
from .service import AIService

__all__ = ["AIConfig", "AIService", "LLMProvider", "OllamaProvider", "OpenAICompatibleProvider", "AnthropicProvider",
           "Message", "ChatResult", "build_provider", "register", "AIError", "AINotConfigured", "AIPrivacyRefused",
           "AIProviderError", "AITimeout", "AICancelled", "AIUnsupported", "AIInvalidOutput", "AIRateLimited"]


def _job(method: str):
    def handler(ctx: Any, payload: dict) -> dict:
        from ..platform.jobs import PermanentJobError
        svc = AIService(ctx.platform)
        kw = dict(payload or {})
        kw.setdefault("actor", ctx.created_by or "system")
        try:
            return getattr(svc, method)(**kw, cancel=ctx.is_cancelled,
                                        progress=lambda f, m=None: ctx.progress(f, m))
        except (AINotConfigured, AIPrivacyRefused, AIInvalidOutput, ValueError, TypeError) as e:
            raise PermanentJobError(str(e)) from None
    handler.__doc__ = f"AI: {method}"
    return handler


def register(platform: Any) -> None:
    from ..platform.migrations import create_tables
    from .cli import register_commands
    from .models import AiEmbedding, AiReport
    from .service import register_export_adapter

    platform.migrations.register("ai", 1, [create_tables(AiEmbedding, AiReport)], "AI embeddings cache and reports")
    reg = platform.jobs.registry
    reg.register("ai.ask", _job("ask"), max_attempts=2, description="AI: citation-backed question answering")
    reg.register("ai.summarize", _job("summarize"), max_attempts=2, description="AI: document summarisation")
    reg.register("ai.report", _job("generate_report"), max_attempts=2, description="AI: research report")
    reg.register("ai.fact_check", _job("fact_check_job"), max_attempts=2, description="AI: cross-source fact check")

    def purge_reports(p: Any, cutoff: Any) -> int:
        from sqlalchemy import delete
        with p.db.session_scope() as s:
            return s.execute(delete(AiReport).where(AiReport.created_at < cutoff)).rowcount or 0

    def erase_reports(session: Any, request: Any) -> int:
        from sqlalchemy import select
        terms = [str(request.subject)] + [str(v) for v in (request.identifiers or {}).values() if v]
        n = 0
        for row in session.execute(select(AiReport)).scalars():
            blob = str(row.content) + row.topic
            if any(t and t.lower() in blob.lower() for t in terms):
                session.delete(row)
                n += 1
        return n

    def erase_embeddings(session: Any, request: Any) -> int:
        from sqlalchemy import delete
        ids = (request.identifiers or {})
        doc = ids.get("doc_id") or ids.get("url")
        if not doc:
            return 0
        return session.execute(delete(AiEmbedding).where(AiEmbedding.doc_id == str(doc))).rowcount or 0

    platform.privacy.register_retention_handler("ai_reports", purge_reports, "generated AI research reports")
    platform.privacy.register_erasure_handler("ai_reports", erase_reports)
    platform.privacy.register_erasure_handler("ai_embeddings", erase_embeddings)
    register_commands(platform)
    register_export_adapter()
