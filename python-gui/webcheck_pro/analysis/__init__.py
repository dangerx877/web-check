"""Advanced search and data analysis: query language, fuzzy/phonetic matching, geo filters, entity
resolution with a human verification queue, source reliability, confidence, conflicts, field history,
anomaly helpers and saved searches. See ``docs/ANALYSIS.md``.

``register(platform)`` wires migrations, jobs, the search expander, permissions, retention and CLI
commands; ``get_service(platform)`` returns the :class:`~.service.AnalysisService`.
"""

from __future__ import annotations

from typing import Any

from .records import FieldValue, Record, RecordProvider  # noqa: F401

_SERVICES: "dict[int, Any]" = {}


def get_service(platform: Any):
    """The platform's :class:`AnalysisService` (created on first use; ``platform.analysis`` too)."""
    svc = getattr(platform, "analysis", None)
    if svc is None:
        from .service import AnalysisService
        svc = AnalysisService(platform)
        try:
            platform.analysis = svc
        except AttributeError:
            _SERVICES[id(platform)] = svc
    return svc


def register(platform: Any) -> None:
    from webcheck_pro.platform.migrations import create_tables

    from . import cli
    from .models import ALL_MODELS, AnalysisSearchHistory
    svc = get_service(platform)
    platform.migrations.register("analysis", 1, [create_tables(*ALL_MODELS)], "analysis schema")
    platform.security.register_permission("analysis:review", "Review entity-resolution candidates and conflicts",
                                          roles=["analyst"])
    platform.search.add_expander(svc.expand)

    jobs = platform.jobs

    @jobs.handler("analysis.resolve", max_attempts=2, description="Entity resolution candidate generation")
    def _resolve(ctx, payload):
        return svc.resolve_now(payload.get("entity_type", "organisation"), actor=ctx.created_by or "system",
                               review_threshold=float(payload.get("review_threshold", 0.62)), ctx=ctx,
                               job_id=ctx.job_id)

    @jobs.handler("analysis.detect_conflicts", max_attempts=2, description="Detect conflicting field values")
    def _conflicts(ctx, payload):
        return svc.detect_conflicts(payload.get("record_type"), actor=ctx.created_by or "system")

    @jobs.handler("analysis.reliability_update", max_attempts=2, description="Update source reliability")
    def _rel(ctx, payload):
        return svc.update_reliability(actor=ctx.created_by or "system")

    @jobs.handler("analysis.run_saved_search", max_attempts=2, description="Re-run a saved search")
    def _saved(ctx, payload):
        return svc.run_saved_search(int(payload["id"]), actor=ctx.created_by or "scheduler")

    @jobs.handler("analysis.build_vocab", max_attempts=2, description="Build fuzzy-search vocabulary")
    def _vocab(ctx, payload):
        return svc.build_vocabulary(payload.get("namespaces"))

    @jobs.handler("analysis.sync", max_attempts=3, description="Pull records from analysis providers")
    def _sync(ctx, payload):
        return svc.sync(payload.get("providers"), actor=ctx.created_by or "system", ctx=ctx)

    def _purge_history(p, cutoff):
        from sqlalchemy import delete
        with p.db.session_scope() as s:
            return s.execute(delete(AnalysisSearchHistory).where(AnalysisSearchHistory.created_at < cutoff)).rowcount
    platform.privacy.register_retention_handler("analysis_search_history", _purge_history, "search history")

    def _erase(session, request):
        """Remove personal-data analysis records matching the subject (name or record key)."""
        from sqlalchemy import or_, select

        from .models import AnalysisRecord
        keys = [str(v) for v in (request.identifiers or {}).values() if v]
        q = select(AnalysisRecord).where(AnalysisRecord.personal_data.is_(True),
                                         or_(AnalysisRecord.title == request.subject,
                                             AnalysisRecord.record_key.in_(keys or [""])))
        n = 0
        for rec in session.execute(q).scalars():
            platform.search.delete("records." + rec.record_type, str(rec.id), session=session)
            session.delete(rec)
            n += 1
        return n
    platform.privacy.register_erasure_handler("analysis_records", _erase)

    platform.cli.register_command("search", cli.configure_search, cli.run_search, help="Advanced search")
    platform.cli.register_command("er-review", cli.configure_review, cli.run_review,
                                  help="Entity-resolution review queue")
    platform.cli.register_command("conflicts", cli.configure_conflicts, cli.run_conflicts,
                                  help="Conflicting information")

    def _ready(p):
        from . import research_adapter
        research_adapter.attach(p, svc)
        p.scheduler.ensure("analysis.reliability", "analysis.reliability_update", cron="37 4 * * *",
                           description="Daily source reliability update")
        p.scheduler.ensure("analysis.conflicts", "analysis.detect_conflicts", cron="47 4 * * *",
                           description="Daily conflict detection")
    platform.on_ready(_ready)
