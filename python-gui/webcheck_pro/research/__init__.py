"""Business & professional research (organisation-centric). See docs/RESEARCH_SOURCES.md.

``register(platform)`` registers connectors (+ ``*_people`` personal-data companions), migrations,
privacy handlers, jobs, a weekly refresh schedule and CLI commands, and exposes
``platform.research`` (:class:`ResearchService`).
"""

from __future__ import annotations

from typing import Any

from .records import (Address, AuthorRef, EventRecord, IndustryCode, OrgBundle, OrgRecord, OrgRef, PublicationRecord,
                      RelationshipRecord, RoleRecord, SearchOutcome, SourceRecord, SourceResult)
from .service import ResearchService, WorkspaceAccessDenied


def register(platform: Any) -> None:
    from ..platform.migrations import create_tables
    from .cli import register_cli
    from .connectors import ALL_CONNECTORS
    from .jobs import register_jobs
    from .models import ALL_MODELS
    from .privacy import register_privacy

    platform.migrations.register("research", 1, [create_tables(*ALL_MODELS)], "research schema")
    for cls in ALL_CONNECTORS:
        platform.connectors.register(cls)
    register_privacy(platform)
    register_jobs(platform)
    register_cli(platform)
    platform.research = ResearchService(platform)
    platform.on_ready(lambda p: p.scheduler.ensure("research.refresh", "research.refresh", {"max_orgs": 50},
                                                   cron="23 4 * * 0", description="Weekly refresh of saved organisations"))


__all__ = ["register", "ResearchService", "WorkspaceAccessDenied", "OrgRecord", "OrgRef", "OrgBundle", "RoleRecord",
           "RelationshipRecord", "PublicationRecord", "AuthorRef", "EventRecord", "Address", "IndustryCode",
           "SourceRecord", "SourceResult", "SearchOutcome"]
