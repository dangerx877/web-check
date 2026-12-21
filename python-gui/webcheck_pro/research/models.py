"""Database schema of the research package (all tables prefixed ``research_``).

* ``research_source_records`` – raw (sanitised) payloads as returned by a source + SHA-256; never edited.
* ``research_organisations`` – one row per resolved organisation (``merged_into_id`` set after a merge).
* ``research_org_identifiers`` – (scheme, value) → organisation; unique per scheme/value, used for
  deterministic merging of the same organisation found in several sources.
* ``research_org_facts`` – every normalised field value with its own provenance (source, URL,
  retrieved_at, reliability, verification) and a link to the source record. Several values for the same
  field from different sources coexist (conflicts are kept side by side for the analysis package).
* ``research_relationships`` – organisation → organisation (parent / owner / subsidiary, % or band).
* ``research_roles`` – people in published roles (personal data; retention + erasure handlers).
* ``research_publications`` – works; ``authors`` JSON is personal data.
* ``research_workspaces`` / ``research_workspace_items`` / ``research_saved_searches`` – investigations.
* ``research_directories`` – admin-approved directory definitions.
"""

from __future__ import annotations

import datetime as _dt

from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from ..platform.db import Base, IdMixin, JSONType, TimestampMixin, UTCDateTime, utcnow
from ..platform.privacy import ProvenanceMixin


class ResearchSourceRecord(IdMixin, Base):
    __tablename__ = "research_source_records"
    __table_args__ = (Index("ix_research_src_conn_sid_hash", "connector", "source_id", "sha256", unique=True),
                      Index("ix_research_src_retrieved", "retrieved_at"))
    connector: Mapped[str] = mapped_column(String(100))
    source_id: Mapped[str] = mapped_column(String(512))
    entity_type: Mapped[str] = mapped_column(String(32), default="organisation")
    url: Mapped[str] = mapped_column(Text, default="")
    retrieved_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)
    sha256: Mapped[str] = mapped_column(String(64))
    reliability: Mapped[float] = mapped_column(Float, default=0.5)
    personal_data: Mapped[bool] = mapped_column(Boolean, default=False)
    payload: Mapped[dict] = mapped_column(JSONType, default=dict)


class ResearchOrganisation(IdMixin, TimestampMixin, Base):
    __tablename__ = "research_organisations"
    __table_args__ = (Index("ix_research_org_norm", "norm_name"),)
    canonical_name: Mapped[str] = mapped_column(String(500))
    norm_name: Mapped[str] = mapped_column(String(500), default="")
    country: Mapped[str] = mapped_column(String(8), default="")
    jurisdiction: Mapped[str] = mapped_column(String(32), default="")
    status: Mapped[str] = mapped_column(String(64), default="")
    org_type: Mapped[str] = mapped_column(String(64), default="")
    identifiers: Mapped[dict] = mapped_column(JSONType, default=dict)       # denormalised copy {scheme: [values]}
    verification: Mapped[str] = mapped_column(String(16), default="unconfirmed")
    stub: Mapped[bool] = mapped_column(Boolean, default=False)              # only known as a counterpart
    merged_into_id: Mapped[int | None] = mapped_column(ForeignKey("research_organisations.id", ondelete="SET NULL"),
                                                      nullable=True)
    created_by: Mapped[str] = mapped_column(String(200), default="")


class ResearchOrgIdentifier(IdMixin, Base):
    __tablename__ = "research_org_identifiers"
    __table_args__ = (Index("ix_research_ident_scheme_value", "scheme", "value", unique=True),
                      Index("ix_research_ident_org", "org_id"))
    org_id: Mapped[int] = mapped_column(ForeignKey("research_organisations.id", ondelete="CASCADE"))
    scheme: Mapped[str] = mapped_column(String(40))
    value: Mapped[str] = mapped_column(String(512))
    source: Mapped[str] = mapped_column(String(100), default="")


class ResearchOrgFact(IdMixin, ProvenanceMixin, Base):
    __tablename__ = "research_org_facts"
    __table_args__ = (Index("ix_research_fact_org_field", "org_id", "field"),)
    org_id: Mapped[int] = mapped_column(ForeignKey("research_organisations.id", ondelete="CASCADE"))
    field: Mapped[str] = mapped_column(String(40))
    value: Mapped[dict] = mapped_column(JSONType)            # {"v": <json value>}
    value_key: Mapped[str] = mapped_column(String(600), default="")
    source_record_id: Mapped[int | None] = mapped_column(ForeignKey("research_source_records.id", ondelete="SET NULL"),
                                                         nullable=True)
    personal_data: Mapped[bool] = mapped_column(Boolean, default=False)


class ResearchRelationship(IdMixin, ProvenanceMixin, Base):
    __tablename__ = "research_relationships"
    __table_args__ = (Index("ix_research_rel_parent", "parent_id"), Index("ix_research_rel_child", "child_id"))
    parent_id: Mapped[int] = mapped_column(ForeignKey("research_organisations.id", ondelete="CASCADE"))
    child_id: Mapped[int] = mapped_column(ForeignKey("research_organisations.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(32))
    percentage: Mapped[float | None] = mapped_column(Float, nullable=True)
    percentage_min: Mapped[float | None] = mapped_column(Float, nullable=True)
    percentage_max: Mapped[float | None] = mapped_column(Float, nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    start: Mapped[str] = mapped_column(String(10), default="")
    end: Mapped[str] = mapped_column(String(10), default="")
    source_record_id: Mapped[int | None] = mapped_column(ForeignKey("research_source_records.id", ondelete="SET NULL"),
                                                         nullable=True)


class ResearchRole(IdMixin, ProvenanceMixin, Base):
    __tablename__ = "research_roles"
    __table_args__ = (Index("ix_research_role_org", "org_id"), Index("ix_research_role_name", "norm_person_name"))
    org_id: Mapped[int | None] = mapped_column(ForeignKey("research_organisations.id", ondelete="CASCADE"), nullable=True)
    organisation_name: Mapped[str] = mapped_column(String(500), default="")
    person_name: Mapped[str] = mapped_column(String(300))
    norm_person_name: Mapped[str] = mapped_column(String(300))
    person_ref: Mapped[str] = mapped_column(String(300), default="")       # source-scoped id
    role_title: Mapped[str] = mapped_column(String(300), default="")
    role_kind: Mapped[str] = mapped_column(String(32))
    appointed_on: Mapped[str] = mapped_column(String(10), default="")
    resigned_on: Mapped[str] = mapped_column(String(10), default="")
    details: Mapped[dict] = mapped_column(JSONType, default=dict)
    personal_data: Mapped[bool] = mapped_column(Boolean, default=True)
    source_record_id: Mapped[int | None] = mapped_column(ForeignKey("research_source_records.id", ondelete="SET NULL"),
                                                         nullable=True)


class ResearchPublication(IdMixin, ProvenanceMixin, Base):
    __tablename__ = "research_publications"
    __table_args__ = (Index("ix_research_pub_doi", "doi"),)
    title: Mapped[str] = mapped_column(Text)
    doi: Mapped[str] = mapped_column(String(300), default="")
    year: Mapped[int | None] = mapped_column(Integer, nullable=True)
    date: Mapped[str] = mapped_column(String(10), default="")
    venue: Mapped[str] = mapped_column(String(500), default="")
    pub_type: Mapped[str] = mapped_column(String(64), default="")
    url: Mapped[str] = mapped_column(Text, default="")
    authors: Mapped[list] = mapped_column(JSONType, default=list)
    author_count: Mapped[int] = mapped_column(Integer, default=0)
    org_ids: Mapped[list] = mapped_column(JSONType, default=list)
    cited_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_record_id: Mapped[int | None] = mapped_column(ForeignKey("research_source_records.id", ondelete="SET NULL"),
                                                         nullable=True)


class ResearchWorkspace(IdMixin, TimestampMixin, Base):
    __tablename__ = "research_workspaces"
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str] = mapped_column(String(200))
    acl: Mapped[list] = mapped_column(JSONType, default=list)     # [{"principal": "user:bob"|"role:analyst", "access": "read"|"write"}]
    purpose: Mapped[str] = mapped_column(Text, default="")        # documented lawful/authorised purpose


class ResearchWorkspaceItem(IdMixin, Base):
    __tablename__ = "research_workspace_items"
    __table_args__ = (Index("ix_research_wsi_ws", "workspace_id"),)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("research_workspaces.id", ondelete="CASCADE"))
    item_type: Mapped[str] = mapped_column(String(32))            # organisation | role | publication | note | search | url
    item_ref: Mapped[str] = mapped_column(String(600), default="")
    note: Mapped[str] = mapped_column(Text, default="")
    added_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)


class ResearchSavedSearch(IdMixin, TimestampMixin, Base):
    __tablename__ = "research_saved_searches"
    name: Mapped[str] = mapped_column(String(200))
    owner: Mapped[str] = mapped_column(String(200))
    workspace_id: Mapped[int | None] = mapped_column(ForeignKey("research_workspaces.id", ondelete="CASCADE"), nullable=True)
    query: Mapped[str] = mapped_column(Text)
    params: Mapped[dict] = mapped_column(JSONType, default=dict)
    last_run_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_result_count: Mapped[int | None] = mapped_column(Integer, nullable=True)


class ResearchDirectory(IdMixin, TimestampMixin, Base):
    __tablename__ = "research_directories"
    __table_args__ = (Index("ix_research_dir_name", "name", unique=True),)
    name: Mapped[str] = mapped_column(String(64))
    label: Mapped[str] = mapped_column(String(200))
    base_url: Mapped[str] = mapped_column(Text)
    allowed_paths: Mapped[list] = mapped_column(JSONType, default=list)
    extraction: Mapped[dict] = mapped_column(JSONType, default=dict)
    reliability: Mapped[float] = mapped_column(Float, default=0.6)
    personal_data: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    terms_note: Mapped[str] = mapped_column(Text, default="")
    terms_acknowledged_by: Mapped[str] = mapped_column(String(200), default="")
    terms_acknowledged_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_by: Mapped[str] = mapped_column(String(200), default="")


ALL_MODELS = [ResearchSourceRecord, ResearchOrganisation, ResearchOrgIdentifier, ResearchOrgFact, ResearchRelationship,
              ResearchRole, ResearchPublication, ResearchWorkspace, ResearchWorkspaceItem, ResearchSavedSearch,
              ResearchDirectory]
