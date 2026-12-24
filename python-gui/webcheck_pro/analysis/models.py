"""Database models of the analysis package (tables prefixed ``analysis_``)."""

from __future__ import annotations

import datetime as _dt

from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from webcheck_pro.platform.db import Base, BigIntPK, IdMixin, JSONType, TimestampMixin, UTCDateTime, utcnow


class AnalysisRecord(IdMixin, TimestampMixin, Base):
    """A record known to the analysis layer (organisation, crawled page, vulnerability, finding…).

    Field values live in :class:`AnalysisFieldValue` (with provenance + validity interval); the columns
    here are a derived summary used for blocking, filtering and display."""
    __tablename__ = "analysis_records"
    __table_args__ = (
        UniqueConstraint("record_type", "record_key", name="uq_analysis_records_type_key"),
        Index("ix_analysis_records_type_cluster", "record_type", "cluster_id"),
        Index("ix_analysis_records_name_norm", "record_type", "name_norm"),
    )
    record_type: Mapped[str] = mapped_column(String(40), nullable=False)
    record_key: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    source: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    source_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    personal_data: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    identifiers: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    sources: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    name_norm: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    country: Mapped[str] = mapped_column(String(2), nullable=False, default="")
    subdivision: Mapped[str] = mapped_column(String(10), nullable=False, default="")
    city: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    postcode: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    lat: Mapped[float | None] = mapped_column(Float, nullable=True)
    lon: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cluster_id: Mapped[int | None] = mapped_column(ForeignKey("analysis_clusters.id", ondelete="SET NULL"),
                                                   nullable=True)
    first_seen: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    last_seen: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class AnalysisFieldValue(IdMixin, Base):
    """Field-level history: one row per (record, field, source, value) validity interval."""
    __tablename__ = "analysis_field_values"
    __table_args__ = (
        Index("ix_analysis_field_values_rec_field", "record_id", "field", "valid_to"),
        Index("ix_analysis_field_values_created", "created_at"),
        Index("ix_analysis_field_values_source", "source"),
    )
    record_id: Mapped[int] = mapped_column(ForeignKey("analysis_records.id", ondelete="CASCADE"), nullable=False)
    field: Mapped[str] = mapped_column(String(100), nullable=False)
    value: Mapped[dict] = mapped_column(JSONType, nullable=True)
    value_norm: Mapped[str] = mapped_column(String(1000), nullable=False, default="")
    source: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    source_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    method: Mapped[str] = mapped_column(String(20), nullable=False, default="api")
    verification: Mapped[str] = mapped_column(String(16), nullable=False, default="unconfirmed")
    reliability: Mapped[float | None] = mapped_column(Float, nullable=True)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_observed_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    observed_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    valid_from: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    valid_to: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    closed_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class AnalysisCluster(IdMixin, TimestampMixin, Base):
    """A resolved entity: a set of records judged to describe the same organisation/thing."""
    __tablename__ = "analysis_clusters"
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")   # active | dissolved
    label: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(150), nullable=False, default="system")


class AnalysisClusterMember(IdMixin, Base):
    """Membership history (current membership is ``AnalysisRecord.cluster_id``)."""
    __tablename__ = "analysis_cluster_members"
    __table_args__ = (Index("ix_analysis_cluster_members_cluster", "cluster_id", "removed_at"),
                      Index("ix_analysis_cluster_members_record", "record_id"))
    cluster_id: Mapped[int] = mapped_column(ForeignKey("analysis_clusters.id", ondelete="CASCADE"), nullable=False)
    record_id: Mapped[int] = mapped_column(ForeignKey("analysis_records.id", ondelete="CASCADE"), nullable=False)
    link_type: Mapped[str] = mapped_column(String(20), nullable=False, default="review")  # identifier|review|manual
    candidate_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    merge_event_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    added_by: Mapped[str] = mapped_column(String(150), nullable=False, default="system")
    added_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    removed_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    removed_by: Mapped[str] = mapped_column(String(150), nullable=False, default="")


class AnalysisMergeEvent(IdMixin, Base):
    """Every merge / unmerge with a before/after snapshot of cluster membership (for reversal)."""
    __tablename__ = "analysis_merge_events"
    action: Mapped[str] = mapped_column(String(16), nullable=False)          # merge | unmerge | split
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    cluster_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    before: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)   # {record_id: cluster_id|None}
    after: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    candidate_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    link_type: Mapped[str] = mapped_column(String(20), nullable=False, default="")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    actor: Mapped[str] = mapped_column(String(150), nullable=False, default="system")
    reverted_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class AnalysisCandidate(IdMixin, TimestampMixin, Base):
    """Human verification queue for entity resolution (record_a_id < record_b_id)."""
    __tablename__ = "analysis_candidates"
    __table_args__ = (UniqueConstraint("record_a_id", "record_b_id", name="uq_analysis_candidates_pair"),
                      Index("ix_analysis_candidates_status", "entity_type", "status", "score"))
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    record_a_id: Mapped[int] = mapped_column(ForeignKey("analysis_records.id", ondelete="CASCADE"), nullable=False)
    record_b_id: Mapped[int] = mapped_column(ForeignKey("analysis_records.id", ondelete="CASCADE"), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    decisive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    explanation: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    blocking_keys: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")  # pending|confirmed|rejected|auto_linked
    reviewer: Mapped[str] = mapped_column(String(150), nullable=False, default="")
    reviewed_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)


class AnalysisConflict(IdMixin, TimestampMixin, Base):
    __tablename__ = "analysis_conflicts"
    __table_args__ = (Index("ix_analysis_conflicts_entity", "entity_key", "field", "status"),
                      Index("ix_analysis_conflicts_status", "status", "severity"))
    entity_key: Mapped[str] = mapped_column(String(64), nullable=False)       # "c:<cluster>" | "r:<record>"
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    field: Mapped[str] = mapped_column(String(100), nullable=False)
    values: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(10), nullable=False, default="low")   # low|medium|high
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")    # open|resolved|dismissed|superseded
    resolution: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    notes: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    resolved_by: Mapped[str] = mapped_column(String(150), nullable=False, default="")
    resolved_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class AnalysisSourceReliability(Base):
    __tablename__ = "analysis_source_reliability"
    source: Mapped[str] = mapped_column(String(100), primary_key=True)
    grade: Mapped[str] = mapped_column(String(1), nullable=False, default="F")          # Admiralty A–F
    credibility: Mapped[int] = mapped_column(Integer, nullable=False, default=6)        # 1–6
    base: Mapped[float | None] = mapped_column(Float, nullable=True)                    # explicit override 0..1
    agree: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)            # recency-weighted
    disagree: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    effective: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_by: Mapped[str] = mapped_column(String(150), nullable=False, default="system")
    updated_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    observed_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class AnalysisAlias(IdMixin, Base):
    """User-extendable synonym / alias / abbreviation groups."""
    __tablename__ = "analysis_aliases"
    __table_args__ = (UniqueConstraint("group_key", "term_norm", name="uq_analysis_aliases_group_term"),
                      Index("ix_analysis_aliases_term_norm", "term_norm"))
    group_key: Mapped[str] = mapped_column(String(200), nullable=False)
    term: Mapped[str] = mapped_column(String(200), nullable=False)
    term_norm: Mapped[str] = mapped_column(String(200), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False, default="synonym")   # synonym|abbreviation|org_alias|spelling
    created_by: Mapped[str] = mapped_column(String(150), nullable=False, default="system")
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class AnalysisVocab(Base):
    """Vocabulary of indexed words with phonetic keys (fuzzy / alternative-spelling expansion)."""
    __tablename__ = "analysis_vocab"
    __table_args__ = (Index("ix_analysis_vocab_metaphone", "metaphone"), Index("ix_analysis_vocab_prefix", "prefix"))
    term: Mapped[str] = mapped_column(String(100), primary_key=True)
    metaphone: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    soundex: Mapped[str] = mapped_column(String(4), nullable=False, default="")
    prefix: Mapped[str] = mapped_column(String(2), nullable=False, default="")
    freq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class AnalysisSavedSearch(IdMixin, TimestampMixin, Base):
    __tablename__ = "analysis_saved_searches"
    __table_args__ = (UniqueConstraint("owner", "name", name="uq_analysis_saved_searches_owner_name"),)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    owner: Mapped[str] = mapped_column(String(150), nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False, default="")
    record_types: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    filters: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    sort: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    schedule: Mapped[str] = mapped_column(String(100), nullable=False, default="")       # cron, "" = manual
    notify: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    seen_ids: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    last_run_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_new_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class AnalysisSearchHistory(Base):
    __tablename__ = "analysis_search_history"
    __table_args__ = (Index("ix_analysis_search_history_user", "username", "created_at"),)
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(150), nullable=False, default="")
    query: Mapped[str] = mapped_column(Text, nullable=False, default="")
    normalized: Mapped[str] = mapped_column(Text, nullable=False, default="")
    record_types: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    took_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


ALL_MODELS = (AnalysisCluster, AnalysisRecord, AnalysisFieldValue, AnalysisClusterMember, AnalysisMergeEvent,
              AnalysisCandidate, AnalysisConflict, AnalysisSourceReliability, AnalysisAlias, AnalysisVocab,
              AnalysisSavedSearch, AnalysisSearchHistory)
