"""Vulnerability-intelligence data model (all tables prefixed ``vulnintel_``)."""

from __future__ import annotations

import datetime as _dt

from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from webcheck_pro.platform.db import Base, BigIntPK, IdMixin, JSONType, TimestampMixin, UTCDateTime, utcnow

FK_INT = BigIntPK


class Vuln(IdMixin, TimestampMixin, Base):
    """Merged vulnerability record (one per canonical id: CVE id, else the GHSA/OSV id)."""
    __tablename__ = "vulnintel_vulns"
    __table_args__ = (Index("ix_vulnintel_vulns_published", "published"),
                      Index("ix_vulnintel_vulns_cvss", "cvss_score"), Index("ix_vulnintel_vulns_epss", "epss"),
                      Index("ix_vulnintel_vulns_kev", "kev"), Index("ix_vulnintel_vulns_severity", "severity"))
    vuln_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    aliases: Mapped[list] = mapped_column(JSONType, default=list)
    title: Mapped[str] = mapped_column(String(500), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(64), default="")
    withdrawn: Mapped[bool] = mapped_column(Boolean, default=False)
    published: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    modified: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    cwe_ids: Mapped[list] = mapped_column(JSONType, default=list)
    references: Mapped[list] = mapped_column(JSONType, default=list)
    cvss: Mapped[list] = mapped_column(JSONType, default=list)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_version: Mapped[str] = mapped_column(String(8), default="")
    cvss_vector: Mapped[str] = mapped_column(String(300), default="")
    severity: Mapped[str] = mapped_column(String(16), default="unknown")
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_date: Mapped[str] = mapped_column(String(10), default="")
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_date_added: Mapped[str] = mapped_column(String(10), default="")
    kev_due_date: Mapped[str] = mapped_column(String(10), default="")
    kev_ransomware: Mapped[str] = mapped_column(String(16), default="")
    kev_required_action: Mapped[str] = mapped_column(Text, default="")
    kev_name: Mapped[str] = mapped_column(String(500), default="")
    configurations: Mapped[list] = mapped_column(JSONType, default=list)
    affected: Mapped[list] = mapped_column(JSONType, default=list)
    cna_affected: Mapped[list] = mapped_column(JSONType, default=list)
    fixed: Mapped[list] = mapped_column(JSONType, default=list)
    sources: Mapped[dict] = mapped_column(JSONType, default=dict)
    record_version: Mapped[int] = mapped_column(Integer, default=1)
    content_hash: Mapped[str] = mapped_column(String(64), default="")


class VulnSource(IdMixin, Base):
    """Raw normalised payload contributed by one source (merge input; idempotent by content hash)."""
    __tablename__ = "vulnintel_vuln_sources"
    __table_args__ = (UniqueConstraint("source", "source_id"), Index("ix_vulnintel_vuln_sources_vuln", "vuln_pk"))
    vuln_pk: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_vulns.id", ondelete="CASCADE"))
    source: Mapped[str] = mapped_column(String(32))
    source_id: Mapped[str] = mapped_column(String(128))
    payload: Mapped[dict] = mapped_column(JSONType, default=dict)
    source_modified: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    retrieved_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)
    content_hash: Mapped[str] = mapped_column(String(64), default="")


class VulnAlias(Base):
    __tablename__ = "vulnintel_aliases"
    alias: Mapped[str] = mapped_column(String(128), primary_key=True)
    vuln_pk: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_vulns.id", ondelete="CASCADE"), index=True)


class AffectedIndex(IdMixin, Base):
    """Lookup rows derived from a vuln: kind 'pkg' (ecosystem, package), 'cpe' (vendor, product),
    'name' (free-text vendor/product from CNA / KEV)."""
    __tablename__ = "vulnintel_affected_index"
    __table_args__ = (Index("ix_vulnintel_affected_lookup", "kind", "key1", "key2"),
                      Index("ix_vulnintel_affected_key2", "kind", "key2"))
    vuln_pk: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_vulns.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))
    key1: Mapped[str] = mapped_column(String(200))
    key2: Mapped[str] = mapped_column(String(500))
    data: Mapped[dict] = mapped_column(JSONType, default=dict)


class VulnHistory(IdMixin, Base):
    __tablename__ = "vulnintel_history"
    __table_args__ = (Index("ix_vulnintel_history_vuln", "vuln_id", "record_version"),)
    vuln_id: Mapped[str] = mapped_column(String(128))
    record_version: Mapped[int] = mapped_column(Integer)
    changed_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)
    source: Mapped[str] = mapped_column(String(32))
    change_type: Mapped[str] = mapped_column(String(16))
    changes: Mapped[dict] = mapped_column(JSONType, default=dict)


class Cwe(TimestampMixin, Base):
    __tablename__ = "vulnintel_cwe"
    cwe_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    name: Mapped[str] = mapped_column(String(500), default="")
    kind: Mapped[str] = mapped_column(String(16), default="weakness")
    abstraction: Mapped[str] = mapped_column(String(32), default="")
    status: Mapped[str] = mapped_column(String(32), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    extended_description: Mapped[str] = mapped_column(Text, default="")
    likelihood: Mapped[str] = mapped_column(String(32), default="")
    mitigations: Mapped[list] = mapped_column(JSONType, default=list)
    consequences: Mapped[list] = mapped_column(JSONType, default=list)
    parents: Mapped[list] = mapped_column(JSONType, default=list)
    children: Mapped[list] = mapped_column(JSONType, default=list)


class Epss(Base):
    __tablename__ = "vulnintel_epss"
    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    epss: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)
    score_date: Mapped[str] = mapped_column(String(10), default="")
    model_version: Mapped[str] = mapped_column(String(32), default="")
    updated_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)


class SyncState(Base):
    __tablename__ = "vulnintel_sync_state"
    source: Mapped[str] = mapped_column(String(64), primary_key=True)
    cursor: Mapped[dict] = mapped_column(JSONType, default=dict)
    etag: Mapped[str] = mapped_column(String(300), default="")
    last_modified_header: Mapped[str] = mapped_column(String(100), default="")
    last_success: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_attempt: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    last_stats: Mapped[dict] = mapped_column(JSONType, default=dict)


class Asset(IdMixin, TimestampMixin, Base):
    """An owned / authorised asset. ``authorization_note`` records why the user may assess it."""
    __tablename__ = "vulnintel_assets"
    name: Mapped[str] = mapped_column(String(200), unique=True)
    owner: Mapped[str] = mapped_column(String(200), default="")
    criticality: Mapped[str] = mapped_column(String(16), default="medium")
    environment: Mapped[str] = mapped_column(String(32), default="production")
    exposure: Mapped[str] = mapped_column(String(16), default="internal")
    tags: Mapped[list] = mapped_column(JSONType, default=list)
    authorization_note: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(200), default="")


class Component(IdMixin, TimestampMixin, Base):
    __tablename__ = "vulnintel_components"
    __table_args__ = (UniqueConstraint("asset_id", "identity"),)
    asset_id: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_assets.id", ondelete="CASCADE"), index=True)
    identity: Mapped[str] = mapped_column(String(600))
    vendor: Mapped[str] = mapped_column(String(200), default="")
    product: Mapped[str] = mapped_column(String(500), default="")
    version: Mapped[str] = mapped_column(String(200), default="")
    cpe: Mapped[str] = mapped_column(String(1000), default="")
    purl: Mapped[str] = mapped_column(String(2048), default="")
    ecosystem: Mapped[str] = mapped_column(String(100), default="")
    package_name: Mapped[str] = mapped_column(String(500), default="")
    detection: Mapped[str] = mapped_column(String(16), default="manual")    # manual | sbom | scan
    source_ref: Mapped[str] = mapped_column(String(500), default="")
    bom_ref: Mapped[str] = mapped_column(String(500), default="")
    licenses: Mapped[list] = mapped_column(JSONType, default=list)
    hashes: Mapped[dict] = mapped_column(JSONType, default=dict)
    meta: Mapped[dict] = mapped_column(JSONType, default=dict)
    last_seen: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)


class Match(IdMixin, Base):
    __tablename__ = "vulnintel_matches"
    __table_args__ = (UniqueConstraint("component_id", "vuln_pk"), Index("ix_vulnintel_matches_asset", "asset_id"),
                      Index("ix_vulnintel_matches_status", "status"))
    component_id: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_components.id", ondelete="CASCADE"))
    asset_id: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_assets.id", ondelete="CASCADE"))
    vuln_pk: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_vulns.id", ondelete="CASCADE"))
    vuln_id: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(16), default="open")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    method: Mapped[str] = mapped_column(String(16), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[float] = mapped_column(Float, default=1.0)
    priority_score: Mapped[float] = mapped_column(Float, default=0.0)
    priority_label: Mapped[str] = mapped_column(String(4), default="")
    risk_explanation: Mapped[list] = mapped_column(JSONType, default=list)
    fixed_versions: Mapped[list] = mapped_column(JSONType, default=list)
    notes: Mapped[str] = mapped_column(Text, default="")
    assignee: Mapped[str] = mapped_column(String(200), default="")
    due_date: Mapped[str] = mapped_column(String(10), default="")
    first_detected: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_evaluated: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)
    resolved_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    status_changed_by: Mapped[str] = mapped_column(String(200), default="")


class Snapshot(IdMixin, Base):
    __tablename__ = "vulnintel_snapshots"
    __table_args__ = (UniqueConstraint("day", "asset_id"),)
    day: Mapped[str] = mapped_column(String(10))
    asset_id: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_assets.id", ondelete="CASCADE"))
    counts: Mapped[dict] = mapped_column(JSONType, default=dict)
    open_total: Mapped[int] = mapped_column(Integer, default=0)
    kev_count: Mapped[int] = mapped_column(Integer, default=0)
    max_priority: Mapped[float] = mapped_column(Float, default=0.0)


class NotificationRule(IdMixin, TimestampMixin, Base):
    __tablename__ = "vulnintel_notification_rules"
    name: Mapped[str] = mapped_column(String(200), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    conditions: Mapped[dict] = mapped_column(JSONType, default=dict)
    severity: Mapped[str] = mapped_column(String(16), default="high")
    channels: Mapped[list | None] = mapped_column(JSONType, nullable=True)
    created_by: Mapped[str] = mapped_column(String(200), default="")


class NotificationLog(IdMixin, Base):
    __tablename__ = "vulnintel_notification_log"
    __table_args__ = (UniqueConstraint("rule_id", "dedupe_key"),)
    rule_id: Mapped[int] = mapped_column(FK_INT, ForeignKey("vulnintel_notification_rules.id", ondelete="CASCADE"))
    dedupe_key: Mapped[str] = mapped_column(String(300))
    notified_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), default=utcnow)
    notification_id: Mapped[int | None] = mapped_column(FK_INT, nullable=True)


ALL_MODELS = (Vuln, VulnSource, VulnAlias, AffectedIndex, VulnHistory, Cwe, Epss, SyncState, Asset, Component,
              Match, Snapshot, NotificationRule, NotificationLog)
