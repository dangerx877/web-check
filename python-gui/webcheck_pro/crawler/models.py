"""Crawler persistence (tables prefixed ``crawler_``)."""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import BigInteger, Boolean, Float, ForeignKey, Index, Integer, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from webcheck_pro.platform.db import Base, IdMixin, JSONType, UTCDateTime, utcnow


class CrawlSite(IdMixin, Base):
    """A website (grouping key: host without ``www.``)."""
    __tablename__ = "crawler_sites"
    __table_args__ = (Index("ix_crawler_sites_host", "host", unique=True),)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)
    last_crawl_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class CrawlProfile(IdMixin, Base):
    """Saved crawl configuration, optionally re-crawled on a schedule with change notifications."""
    __tablename__ = "crawler_profiles"
    __table_args__ = (Index("ix_crawler_profiles_name", "name", unique=True),)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    config: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    cron: Mapped[str | None] = mapped_column(String(120), nullable=True)
    interval: Mapped[float | None] = mapped_column(Float, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_changes: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[dt.datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)
    last_crawl_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class Crawl(IdMixin, Base):
    __tablename__ = "crawler_crawls"
    __table_args__ = (Index("ix_crawler_crawls_site", "site_id", "id"),)
    site_id: Mapped[int] = mapped_column(ForeignKey("crawler_sites.id", ondelete="CASCADE"), nullable=False)
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("crawler_profiles.id", ondelete="SET NULL"),
                                                   nullable=True)
    job_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    config: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    started_by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[dt.datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)
    started_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    stats: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    robots: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    sitemaps: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    robots_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class CrawlPage(IdMixin, Base):
    """One fetched URL in one crawl (= a snapshot / page version)."""
    __tablename__ = "crawler_pages"
    __table_args__ = (Index("ix_crawler_pages_crawl_url", "crawl_id", "url_hash", unique=True),
                      Index("ix_crawler_pages_site_url", "site_id", "url_hash"),
                      Index("ix_crawler_pages_crawl_content", "crawl_id", "content_hash"))
    crawl_id: Mapped[int] = mapped_column(ForeignKey("crawler_crawls.id", ondelete="CASCADE"), nullable=False)
    site_id: Mapped[int] = mapped_column(ForeignKey("crawler_sites.id", ondelete="CASCADE"), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    url_hash: Mapped[str] = mapped_column(String(32), nullable=False)
    depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    via: Mapped[str] = mapped_column(String(16), nullable=False, default="link")
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_category: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    final_url: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    redirect_chain: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    response_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    content_type: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    content_length: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    title: Mapped[str] = mapped_column(String(1000), nullable=False, default="")
    meta_description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    lang: Mapped[str] = mapped_column(String(35), nullable=False, default="")
    word_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    simhash: Mapped[int | None] = mapped_column(BigInteger, nullable=True)   # signed 64-bit
    indexable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    followed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    canonical: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    text_z: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # zlib-compressed main text
    data: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    fetched_at: Mapped[dt.datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)


class CrawlLink(IdMixin, Base):
    """Edge: a link/resource reference found on a page."""
    __tablename__ = "crawler_links"
    __table_args__ = (Index("ix_crawler_links_crawl_target", "crawl_id", "target_hash"),
                      Index("ix_crawler_links_crawl_source", "crawl_id", "source_hash"))
    crawl_id: Mapped[int] = mapped_column(ForeignKey("crawler_crawls.id", ondelete="CASCADE"), nullable=False)
    source_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    source_hash: Mapped[str] = mapped_column(String(32), nullable=False)
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    target_hash: Mapped[str] = mapped_column(String(32), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="a")
    anchor: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    rel: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    internal: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    nofollow: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class CrawlLinkCheck(IdMixin, Base):
    """Result of checking one distinct link target in a crawl."""
    __tablename__ = "crawler_link_checks"
    __table_args__ = (Index("ix_crawler_link_checks_crawl_url", "crawl_id", "url_hash", unique=True),)
    crawl_id: Mapped[int] = mapped_column(ForeignKey("crawler_crawls.id", ondelete="CASCADE"), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    url_hash: Mapped[str] = mapped_column(String(32), nullable=False)
    internal: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    method: Mapped[str] = mapped_column(String(8), nullable=False, default="")
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    final_url: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    redirect_chain: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    response_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    checked_at: Mapped[dt.datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)


class CrawlFrontier(IdMixin, Base):
    """Persisted frontier + seen set (resumable crawls, memory-bounded dedup)."""
    __tablename__ = "crawler_frontier"
    __table_args__ = (Index("ix_crawler_frontier_crawl_url", "crawl_id", "url_hash", unique=True),
                      Index("ix_crawler_frontier_state", "crawl_id", "state", "depth", "id"))
    crawl_id: Mapped[int] = mapped_column(ForeignKey("crawler_crawls.id", ondelete="CASCADE"), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    url_hash: Mapped[str] = mapped_column(String(32), nullable=False)
    depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    via: Mapped[str] = mapped_column(String(16), nullable=False, default="link")
    state: Mapped[str] = mapped_column(String(10), nullable=False, default="queued")  # queued|pending|done|skipped


class CrawlSitemapEntry(IdMixin, Base):
    __tablename__ = "crawler_sitemap_entries"
    __table_args__ = (Index("ix_crawler_sitemap_entries_crawl", "crawl_id", "url_hash"),)
    crawl_id: Mapped[int] = mapped_column(ForeignKey("crawler_crawls.id", ondelete="CASCADE"), nullable=False)
    sitemap_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    loc: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    url_hash: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    lastmod: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    changefreq: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    priority: Mapped[float | None] = mapped_column(Float, nullable=True)
    problems: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)


MODELS: tuple[Any, ...] = (CrawlSite, CrawlProfile, Crawl, CrawlPage, CrawlLink, CrawlLinkCheck, CrawlFrontier,
                           CrawlSitemapEntry)
