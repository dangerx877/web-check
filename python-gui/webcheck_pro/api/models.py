"""Database models owned by the API package (domain ``api``)."""

from __future__ import annotations

import datetime as _dt

from sqlalchemy import ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from webcheck_pro.platform.db import Base, BigIntPK, JSONType, UTCDateTime, utcnow


class ApiRefreshToken(Base):
    """Opaque refresh tokens (stored as SHA-256). Tokens of one login form a *family*; each refresh
    rotates the token (old one marked ``used_at``). Presenting a used/revoked token again is treated
    as theft: the whole family is revoked."""
    __tablename__ = "api_refresh_tokens"
    __table_args__ = (Index("ix_api_refresh_tokens_family", "family_id"),
                      Index("ix_api_refresh_tokens_user", "user_id"))

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    family_id: Mapped[str] = mapped_column(String(32), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    parent_id: Mapped[int | None] = mapped_column(BigIntPK, nullable=True)
    amr: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    auth_time: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    revoked_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    revoked_reason: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    user_agent: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    enrol_only: Mapped[bool] = mapped_column(default=False, nullable=False)


MODELS = (ApiRefreshToken,)
