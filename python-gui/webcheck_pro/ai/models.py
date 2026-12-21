"""Database tables owned by the AI package (prefix ``ai_``)."""

from __future__ import annotations

import datetime as _dt
import struct

from sqlalchemy import Index, Integer, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from ..platform.db import Base, IdMixin, JSONType, UTCDateTime, utcnow


class AiEmbedding(IdMixin, Base):
    """Cached chunk embedding (vector packed as little-endian float32)."""

    __tablename__ = "ai_embeddings"
    __table_args__ = (Index("ix_ai_embeddings_chunk_model", "chunk_id", "model", unique=True),
                      Index("ix_ai_embeddings_doc", "namespace", "doc_id"))
    chunk_id: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(200), nullable=False)
    namespace: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    doc_id: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    dim: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    vector: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class AiReport(IdMixin, Base):
    """Generated research report (content incl. citations and confidence breakdown)."""

    __tablename__ = "ai_reports"
    __table_args__ = (Index("ix_ai_reports_created", "created_at"),)
    title: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    topic: Mapped[str] = mapped_column(Text, nullable=False, default="")
    workspace_id: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    provider: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    model: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    personal_data: Mapped[bool] = mapped_column(default=False)
    content: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


def pack_vector(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def unpack_vector(data: bytes) -> list[float]:
    n = len(data) // 4
    return list(struct.unpack(f"<{n}f", data[:n * 4]))
