"""Helpers shared by the routers: serialisers, paging over SQLAlchemy queries, downloads."""

from __future__ import annotations

from typing import Any, Iterable, Iterator

from fastapi.responses import Response, StreamingResponse
from sqlalchemy import func, select

from webcheck_pro.exports import CONTENT_TYPES, EXTENSIONS, content_disposition, safe_filename

from ..deps import Page


def paged(platform: Any, query: Any, page: Page, order_by: list[Any]) -> tuple[list[Any], int]:
    with platform.db.session_scope(readonly=True) as s:
        total = s.execute(select(func.count()).select_from(query.order_by(None).subquery())).scalar_one()
        rows = list(s.execute(query.order_by(*order_by).limit(page.limit).offset(page.offset)).scalars())
    return rows, int(total)


def like_pattern(glob: str) -> str:
    """``*`` wildcard filter -> LIKE pattern with ``escape='\\'`` (``%`` and ``_`` stay literal)."""
    return glob.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%")


def page_out(items: list[Any], total: int, page: Page) -> dict[str, Any]:
    return {"items": items, "total": total, "limit": page.limit, "offset": page.offset}


def job_dict(j: Any, *, full: bool = True) -> dict[str, Any]:
    d = {c: getattr(j, c) for c in ("id", "kind", "status", "priority", "attempts", "max_attempts", "progress",
                                    "progress_message", "error", "created_by", "created_at", "started_at", "finished_at")}
    d["payload"] = j.payload or {}
    d["result"] = j.result if full else None
    return d


def event_dict(e: Any) -> dict[str, Any]:
    return {"id": e.id, "ts": e.ts, "kind": e.kind, "level": e.level, "message": e.message, "progress": e.progress,
            "data": e.data}


def token_dict(t: Any, username: str = "") -> dict[str, Any]:
    return {"id": t.id, "name": t.name, "prefix": t.prefix, "username": username, "scopes": list(t.scopes or []),
            "expires_at": t.expires_at, "last_used_at": t.last_used_at, "revoked_at": t.revoked_at,
            "created_at": t.created_at}


def download(data: bytes, filename: str, fmt: str) -> Response:
    fn = safe_filename(filename, EXTENSIONS.get(fmt, ""))
    headers = {"Content-Disposition": content_disposition(fn)}
    if fmt == "html":
        from webcheck_pro.reports.html_report import CSP as REPORT_CSP
        headers["Content-Security-Policy"] = "sandbox; " + REPORT_CSP     # styles allowed by hash only
    return Response(data, media_type=CONTENT_TYPES.get(fmt, "application/octet-stream"), headers=headers)


def stream_download(chunks: Iterable[bytes] | Iterator[bytes], filename: str, fmt: str) -> StreamingResponse:
    fn = safe_filename(filename, EXTENSIONS.get(fmt, ""))
    return StreamingResponse(chunks, media_type=CONTENT_TYPES.get(fmt, "application/octet-stream"),
                             headers={"Content-Disposition": content_disposition(fn)})
