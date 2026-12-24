"""/scans: start website scans (existing scanner engine via the job queue), list, get, export."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from starlette.concurrency import run_in_threadpool

from webcheck_pro.platform.jobs import Job

from .. import schemas as S
from ..auth import AuthInfo
from ..deps import Page, actor, api_state, pagination, parse_sort, require
from ..errors import ApiError, not_found
from ..scan_job import KIND
from ._util import download, page_out, paged
from .jobs import StatusFilter

router = APIRouter(prefix="/scans", tags=["scans"])


def _scan_dict(j: Job) -> dict[str, Any]:
    p = j.payload or {}
    res = j.result if isinstance(j.result, dict) else {}
    return {"id": j.id, "status": j.status, "target": p.get("target", ""), "profile": p.get("profile", ""),
            "authorized": bool(p.get("authorized")), "progress": j.progress, "progress_message": j.progress_message,
            "created_by": j.created_by, "created_at": j.created_at, "finished_at": j.finished_at, "error": j.error,
            "summary": res.get("summary")}


def _non_public_target(target: str) -> bool:
    from webcheck_pro.core.context import ip_is_non_public
    from webcheck_pro.core.target import Target
    try:
        host = Target.parse(target).host
    except Exception:  # noqa: BLE001
        return False
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        if host in ("localhost",) or host.endswith((".localhost", ".local", ".internal")):
            return True
        try:
            ips = list({i[4][0] for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})[:32]
        except (OSError, UnicodeError):
            return False
    return any(ip_is_non_public(ip) for ip in ips)


def _get_scan(st: Any, scan_id: int) -> Job:
    j = st.platform.jobs.get(scan_id)
    if j is None or j.kind != KIND:
        raise not_found("scan")
    return j


@router.post("", response_model=S.ScanOut, status_code=202,
             summary="Queue a scan (active profile: authorized=true and 'scan:active'; private targets: 'scan:private')")
async def start_scan(body: S.ScanRequest, request: Request, info: AuthInfo = Depends(require("scan:run"))) -> dict:
    st = api_state(request)
    from webcheck_pro.core.target import Target
    try:
        Target.parse(body.target)
    except Exception as e:  # noqa: BLE001
        raise ApiError(422, f"invalid target: {e}", code="invalid-target") from None
    if body.modules:
        from webcheck_pro.core.module import load_all
        unknown = sorted(set(body.modules) - set(load_all()))
        if unknown:
            raise ApiError(422, f"unknown modules: {unknown}", code="invalid-request")
    if body.profile == "active":
        if not body.authorized:
            raise ApiError(422, "the active profile requires authorized=true (confirm you are authorised to test "
                                "the target)", code="authorization-required")
        if not info.principal.has("scan:active"):
            raise ApiError(403, "permission 'scan:active' required for active scans", code="forbidden",
                           permission="scan:active")
    if await run_in_threadpool(_non_public_target, body.target) and not info.principal.has("scan:private"):
        raise ApiError(403, "target resolves to a private/loopback address; permission 'scan:private' required",
                       code="forbidden", permission="scan:private")
    payload = body.model_dump(exclude={"priority"})
    payload["authorized"] = bool(body.authorized)
    jid = await run_in_threadpool(lambda: st.platform.jobs.enqueue(KIND, payload, priority=body.priority,
                                                                   created_by=info.principal.username))
    await run_in_threadpool(lambda: st.platform.audit.record(
        actor(info), "scan.start", "job", str(jid), {"target": body.target, "profile": body.profile,
                                                     "authorized": body.authorized}))
    return _scan_dict(await run_in_threadpool(st.platform.jobs.get, jid))


@router.get("", response_model=S.Page[S.ScanOut])
def list_scans(request: Request, page: Page = Depends(pagination), status: list[StatusFilter] | None = Query(None, max_length=5),
               target: str | None = Query(None, max_length=200), sort: str | None = Query(None, max_length=200),
               _: AuthInfo = Depends(require("data:read"))) -> dict:
    st = api_state(request)
    q = select(Job).where(Job.kind == KIND)
    if status:
        q = q.where(Job.status.in_(status))
    if target:
        # filter in SQL (json_extract on SQLite, ->> on PostgreSQL) so ``total`` and paging are correct
        q = q.where(func.lower(Job.payload["target"].as_string()).contains(target.lower(), autoescape=True))
    rows, total = paged(st.platform, q, page, parse_sort(sort, {"id": Job.id, "created_at": Job.created_at,
                                                                "status": Job.status}, "-id"))
    return page_out([_scan_dict(j) for j in rows], total, page)


@router.get("/{scan_id}", response_model=S.ScanOut)
def get_scan(scan_id: int, request: Request, _: AuthInfo = Depends(require("data:read"))) -> dict:
    return _scan_dict(_get_scan(api_state(request), scan_id))


@router.get("/{scan_id}/report", summary="Full scanner report (JSON)")
def get_report(scan_id: int, request: Request, _: AuthInfo = Depends(require("data:read"))) -> dict:
    j = _get_scan(api_state(request), scan_id)
    if j.status != "succeeded" or not isinstance(j.result, dict) or "report" not in j.result:
        raise ApiError(409, f"scan is {j.status}; no report available", code="not-ready")
    return j.result["report"]


@router.get("/{scan_id}/export", summary="Download the report as pdf, xlsx, csv, json, html or md",
            response_class=Response)
def export_scan(scan_id: int, request: Request, format: str = Query("pdf", pattern="^(pdf|xlsx|csv|json|html|md)$"),
                bom: bool = False, info: AuthInfo = Depends(require("data:read", "data:export"))) -> Response:
    from webcheck_pro.exports import export_report
    st = api_state(request)
    j = _get_scan(st, scan_id)
    if j.status != "succeeded" or not isinstance(j.result, dict) or "report" not in j.result:
        raise ApiError(409, f"scan is {j.status}; no report available", code="not-ready")
    rep = j.result["report"]
    data = export_report(rep, format, kind="scan", bom=bom, metadata={"scan_id": scan_id, "exported_by": info.principal.username})
    st.platform.audit.record(actor(info), "scan.export", "job", str(scan_id), {"format": format})
    return download(data, f"scan-{scan_id}-{rep.get('host') or 'report'}", format)


@router.delete("/{scan_id}", response_model=S.Message, summary="Cancel a queued/running scan")
def cancel_scan(scan_id: int, request: Request, info: AuthInfo = Depends(require("scan:run"))) -> dict:
    st = api_state(request)
    j = _get_scan(st, scan_id)
    if j.created_by != info.principal.username and not info.principal.has("jobs:manage"):
        raise ApiError(403, "only the creator or holders of 'jobs:manage' may cancel this scan", code="forbidden")
    if not st.platform.jobs.cancel(scan_id, actor=actor(info)):
        raise ApiError(409, f"scan is {j.status}", code="conflict")
    return {"ok": True, "detail": "cancellation requested"}
