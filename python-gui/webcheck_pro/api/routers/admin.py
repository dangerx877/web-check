"""/audit, /settings, /secrets, /privacy, /backups, /notifications, /search, /exports."""

from __future__ import annotations

import copy
import datetime as _dt
import os
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy import select
from starlette.background import BackgroundTask

from webcheck_pro.platform.audit import AuditEntry
from webcheck_pro.platform.notifications import NotificationRecord
from webcheck_pro.platform.privacy import ConsentRecord, DataSubjectRequest

from .. import schemas as S
from ..access import ensure_job_readable
from ..auth import AuthInfo
from ..deps import Page, actor, api_state, pagination, parse_sort, require
from ..errors import ApiError, not_found
from ._util import download, like_pattern, page_out, paged

router = APIRouter()

# ------------------------------------------------------------------ audit --
audit = APIRouter(prefix="/audit", tags=["audit"])


def _audit_dict(e: AuditEntry) -> dict[str, Any]:
    return {"id": e.id, "ts": e.ts, "actor": e.actor, "action": e.action, "target_type": e.target_type,
            "target_id": e.target_id, "details": e.details, "entry_hash": e.entry_hash}


@audit.get("", response_model=S.Page[S.AuditOut])
def list_audit(request: Request, page: Page = Depends(pagination), actor_: str | None = Query(None, alias="actor"),
               action: str | None = Query(None, max_length=100), target_type: str | None = None,
               target_id: str | None = None, since: _dt.datetime | None = None, until: _dt.datetime | None = None,
               sort: str | None = None, _: AuthInfo = Depends(require("audit:read"))) -> dict:
    q = select(AuditEntry)
    if actor_:
        q = q.where(AuditEntry.actor == actor_)
    if action:
        q = q.where(AuditEntry.action.like(like_pattern(action), escape="\\") if "*" in action
                    else AuditEntry.action == action)
    if target_type:
        q = q.where(AuditEntry.target_type == target_type)
    if target_id is not None:
        q = q.where(AuditEntry.target_id == target_id)
    if since:
        q = q.where(AuditEntry.ts >= since)
    if until:
        q = q.where(AuditEntry.ts < until)
    rows, total = paged(api_state(request).platform, q, page,
                        parse_sort(sort, {"id": AuditEntry.id, "ts": AuditEntry.ts, "actor": AuditEntry.actor}, "-id"))
    return page_out([_audit_dict(e) for e in rows], total, page)


@audit.get("/verify", response_model=S.AuditVerify)
def verify_audit(request: Request, _: AuthInfo = Depends(require("audit:read"))) -> dict:
    v = api_state(request).platform.audit.verify_chain()
    return {"ok": v.ok, "checked": v.checked, "head_id": v.head_id, "head_hash": v.head_hash,
            "problems": v.problems[:100], "first_bad_id": v.first_bad_id}


@audit.get("/export", response_class=FileResponse, summary="Download the full hash chain (jsonl or csv)")
def export_audit(request: Request, format: str = Query("jsonl", pattern="^(jsonl|csv)$"),
                 info: AuthInfo = Depends(require("audit:read"))) -> FileResponse:
    from webcheck_pro.exports import CONTENT_TYPES, content_disposition
    st = api_state(request)
    suffix = {"jsonl": ".jsonl", "csv": ".csv"}[format]     # fixed values, never the raw parameter
    fd, tmp = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    st.platform.audit.export(tmp, format)
    st.platform.audit.record(actor(info), "audit.export", "audit_log", "", {"format": format})
    name = f"audit-log-{_dt.datetime.now(_dt.timezone.utc):%Y%m%d-%H%M%S}.{format}"
    return FileResponse(tmp, media_type=CONTENT_TYPES[format], headers={"Content-Disposition": content_disposition(name)},
                        background=BackgroundTask(lambda: Path(tmp).unlink(missing_ok=True)))


# --------------------------------------------------------------- settings --
settings = APIRouter(tags=["settings"])
BLOCKED_SETTINGS = ("database.", "general.plugins_extra")
MIN_JWT_SECRET_BYTES = 64
RESTART_SECTIONS = ("api.", "workers.", "scheduler.", "general.", "security.argon2", "search.")


@settings.get("/settings", summary="All settings (config.toml contains no secrets)")
def get_settings(request: Request, _: AuthInfo = Depends(require("settings:manage"))) -> dict:
    cfg = api_state(request).platform.config
    d = cfg.to_dict()
    d["_env_overrides"] = sorted(cfg.env_overrides)
    return d


@settings.patch("/settings", summary="Change settings (validated, saved to config.toml)")
def patch_settings(body: S.SettingsPatch, request: Request, info: AuthInfo = Depends(require("settings:manage"))) -> dict:
    from webcheck_pro.platform.config import ConfigError
    st = api_state(request)
    cfg = st.platform.config
    blocked = [k for k in body.changes if k.startswith(BLOCKED_SETTINGS)]
    if blocked:
        raise ApiError(403, f"these settings can only be changed in config.toml/CLI: {blocked}", code="forbidden")
    trial = copy.deepcopy(cfg)
    try:
        for k, v in body.changes.items():
            trial.set(k, v)
        trial.validate()
    except ConfigError as e:
        raise ApiError(422, "invalid settings", code="invalid-settings", problems=e.problems) from None
    for k in body.changes:
        cfg.set(k, trial.get(k))
    cfg.save()
    st.platform.audit.record(actor(info), "settings.update", "config", "", {"keys": sorted(body.changes)})
    restart = sorted(k for k in body.changes if k.startswith(RESTART_SECTIONS))
    return {"ok": True, "changed": sorted(body.changes), "restart_required": restart}


@settings.get("/secrets", response_model=list[S.SecretOut], summary="Secret names and metadata (never values)")
def list_secrets(request: Request, _: AuthInfo = Depends(require("settings:manage"))) -> list[dict]:
    return [{"name": i.name, "description": i.description, "updated_at": i.updated_at, "updated_by": i.updated_by,
             "source": i.source} for i in api_state(request).platform.secrets.list()]


@settings.put("/secrets/{name}", response_model=S.Message)
def set_secret(name: str, body: S.SecretIn, request: Request, info: AuthInfo = Depends(require("settings:manage"))) -> dict:
    st = api_state(request)
    if name.startswith("api.jwt_secret") and len(body.value.encode("utf-8")) < MIN_JWT_SECRET_BYTES:
        # RFC 7518 section 3.2: an HMAC key must be at least as long as the hash output (256 bits for HS256)
        raise ApiError(422, f"JWT signing secrets must be at least {MIN_JWT_SECRET_BYTES} bytes", code="weak-secret")
    try:
        st.platform.secrets.set(name, body.value, description=body.description, actor=actor(info))
    except ValueError as e:
        raise ApiError(400, str(e), code="invalid-request") from None
    if name.startswith("api.jwt_secret"):
        st.auth.invalidate_key_cache()
    return {"ok": True, "detail": "secret stored"}


@settings.delete("/secrets/{name}", response_model=S.Message)
def delete_secret(name: str, request: Request, info: AuthInfo = Depends(require("settings:manage"))) -> dict:
    st = api_state(request)
    try:
        ok = st.platform.secrets.delete(name, actor=actor(info))
    except ValueError as e:
        raise ApiError(400, str(e), code="invalid-request") from None
    if not ok:
        raise not_found("secret")
    st.auth.invalidate_key_cache()
    return {"ok": True, "detail": "secret deleted"}


# ---------------------------------------------------------------- privacy --
privacy = APIRouter(prefix="/privacy", tags=["privacy"])


def _row(obj: Any, cols: tuple[str, ...]) -> dict[str, Any]:
    return {c: getattr(obj, c) for c in cols}


CONSENT_COLS = ("id", "subject", "source", "purpose", "granted_at", "revoked_at", "expires_at", "evidence", "recorded_by")
DSR_COLS = ("id", "kind", "subject", "identifiers", "details", "status", "result", "requested_by", "handled_by",
            "created_at", "completed_at")


@privacy.get("/retention", response_model=list[S.RetentionOut])
def retention(request: Request, _: AuthInfo = Depends(require("privacy:manage"))) -> list[dict]:
    return [{"data_type": k, "days": v["days"], "description": v["description"]}
            for k, v in api_state(request).platform.privacy.retention_types().items()]


@privacy.put("/retention/{data_type}", response_model=S.RetentionOut)
def set_retention(data_type: str, body: S.RetentionIn, request: Request,
                  info: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    st = api_state(request)
    types = st.platform.privacy.retention_types()
    if data_type not in types:
        raise not_found("data type")
    st.platform.config.privacy.retention_days[data_type] = body.days
    st.platform.config.save()
    st.platform.audit.record(actor(info), "privacy.retention_set", "data_type", data_type, {"days": body.days})
    return {"data_type": data_type, "days": body.days, "description": types[data_type]["description"]}


@privacy.post("/retention/purge", summary="Apply retention policies now")
def purge(request: Request, info: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    return {"deleted": api_state(request).platform.privacy.purge_expired(actor=actor(info))}


@privacy.get("/consents", response_model=S.Page[S.ConsentOut])
def consents(request: Request, page: Page = Depends(pagination), subject: str | None = Query(None, max_length=320),
             _: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    q = select(ConsentRecord)
    if subject:
        q = q.where(ConsentRecord.subject == subject.strip())
    rows, total = paged(api_state(request).platform, q, page, [ConsentRecord.id.desc()])
    return page_out([_row(r, CONSENT_COLS) for r in rows], total, page)


@privacy.post("/consents", response_model=S.ConsentOut, status_code=201)
def add_consent(body: S.ConsentIn, request: Request, info: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    st = api_state(request)
    cid = st.platform.privacy.record_consent(body.subject, body.purpose, source=body.source, evidence=body.evidence,
                                             expires_at=body.expires_at, actor=actor(info))
    with st.platform.db.session_scope(readonly=True) as s:
        return _row(s.get(ConsentRecord, cid), CONSENT_COLS)


@privacy.post("/consents/revoke", response_model=S.Message)
def revoke_consent(body: S.ConsentRevoke, request: Request, info: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    n = api_state(request).platform.privacy.revoke_consent(body.subject, body.purpose, source=body.source,
                                                           actor=actor(info))
    return {"ok": True, "detail": f"{n} consent record(s) revoked"}


@privacy.get("/requests", response_model=S.Page[S.DsrOut])
def requests_(request: Request, page: Page = Depends(pagination), status: str | None = Query(None, max_length=16),
              _: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    q = select(DataSubjectRequest)
    if status:
        q = q.where(DataSubjectRequest.status == status)
    rows, total = paged(api_state(request).platform, q, page, [DataSubjectRequest.id.desc()])
    return page_out([_row(r, DSR_COLS) for r in rows], total, page)


@privacy.post("/requests", response_model=S.DsrOut, status_code=201)
def submit_request(body: S.DsrIn, request: Request, info: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    p = api_state(request).platform.privacy
    rid = p.submit_request(body.kind, body.subject, identifiers=body.identifiers, details=body.details,
                           requested_by=actor(info))
    return _row(p.get_request(rid), DSR_COLS)


@privacy.get("/requests/{request_id}", response_model=S.DsrOut)
def get_request(request_id: int, request: Request, _: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    r = api_state(request).platform.privacy.get_request(request_id)
    if r is None:
        raise not_found("request")
    return _row(r, DSR_COLS)


@privacy.post("/requests/{request_id}/execute", response_model=S.DsrOut)
def execute_request(request_id: int, request: Request, info: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    try:
        r = api_state(request).platform.privacy.execute_request(request_id, actor=actor(info))
    except KeyError:
        raise not_found("request") from None
    except ValueError as e:
        raise ApiError(409, str(e), code="conflict") from None
    return _row(r, DSR_COLS)


@privacy.post("/requests/{request_id}/reject", response_model=S.DsrOut)
def reject_request(request_id: int, body: S.DsrReject, request: Request,
                   info: AuthInfo = Depends(require("privacy:manage"))) -> dict:
    p = api_state(request).platform.privacy
    try:
        p.reject_request(request_id, body.reason, actor=actor(info))
    except KeyError:
        raise not_found("request") from None
    return _row(p.get_request(request_id), DSR_COLS)


# ---------------------------------------------------------------- backups --
backups = APIRouter(prefix="/backups", tags=["backups"])


def _backup_path(st: Any, name: str) -> Path:
    for p in st.platform.backup.list():
        if p.name == name:
            return p
    raise not_found("backup")


@backups.get("", response_model=list[S.BackupOut])
def list_backups(request: Request, _: AuthInfo = Depends(require("backup:manage"))) -> list[dict]:
    out = []
    for p in api_state(request).platform.backup.list():
        stt = p.stat()
        out.append({"name": p.name, "size": stt.st_size,
                    "modified_at": _dt.datetime.fromtimestamp(stt.st_mtime, _dt.timezone.utc)})
    return out


@backups.post("", response_model=S.BackupOut, status_code=201)
def create_backup(body: S.BackupCreate, request: Request, info: AuthInfo = Depends(require("backup:manage"))) -> dict:
    from webcheck_pro.platform.backup import BackupError
    try:
        b = api_state(request).platform.backup.create(encrypt=body.encrypt, passphrase=body.passphrase,
                                                      include_config=body.include_config, label=body.label,
                                                      actor=actor(info))
    except BackupError as e:
        raise ApiError(400, str(e), code="backup-failed") from None
    return {"name": Path(b.path).name, "size": b.size, "modified_at": b.created_at}


@backups.post("/{name}/verify", response_model=S.BackupVerifyOut)
def verify_backup(name: str, body: S.BackupPass, request: Request, _: AuthInfo = Depends(require("backup:manage"))) -> dict:
    st = api_state(request)
    v = st.platform.backup.verify(_backup_path(st, name), passphrase=body.passphrase)
    return {"ok": v.ok, "problems": v.problems, "manifest": v.manifest}


@backups.post("/{name}/restore", summary="Restore a backup (step-up re-authentication required)")
def restore_backup(name: str, body: S.BackupRestore, request: Request,
                   info: AuthInfo = Depends(require("backup:manage", step_up=True))) -> dict:
    from webcheck_pro.platform.backup import BackupError
    st = api_state(request)
    path = _backup_path(st, name)
    try:
        res = st.platform.backup.restore(path, passphrase=body.passphrase, restore_config=body.restore_config,
                                         actor=actor(info))
    except BackupError as e:
        raise ApiError(400, str(e), code="restore-failed") from None
    st.auth.invalidate_key_cache()
    return {"ok": True, "result": res}


@backups.get("/{name}/download", response_class=FileResponse, summary="Download a backup (step-up required)")
def download_backup(name: str, request: Request,
                    info: AuthInfo = Depends(require("backup:manage", step_up=True))) -> FileResponse:
    from webcheck_pro.exports import content_disposition
    st = api_state(request)
    p = _backup_path(st, name)
    st.platform.audit.record(actor(info), "backup.download", "backup", name, {})
    return FileResponse(p, media_type="application/octet-stream",
                        headers={"Content-Disposition": content_disposition(p.name)})


# ---------------------------------------------------------- notifications --
notifications = APIRouter(prefix="/notifications", tags=["notifications"])


@notifications.get("", response_model=S.Page[S.NotificationOut])
def list_notifications(request: Request, page: Page = Depends(pagination), unread: bool = False,
                       _: AuthInfo = Depends(require("data:read"))) -> dict:
    q = select(NotificationRecord)
    if unread:
        q = q.where(NotificationRecord.read_at.is_(None))
    rows, total = paged(api_state(request).platform, q, page, [NotificationRecord.id.desc()])
    cols = ("id", "ts", "title", "message", "severity", "category", "url", "read_at")
    return page_out([_row(r, cols) for r in rows], total, page)


@notifications.post("/read", response_model=S.Message)
def mark_read(body: S.MarkRead, request: Request, _: AuthInfo = Depends(require("data:read"))) -> dict:
    n = api_state(request).platform.notifications.mark_read(body.id)
    return {"ok": True, "detail": f"{n} marked read"}


@notifications.get("/channels", response_model=list[str])
def channels(request: Request, _: AuthInfo = Depends(require("settings:manage"))) -> list[str]:
    return api_state(request).platform.notifications.channels()


@notifications.post("/channels/{channel}/test", response_model=S.TestSendOut)
def test_channel(channel: str, request: Request, info: AuthInfo = Depends(require("settings:manage"))) -> dict:
    n = api_state(request).platform.notifications
    if channel not in n.channels():
        raise not_found("channel")
    ok, res = n.test_send(channel)
    return {"ok": ok, "result": res}


@notifications.get("/rules")
def get_rules(request: Request, _: AuthInfo = Depends(require("settings:manage"))) -> dict:
    from webcheck_pro.platform import notifications as nmod
    cfg = api_state(request).platform.config.notifications
    return {"rules": cfg.rules, "effective": cfg.rules or getattr(nmod, "DEFAULT_RULES", [])}


@notifications.put("/rules")
def put_rules(body: S.RulesIn, request: Request, info: AuthInfo = Depends(require("settings:manage"))) -> dict:
    from webcheck_pro.platform.config import ConfigError
    st = api_state(request)
    trial = copy.deepcopy(st.platform.config)
    trial.notifications.rules = body.rules
    try:
        trial.validate()
    except ConfigError as e:
        raise ApiError(422, "invalid rules", code="invalid-settings", problems=e.problems) from None
    st.platform.config.notifications.rules = body.rules
    st.platform.config.save()
    st.platform.audit.record(actor(info), "notifications.rules", "config", "notifications.rules",
                             {"count": len(body.rules)})
    return {"rules": body.rules}


# ----------------------------------------------------------------- search --
search = APIRouter(tags=["search"])


#: search namespace prefix -> extra permission (besides data:read) needed to see its documents
SEARCH_NAMESPACE_PERMISSIONS = {"research_": "research:read", "vulnintel": "vuln:read", "ai_": "ai:use"}


def _searchable_namespaces(platform: Any, principal: Any, wanted: list[str] | None) -> list[str] | None:
    """Namespaces ``principal`` may search (None = all). Research records (organisation roles of named
    people) must not leak through full-text search to principals or API tokens without research:read."""
    hidden = [prefix for prefix, perm in SEARCH_NAMESPACE_PERMISSIONS.items() if not principal.has(perm)]
    if not hidden:
        return wanted
    if wanted is None:
        from webcheck_pro.platform.search import SearchDocument
        with platform.db.session_scope(readonly=True) as s:
            wanted = [ns for (ns,) in s.execute(select(SearchDocument.namespace).distinct())]
    return [ns for ns in wanted if not ns.startswith(tuple(hidden))]


@search.get("/search", response_model=S.Page[S.SearchHitOut],
            summary="Full-text search (boolean operators, phrases, prefix*, fuzzy~, field:value)")
def do_search(request: Request, q: str = Query(..., min_length=1, max_length=2000),
              namespace: list[str] | None = Query(None), filter: list[str] | None = Query(None, description="field:value"),
              page: Page = Depends(pagination), info: AuthInfo = Depends(require("data:read"))) -> dict:
    from webcheck_pro.platform.search import QueryParseError
    st = api_state(request)
    if namespace and len(namespace) > 50:
        raise ApiError(400, "at most 50 namespaces", code="invalid-request")
    namespace = _searchable_namespaces(st.platform, info.principal, namespace or None)
    if namespace == []:
        return page_out([], 0, page)
    filters: dict[str, list[str]] = {}
    for f in filter or []:
        k, sep, v = f.partition(":")
        if not sep or not k:
            raise ApiError(400, f"filters look like field:value, got {f!r}", code="invalid-filter")
        filters.setdefault(k, []).append(v)
    try:
        res = st.platform.search.search(q, namespaces=namespace, filters=filters or None,
                                                        limit=page.limit, offset=page.offset)
    except QueryParseError as e:
        raise ApiError(400, str(e), code="query-syntax", position=getattr(e, "position", None)) from None
    except ValueError as e:
        raise ApiError(400, str(e), code="invalid-request") from None
    items = [{"namespace": h.namespace, "doc_id": h.doc_id, "title": h.title, "title_html": h.title_html,
              "score": h.score, "snippet": h.snippet, "snippet_html": h.snippet_html, "fields": h.fields,
              "updated_at": h.updated_at} for h in res.items]
    return page_out(items, res.total, page)


# ---------------------------------------------------------------- exports --
exports = APIRouter(prefix="/exports", tags=["exports"])


@exports.post("/table", response_class=Response, summary="Convert rows into csv/json/xlsx/pdf")
def export_table_ep(body: S.TableExportIn, request: Request, info: AuthInfo = Depends(require("data:export"))) -> Response:
    from webcheck_pro.exports import export_table
    try:
        data = export_table(body.rows, body.columns or None, None, body.format, title=body.title, bom=body.bom,
                            metadata={"exported_by": info.principal.username})
    except (TypeError, ValueError, KeyError) as e:
        raise ApiError(400, str(e), code="invalid-request") from None
    return download(data, body.title, body.format)


@exports.post("/report", response_class=Response, summary="Render a report dict (scan/crawl/vuln/research/generic)")
def export_report_ep(body: S.ReportExportIn, request: Request, info: AuthInfo = Depends(require("data:export"))) -> Response:
    from webcheck_pro.exports import export_report
    try:
        data = export_report(body.report, body.format, kind=body.kind, title=body.title,
                             metadata={"exported_by": info.principal.username})
    except (TypeError, ValueError, KeyError) as e:
        raise ApiError(400, str(e), code="invalid-request") from None
    return download(data, body.title or body.report.get("title") or "report", body.format)


@exports.get("/jobs/{job_id}", response_class=Response, summary="Export a finished job's result as a report")
def export_job(job_id: int, request: Request, format: str = Query("pdf", pattern="^(pdf|xlsx|csv|json|html|md|sarif|stix|vex|defectdojo)$"),
               kind: str | None = Query(None, max_length=40),
               info: AuthInfo = Depends(require("data:read", "data:export"))) -> Response:
    from webcheck_pro.exports import export_report
    st = api_state(request)
    j = st.platform.jobs.get(job_id)
    if j is None:
        raise not_found("job")
    ensure_job_readable(info.principal, j)
    res = j.result
    if j.status != "succeeded" or not isinstance(res, dict):
        raise ApiError(409, f"job is {j.status}; no exportable result", code="not-ready")
    report = res.get("report") if isinstance(res.get("report"), dict) else res
    try:
        data = export_report(report, format, kind=kind, metadata={"job_id": job_id, "job_kind": j.kind})
    except (TypeError, ValueError) as e:
        raise ApiError(400, str(e), code="invalid-request") from None
    st.platform.audit.record(actor(info), "job.export", "job", str(job_id), {"format": format})
    return download(data, f"{j.kind}-{job_id}", format)


for r in (audit, settings, privacy, backups, notifications, search, exports):
    router.include_router(r)
