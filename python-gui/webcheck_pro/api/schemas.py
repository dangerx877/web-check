"""Pydantic request/response models (they define the OpenAPI contract checked by the snapshot test)."""

from __future__ import annotations

import datetime as _dt
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class Message(BaseModel):
    ok: bool = True
    detail: str = ""


# ------------------------------------------------------------------ auth --
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    totp: str | None = Field(None, max_length=16)
    recovery_code: str | None = Field(None, max_length=32)


class MfaLoginRequest(BaseModel):
    challenge_token: str = Field(min_length=10, max_length=4096)
    totp: str | None = Field(None, max_length=16)
    recovery_code: str | None = Field(None, max_length=32)


class TokenPair(BaseModel):
    status: Literal["ok", "mfa_required"] = "ok"
    access_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None
    refresh_token: str | None = None
    refresh_expires_in: int | None = None
    mfa_enrolment_required: bool = False
    challenge_token: str | None = None
    challenge_expires_in: int | None = None


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=10, max_length=200)


class LogoutRequest(BaseModel):
    refresh_token: str | None = Field(None, max_length=200)
    all_sessions: bool = False


class Me(BaseModel):
    username: str
    user_id: int | None
    roles: list[str]
    permissions: list[str]
    via: str
    mfa_enabled: bool
    mfa_enrolment_required: bool
    token_id: int | None = None


class MfaEnrolment(BaseModel):
    secret: str
    provisioning_uri: str
    qr_png_url: str


class CodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=16)


class RecoveryCodes(BaseModel):
    recovery_codes: list[str]


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class StepUpRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)
    totp: str | None = Field(None, max_length=16)
    recovery_code: str | None = Field(None, max_length=32)


class StepUpToken(BaseModel):
    step_up_token: str
    expires_in: int
    header: str = "X-Step-Up-Token"


class SessionOut(BaseModel):
    family_id: str
    created_at: _dt.datetime
    auth_time: _dt.datetime
    expires_at: _dt.datetime
    ip: str
    user_agent: str


# ----------------------------------------------------------------- users --
class UserOut(BaseModel):
    username: str
    display_name: str
    email: str
    roles: list[str]
    is_active: bool
    mfa_enabled: bool
    locked_until: _dt.datetime | None
    last_login_at: _dt.datetime | None
    created_at: _dt.datetime


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    roles: list[str] = Field(default_factory=lambda: ["viewer"], max_length=20)
    display_name: str = Field("", max_length=200)
    email: str = Field("", max_length=320)


class UserPatch(BaseModel):
    roles: list[str] | None = Field(None, max_length=20)
    is_active: bool | None = None


class PasswordReset(BaseModel):
    new_password: str = Field(min_length=1, max_length=1024)


class RoleOut(BaseModel):
    name: str
    description: str
    permissions: list[str]
    builtin: bool


class RoleIn(BaseModel):
    permissions: list[str] = Field(max_length=200)
    description: str = Field("", max_length=500)


class PermissionOut(BaseModel):
    name: str
    description: str


class TokenCreate(BaseModel):
    name: str = Field("", max_length=200)
    scopes: list[str] = Field(default_factory=list, max_length=100)
    expires_days: float | None = Field(None, ge=0, le=3650)
    username: str | None = Field(None, max_length=64, description="create for another user (users:manage)")


class TokenOut(BaseModel):
    id: int
    name: str
    prefix: str
    username: str = ""
    scopes: list[str]
    expires_at: _dt.datetime | None
    last_used_at: _dt.datetime | None
    revoked_at: _dt.datetime | None
    created_at: _dt.datetime


class TokenCreated(TokenOut):
    token: str


# ------------------------------------------------------------------ jobs --
class JobOut(BaseModel):
    id: int
    kind: str
    status: str
    priority: int
    attempts: int
    max_attempts: int
    progress: float
    progress_message: str
    error: str | None
    created_by: str
    created_at: _dt.datetime
    started_at: _dt.datetime | None
    finished_at: _dt.datetime | None
    payload: dict[str, Any] = Field(default_factory=dict)
    result: Any = None


class JobEventOut(BaseModel):
    id: int
    ts: _dt.datetime
    kind: str
    level: str
    message: str
    progress: float | None
    data: Any = None


class JobKind(BaseModel):
    kind: str
    description: str


# ----------------------------------------------------------------- scans --
class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    profile: Literal["passive", "standard", "active"] = "standard"
    modules: list[str] | None = Field(None, max_length=200)
    authorized: bool = Field(False, description="confirm you are authorised to run ACTIVE checks against the target")
    use_third_party: bool = True
    timeout: float = Field(10.0, gt=0, le=120)
    request_delay: float = Field(0.0, ge=0, le=10)
    verify_tls: bool = True
    priority: int = Field(0, ge=-10, le=10)


class ScanOut(BaseModel):
    id: int
    status: str
    target: str
    profile: str
    authorized: bool
    progress: float
    progress_message: str
    created_by: str
    created_at: _dt.datetime
    finished_at: _dt.datetime | None
    error: str | None
    summary: dict[str, Any] | None = None


# ----------------------------------------------------------------- audit --
class AuditOut(BaseModel):
    id: int
    ts: _dt.datetime
    actor: str
    action: str
    target_type: str
    target_id: str
    details: dict[str, Any]
    entry_hash: str


class AuditVerify(BaseModel):
    ok: bool
    checked: int
    head_id: int | None
    head_hash: str
    problems: list[str]
    first_bad_id: int | None


# -------------------------------------------------------------- settings --
class SettingsPatch(BaseModel):
    changes: dict[str, Any] = Field(description='dotted keys, e.g. {"http.timeout": 30}', max_length=100)


class SecretOut(BaseModel):
    name: str
    description: str
    updated_at: _dt.datetime | None
    updated_by: str
    source: str


class SecretIn(BaseModel):
    model_config = ConfigDict(json_schema_extra={"writeOnly": True})
    value: str = Field(min_length=1, max_length=65536)
    description: str = Field("", max_length=500)


# --------------------------------------------------------------- privacy --
class RetentionOut(BaseModel):
    data_type: str
    days: int
    description: str


class RetentionIn(BaseModel):
    days: int = Field(ge=0, le=36500)


class ConsentIn(BaseModel):
    subject: str = Field(min_length=1, max_length=320)
    purpose: str = Field(min_length=1, max_length=200)
    source: str = Field("", max_length=100)
    evidence: str = Field("", max_length=5000)
    expires_at: _dt.datetime | None = None


class ConsentRevoke(BaseModel):
    subject: str = Field(min_length=1, max_length=320)
    purpose: str | None = Field(None, max_length=200)
    source: str | None = Field(None, max_length=100)


class ConsentOut(BaseModel):
    id: int
    subject: str
    source: str
    purpose: str
    granted_at: _dt.datetime
    revoked_at: _dt.datetime | None
    expires_at: _dt.datetime | None
    evidence: str
    recorded_by: str


class DsrIn(BaseModel):
    kind: Literal["erasure", "correction", "access"]
    subject: str = Field(min_length=1, max_length=320)
    identifiers: dict[str, Any] = Field(default_factory=dict)
    details: str = Field("", max_length=10000)


class DsrReject(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)


class DsrOut(BaseModel):
    id: int
    kind: str
    subject: str
    identifiers: dict[str, Any]
    details: str
    status: str
    result: Any = None
    requested_by: str
    handled_by: str
    created_at: _dt.datetime
    completed_at: _dt.datetime | None


# --------------------------------------------------------------- backups --
class BackupOut(BaseModel):
    name: str
    size: int
    modified_at: _dt.datetime


class BackupCreate(BaseModel):
    label: str = Field("", max_length=100)
    encrypt: bool | None = None
    passphrase: str | None = Field(None, max_length=1024)
    include_config: bool | None = None


class BackupPass(BaseModel):
    passphrase: str | None = Field(None, max_length=1024)


class BackupRestore(BackupPass):
    restore_config: bool = False


class BackupVerifyOut(BaseModel):
    ok: bool
    problems: list[str]
    manifest: dict[str, Any]


# --------------------------------------------------------- notifications --
class NotificationOut(BaseModel):
    id: int
    ts: _dt.datetime
    title: str
    message: str
    severity: str
    category: str
    url: str
    read_at: _dt.datetime | None


class MarkRead(BaseModel):
    id: int | None = None


class TestSendOut(BaseModel):
    ok: bool
    result: str


class RulesIn(BaseModel):
    rules: list[dict[str, Any]] = Field(max_length=100)


# ---------------------------------------------------------------- search --
class SearchHitOut(BaseModel):
    namespace: str
    doc_id: str
    title: str
    title_html: str
    score: float
    snippet: str
    snippet_html: str
    fields: dict[str, Any]
    updated_at: _dt.datetime | None


# --------------------------------------------------------------- exports --
class TableExportIn(BaseModel):
    title: str = Field("export", max_length=200)
    format: Literal["csv", "json", "xlsx", "pdf"] = "csv"
    columns: list[str | dict[str, Any]] | None = Field(None, max_length=200)
    rows: list[dict[str, Any]] = Field(max_length=100_000)
    bom: bool = False


class ReportExportIn(BaseModel):
    format: Literal["csv", "json", "xlsx", "pdf", "html", "md"] = "pdf"
    kind: str | None = Field(None, max_length=40)
    title: str | None = Field(None, max_length=200)
    report: dict[str, Any]


# --------------------------------------------------------------- domains --
class DomainStatus(BaseModel):
    domain: str
    installed: bool
    error: str | None = None
    job_kinds: list[JobKind]
    router: Literal["domain", "generic"]


class DomainJobIn(BaseModel):
    kind: str = Field(min_length=1, max_length=100)
    payload: dict[str, Any] = Field(default_factory=dict)
    priority: int = Field(0, ge=-10, le=10)
