"""/users, /roles, /permissions, /tokens administration."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select

from webcheck_pro.platform.security import ApiToken, User, UserRole

from .. import schemas as S
from ..access import (ensure_can_grant_permissions, ensure_can_grant_roles, ensure_can_manage_user,
                      missing_permissions)
from ..auth import AuthInfo
from ..deps import Page, actor, api_state, authenticated, pagination, parse_sort, require
from ..errors import ApiError, not_found
from ._util import page_out, paged, token_dict

router = APIRouter(tags=["users"])


def _user_dict(u: User, roles: list[str]) -> dict[str, Any]:
    return {"username": u.username, "display_name": u.display_name, "email": u.email, "roles": roles,
            "is_active": u.is_active, "mfa_enabled": u.mfa_enabled, "locked_until": u.locked_until,
            "last_login_at": u.last_login_at, "created_at": u.created_at}


def _roles_of(st: Any, ids: list[int]) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    if not ids:
        return out
    with st.platform.db.session_scope(readonly=True) as s:
        for ur in s.execute(select(UserRole).where(UserRole.user_id.in_(ids))).scalars():
            out.setdefault(ur.user_id, []).append(ur.role)
    return {k: sorted(v) for k, v in out.items()}


def _get(st: Any, username: str) -> User:
    u = st.platform.security.get_user(username)
    if u is None:
        raise not_found("user")
    return u


def _value_error(e: Exception) -> ApiError:
    from webcheck_pro.platform.security import PasswordPolicyError
    if isinstance(e, PasswordPolicyError):
        return ApiError(422, str(e), code="password-policy", problems=e.problems)
    return ApiError(409 if "exists" in str(e) or "last" in str(e) else 400, str(e), code="invalid-request")


@router.get("/users", response_model=S.Page[S.UserOut])
def list_users(request: Request, page: Page = Depends(pagination), q: str | None = Query(None, max_length=64),
               active: bool | None = None, sort: str | None = None,
               _: AuthInfo = Depends(require("users:manage"))) -> dict:
    st = api_state(request)
    query = select(User)
    if q:
        query = query.where(User.username.like(f"%{q.lower().replace('%', '').replace('_', '')}%"))
    if active is not None:
        query = query.where(User.is_active.is_(active))
    order = parse_sort(sort, {"username": User.username, "created_at": User.created_at,
                              "last_login_at": User.last_login_at, "id": User.id}, "username")
    rows, total = paged(st.platform, query, page, order)
    roles = _roles_of(st, [u.id for u in rows])
    return page_out([_user_dict(u, roles.get(u.id, [])) for u in rows], total, page)


@router.post("/users", response_model=S.UserOut, status_code=201)
def create_user(body: S.UserCreate, request: Request, info: AuthInfo = Depends(require("users:manage"))) -> dict:
    st = api_state(request)
    ensure_can_grant_roles(st.platform.security, info.principal, body.roles)
    try:
        u = st.platform.security.create_user(body.username, body.password, body.roles, display_name=body.display_name,
                                             email=body.email, actor=actor(info))
    except ValueError as e:
        raise _value_error(e) from None
    u = _get(st, u.username)
    return _user_dict(u, st.platform.security.user_roles(u.id))


@router.get("/users/{username}", response_model=S.UserOut)
def get_user(username: str, request: Request, _: AuthInfo = Depends(require("users:manage"))) -> dict:
    st = api_state(request)
    u = _get(st, username)
    return _user_dict(u, st.platform.security.user_roles(u.id))


@router.patch("/users/{username}", response_model=S.UserOut)
def patch_user(username: str, body: S.UserPatch, request: Request,
               info: AuthInfo = Depends(require("users:manage"))) -> dict:
    st = api_state(request)
    sec = st.platform.security
    u = _get(st, username)
    if body.roles is not None or body.is_active is not None:
        ensure_can_manage_user(sec, info.principal, u)
    if body.roles is not None:
        ensure_can_grant_roles(sec, info.principal, body.roles)
    try:
        if body.roles is not None:
            sec.set_roles(u.username, body.roles, actor=actor(info))
        if body.is_active is not None:
            sec.set_active(u.username, body.is_active, actor=actor(info))
            if not body.is_active:
                st.auth.revoke_user(u.id, "user_disabled")
    except ValueError as e:
        raise _value_error(e) from None
    u = _get(st, username)
    return _user_dict(u, sec.user_roles(u.id))


@router.delete("/users/{username}", response_model=S.Message)
def delete_user(username: str, request: Request,
                info: AuthInfo = Depends(require("users:manage", step_up=True))) -> dict:
    st = api_state(request)
    u = _get(st, username)
    if u.username == info.principal.username:
        raise ApiError(409, "you cannot delete your own account", code="conflict")
    ensure_can_manage_user(st.platform.security, info.principal, u)
    try:
        st.platform.security.delete_user(u.username, actor=actor(info))
    except ValueError as e:
        raise _value_error(e) from None
    return {"ok": True, "detail": f"user {u.username} deleted"}


@router.post("/users/{username}/unlock", response_model=S.Message)
def unlock_user(username: str, request: Request, info: AuthInfo = Depends(require("users:manage"))) -> dict:
    st = api_state(request)
    u = _get(st, username)
    ensure_can_manage_user(st.platform.security, info.principal, u)
    st.platform.security.unlock(u.username, actor=actor(info))
    return {"ok": True, "detail": "unlocked"}


@router.post("/users/{username}/password", response_model=S.Message, summary="Admin password reset")
def reset_password(username: str, body: S.PasswordReset, request: Request,
                   info: AuthInfo = Depends(require("users:manage"))) -> dict:
    st = api_state(request)
    u = _get(st, username)
    ensure_can_manage_user(st.platform.security, info.principal, u)
    st.platform.security.set_password(u.username, body.new_password, actor=actor(info))
    st.auth.revoke_user(u.id, "password_reset")
    return {"ok": True, "detail": "password reset; the user's sessions were revoked"}


@router.delete("/users/{username}/mfa", response_model=S.Message, summary="Admin: disable a user's MFA")
def admin_disable_mfa(username: str, request: Request,
                      info: AuthInfo = Depends(require("users:manage", step_up=True))) -> dict:
    st = api_state(request)
    u = _get(st, username)
    ensure_can_manage_user(st.platform.security, info.principal, u)
    st.platform.security.disable_mfa(u.username, actor=actor(info))
    st.auth.revoke_user(u.id, "mfa_reset")
    return {"ok": True, "detail": "MFA disabled"}


@router.get("/roles", response_model=list[S.RoleOut])
def list_roles(request: Request, _: AuthInfo = Depends(require("users:manage"))) -> list[dict]:
    return [{"name": r.name, "description": r.description, "permissions": list(r.permissions or []),
             "builtin": r.builtin} for r in api_state(request).platform.security.list_roles()]


@router.put("/roles/{name}", response_model=S.RoleOut, summary="Create or replace a custom role")
def put_role(name: str, body: S.RoleIn, request: Request, info: AuthInfo = Depends(require("users:manage"))) -> dict:
    sec = api_state(request).platform.security
    unknown = [p for p in body.permissions if p != "*" and not p.endswith(":*") and p not in sec.permissions]
    if unknown:
        raise ApiError(400, f"unknown permissions: {unknown}", code="invalid-request")
    ensure_can_grant_permissions(info.principal, body.permissions)
    # redefining a role changes the permissions of everyone who has it
    current = next((r for r in sec.list_roles() if r.name == name), None)
    if current is not None:
        ensure_can_grant_permissions(info.principal, current.permissions or [])
    try:
        sec.create_role(name, body.permissions, body.description, actor=actor(info))
    except ValueError as e:
        raise _value_error(e) from None
    r = next(r for r in sec.list_roles() if r.name == name)
    return {"name": r.name, "description": r.description, "permissions": list(r.permissions), "builtin": r.builtin}


@router.get("/permissions", response_model=list[S.PermissionOut])
def list_permissions(request: Request, _: AuthInfo = Depends(require("users:manage"))) -> list[dict]:
    return [{"name": k, "description": v} for k, v in sorted(api_state(request).platform.security.permissions.items())]


# ---------------------------------------------------------------- tokens --
@router.get("/tokens", response_model=list[S.TokenOut], tags=["tokens"],
            summary="Own API tokens (all tokens with users:manage and ?all=true)")
def list_tokens(request: Request, all: bool = False, info: AuthInfo = Depends(authenticated())) -> list[dict]:
    st = api_state(request)
    p = info.principal
    if all and not p.has("users:manage"):
        raise ApiError(403, "permission 'users:manage' required", code="forbidden")
    with st.platform.db.session_scope(readonly=True) as s:
        q = select(ApiToken, User.username).join(User, User.id == ApiToken.user_id).order_by(ApiToken.id)
        if not all:
            q = q.where(ApiToken.user_id == p.user_id)
        rows = s.execute(q).all()
    return [token_dict(t, un) for t, un in rows]


@router.post("/tokens", response_model=S.TokenCreated, status_code=201, tags=["tokens"])
def create_token(body: S.TokenCreate, request: Request, info: AuthInfo = Depends(authenticated(interactive=True))) -> dict:
    st = api_state(request)
    p = info.principal
    target = (body.username or p.username).lower()
    if target != p.username and not p.has("users:manage"):
        raise ApiError(403, "permission 'users:manage' required to create tokens for other users", code="forbidden")
    if target == p.username:
        missing = [sc for sc in body.scopes if not p.has(sc)]
        if missing:
            raise ApiError(403, f"cannot grant scopes you do not hold: {missing}", code="forbidden")
    target_user = st.platform.security.get_user(target)
    if target_user is None:
        raise not_found("user")
    if target != p.username:
        # the token is handed to the caller: it must not carry permissions the caller lacks
        granted = st.platform.security.principal_for(target_user, via="token", scopes=body.scopes or None)
        missing = missing_permissions(p, granted.permissions)
        if missing:
            raise ApiError(403, f"the token would grant permissions you do not hold: {missing}",
                           code="privilege-escalation", permissions=missing)
    try:
        token, t = st.platform.security.create_token(target, body.name, scopes=body.scopes,
                                                     expires_days=body.expires_days, actor=actor(info))
    except ValueError as e:
        raise _value_error(e) from None
    return {**token_dict(t, target), "token": token}


@router.delete("/tokens/{token_id}", response_model=S.Message, tags=["tokens"])
def revoke_token(token_id: int, request: Request, info: AuthInfo = Depends(authenticated())) -> dict:
    st = api_state(request)
    with st.platform.db.session_scope(readonly=True) as s:
        t = s.get(ApiToken, token_id)
    if t is None:
        raise not_found("token")
    if t.user_id != info.principal.user_id and not info.principal.has("users:manage"):
        raise not_found("token")
    st.platform.security.revoke_token(token_id, actor=actor(info))
    return {"ok": True, "detail": "token revoked"}
