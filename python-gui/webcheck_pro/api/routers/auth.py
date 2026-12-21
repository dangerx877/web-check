"""/auth: login (+ MFA challenge), refresh, logout, me, MFA enrolment, password change, step-up, sessions."""

from __future__ import annotations

import io
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from webcheck_pro.platform.security import AuthenticationError

from .. import schemas as S
from ..auth import AuthInfo
from ..deps import actor, api_state, authenticated, client_ip, public
from ..errors import ApiError

router = APIRouter(prefix="/auth", tags=["auth"])


def _login_limit(request: Request, username: str) -> None:
    st = api_state(request)
    ip = client_ip(request)
    for key in ("ip:" + ip, "user:" + username.strip().lower()[:64]):
        ok, wait = st.login_limiter.hit(key)
        if not ok:
            st.metrics.rate_limited += 1
            raise ApiError(429, "too many login attempts; slow down", code="rate-limited",
                           headers={"Retry-After": str(max(1, int(wait + 0.999)))}, retry_after=round(wait, 2))


def _auth_fail(request: Request, e: AuthenticationError) -> ApiError:
    api_state(request).metrics.auth_failures += 1
    status = 423 if e.reason == "locked" else 401
    return ApiError(status, str(e), code="authentication-failed", reason=e.reason)


@router.post("/login", response_model=S.TokenPair, dependencies=[Depends(public())],
             summary="Password login; returns tokens or an MFA challenge")
def login(body: S.LoginRequest, request: Request) -> dict[str, Any]:
    st = api_state(request)
    _login_limit(request, body.username)
    sec = st.platform.security
    ip = client_ip(request)
    try:
        principal = sec.authenticate(body.username, body.password, body.totp, recovery_code=body.recovery_code,
                                     source=f"api:{ip}")
    except AuthenticationError as e:
        if e.reason == "mfa_required":
            user = sec.get_user(body.username)
            return {"status": "mfa_required", "challenge_token": st.auth.challenge(user),
                    "challenge_expires_in": st.options.mfa_challenge_ttl}
        raise _auth_fail(request, e) from None
    user = sec.get_user(principal.username)
    amr = ["pwd"] + (["otp"] if user.mfa_enabled else [])
    request.state.principal = principal
    return st.auth.issue(user, amr=amr, ip=ip, user_agent=request.headers.get("user-agent", ""),
                         enrol_only=principal.needs_mfa_enrolment)


@router.post("/login/mfa", response_model=S.TokenPair, dependencies=[Depends(public())],
             summary="Second login step: challenge token + TOTP or recovery code")
def login_mfa(body: S.MfaLoginRequest, request: Request) -> dict[str, Any]:
    st = api_state(request)
    try:
        claims = st.auth.decode(body.challenge_token, "mfa")
    except AuthenticationError as e:
        raise _auth_fail(request, e) from None
    username = str(claims["sub"])
    _login_limit(request, username)
    # one-time use: the challenge jti is remembered (DB cache, shared by all API processes)
    cache = st.platform.cache
    if cache.get("api.mfa_challenge", claims["jti"]):
        raise _auth_fail(request, AuthenticationError("token_invalid"))
    ip = client_ip(request)
    try:
        user = st.auth.verify_second_factor(username, totp=body.totp, recovery_code=body.recovery_code,
                                            source=f"api:{ip}")
    except AuthenticationError as e:
        raise _auth_fail(request, e) from None
    cache.set("api.mfa_challenge", claims["jti"], True, ttl=st.options.mfa_challenge_ttl + 60)
    st.platform.audit.record(username, "auth.login", "user", username, {"source": f"api:{ip}", "mfa": True})
    request.state.principal = st.platform.security.principal_for(user)
    return st.auth.issue(user, amr=["pwd", "otp"], ip=ip, user_agent=request.headers.get("user-agent", ""))


@router.post("/refresh", response_model=S.TokenPair, dependencies=[Depends(public())],
             summary="Rotate the refresh token and get a new access token")
def refresh(body: S.RefreshRequest, request: Request) -> dict[str, Any]:
    st = api_state(request)
    try:
        return st.auth.refresh(body.refresh_token, ip=client_ip(request),
                               user_agent=request.headers.get("user-agent", ""))
    except AuthenticationError as e:
        raise _auth_fail(request, e) from None


@router.post("/logout", response_model=S.Message)
def logout(body: S.LogoutRequest, request: Request,
           info: AuthInfo = Depends(authenticated(allow_enrol=True))) -> dict[str, Any]:
    st = api_state(request)
    n = 0
    if body.all_sessions and info.principal.user_id is not None:
        n = st.auth.revoke_user(info.principal.user_id, "logout_all")
    elif info.session_id:
        n = st.auth.revoke_family(info.session_id, "logout")
    st.platform.audit.record(actor(info), "auth.logout", "user", info.principal.username, {"sessions": n})
    return {"ok": True, "detail": f"{n} session token(s) revoked"}


@router.get("/me", response_model=S.Me)
def me(request: Request, info: AuthInfo = Depends(authenticated(allow_enrol=True))) -> dict[str, Any]:
    p = info.principal
    user = api_state(request).platform.security.get_user(p.username)
    return {"username": p.username, "user_id": p.user_id, "roles": list(p.roles), "permissions": sorted(p.permissions),
            "via": p.via, "mfa_enabled": bool(user and user.mfa_enabled), "mfa_enrolment_required": info.enrol_only,
            "token_id": p.token_id}


@router.get("/sessions", response_model=list[S.SessionOut])
def sessions(request: Request, info: AuthInfo = Depends(authenticated(interactive=True))) -> list[dict[str, Any]]:
    rows = api_state(request).auth.list_sessions(info.principal.user_id)
    return [{"family_id": r.family_id, "created_at": r.created_at, "auth_time": r.auth_time,
             "expires_at": r.expires_at, "ip": r.ip, "user_agent": r.user_agent} for r in rows]


@router.post("/mfa/enrol", response_model=S.MfaEnrolment, summary="Start TOTP enrolment")
def mfa_enrol(request: Request, info: AuthInfo = Depends(authenticated(allow_enrol=True, interactive=True))) -> dict:
    st = api_state(request)
    user = st.platform.security.get_user(info.principal.username)
    if user.mfa_enabled:
        raise ApiError(409, "MFA is already enabled; disable it first to re-enrol", code="conflict")
    e = st.platform.security.begin_mfa_enrolment(user.username, actor=actor(info))
    return {"secret": e.secret, "provisioning_uri": e.provisioning_uri,
            "qr_png_url": f"{st.options.base_path}/auth/mfa/qr.png"}


@router.get("/mfa/qr.png", summary="QR code (PNG) of the pending enrolment's provisioning URI",
            response_class=Response, responses={200: {"content": {"image/png": {}}}})
def mfa_qr(request: Request, info: AuthInfo = Depends(authenticated(allow_enrol=True, interactive=True))) -> Response:
    import pyotp
    import qrcode
    st = api_state(request)
    sec = st.platform.security
    from sqlalchemy import select

    from webcheck_pro.platform.security import User
    with st.platform.db.session_scope(readonly=True) as s:
        u = s.execute(select(User).where(User.username == info.principal.username)).scalar_one()
        pending = u.mfa_pending_secret
    if not pending:
        raise ApiError(404, "no MFA enrolment in progress (POST /auth/mfa/enrol first)", code="not-found")
    uri = pyotp.TOTP(pending).provisioning_uri(name=u.username, issuer_name=sec.issuer)
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return Response(buf.getvalue(), media_type="image/png", headers={"Cache-Control": "no-store"})


@router.post("/mfa/confirm", response_model=S.RecoveryCodes, summary="Activate MFA with a TOTP code")
def mfa_confirm(body: S.CodeRequest, request: Request,
                info: AuthInfo = Depends(authenticated(allow_enrol=True, interactive=True))) -> dict:
    st = api_state(request)
    try:
        codes = st.platform.security.confirm_mfa(info.principal.username, body.code, actor=actor(info))
    except ValueError as e:
        raise ApiError(409, str(e), code="conflict") from None
    except AuthenticationError as e:
        raise ApiError(400, "invalid TOTP code", code="mfa-invalid", reason=e.reason) from None
    return {"recovery_codes": codes}


@router.post("/mfa/disable", response_model=S.Message, summary="Disable own MFA (password + current code)")
def mfa_disable(body: S.StepUpRequest, request: Request,
                info: AuthInfo = Depends(authenticated(interactive=True))) -> dict:
    st = api_state(request)
    if st.platform.config.security.mfa_required:
        raise ApiError(409, "MFA is mandatory on this installation", code="conflict")
    st.auth.verify_second_factor(info.principal.username, totp=body.totp, recovery_code=body.recovery_code,
                                 password=body.password, source=f"api:{client_ip(request)}")
    st.platform.security.disable_mfa(info.principal.username, actor=actor(info))
    return {"ok": True, "detail": "MFA disabled"}


@router.post("/mfa/recovery-codes", response_model=S.RecoveryCodes, summary="Regenerate recovery codes")
def mfa_recovery(body: S.StepUpRequest, request: Request,
                 info: AuthInfo = Depends(authenticated(interactive=True))) -> dict:
    st = api_state(request)
    st.auth.verify_second_factor(info.principal.username, totp=body.totp, recovery_code=body.recovery_code,
                                 password=body.password, source=f"api:{client_ip(request)}")
    try:
        return {"recovery_codes": st.platform.security.regenerate_recovery_codes(info.principal.username,
                                                                               actor=actor(info))}
    except ValueError as e:
        raise ApiError(409, str(e), code="conflict") from None


@router.post("/password", response_model=S.Message, summary="Change own password (revokes all sessions)")
def change_password(body: S.PasswordChange, request: Request,
                    info: AuthInfo = Depends(authenticated(allow_enrol=True, interactive=True))) -> dict:
    st = api_state(request)
    try:
        st.platform.security.set_password(info.principal.username, body.new_password, actor=actor(info),
                                          current_password=body.current_password)
    except AuthenticationError as e:
        raise _auth_fail(request, e) from None
    st.auth.revoke_user(info.principal.user_id, "password_changed")
    return {"ok": True, "detail": "password changed; log in again"}


@router.post("/step-up", response_model=S.StepUpToken,
             summary="Re-authenticate (password + TOTP if enrolled) for dangerous operations")
def step_up(body: S.StepUpRequest, request: Request,
            info: AuthInfo = Depends(authenticated(interactive=True))) -> dict:
    st = api_state(request)
    tok = st.auth.step_up(info, password=body.password, totp=body.totp, recovery_code=body.recovery_code,
                          source=f"api:{client_ip(request)}")
    return {"step_up_token": tok, "expires_in": st.options.step_up_ttl, "header": "X-Step-Up-Token"}
