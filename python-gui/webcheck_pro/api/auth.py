"""Authentication core: access JWTs, rotating refresh tokens with reuse detection, MFA challenge
tokens, step-up tokens and bearer resolution (JWT or platform API token).

* Access token: JWT (``api.jwt_algorithm``, default HS256) signed with secret ``api.jwt_secret`` from the
  encrypted SecretStore (generated on first use). :func:`rotate_jwt_secret` keeps the previous secret
  as ``api.jwt_secret_previous`` so tokens issued before a rotation stay valid until they expire.
* Refresh token: opaque ``wcpr_…`` string, stored as SHA-256 in ``api_refresh_tokens``; one family per
  login, rotated on every use; re-use of a rotated/revoked token revokes the whole family.
* Every request re-checks the user (active, password unchanged since issue) and the session family
  (not revoked), so logout / disable / password change take effect immediately.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt
from sqlalchemy import delete, select, update

from webcheck_pro.platform.db import utcnow
from webcheck_pro.platform.security import AuthenticationError, Principal, User

from .models import ApiRefreshToken
from .options import ApiOptions

JWT_SECRET = "api.jwt_secret"
JWT_SECRET_PREVIOUS = "api.jwt_secret_previous"
ISSUER = "webcheck-pro"
AUDIENCE = "wcp-api"
REFRESH_PREFIX = "wcpr_"


def _aware(t: _dt.datetime) -> _dt.datetime:
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def rotate_jwt_secret(platform: Any, actor: str = "system") -> None:
    """Generate a new signing secret; the old one is kept for verification of unexpired tokens."""
    cur = platform.secrets.get(JWT_SECRET)
    if cur:
        platform.secrets.set(JWT_SECRET_PREVIOUS, cur, description="previous API JWT signing key", actor=actor)
    platform.secrets.set(JWT_SECRET, secrets.token_urlsafe(64), description="API JWT signing key", actor=actor)
    platform.audit.record(actor, "api.jwt_rotate", "secret", JWT_SECRET, {})


@dataclass
class AuthInfo:
    principal: Principal
    claims: dict[str, Any] = field(default_factory=dict)

    @property
    def via(self) -> str:
        return self.principal.via

    @property
    def enrol_only(self) -> bool:
        return bool(self.claims.get("enrol"))

    @property
    def session_id(self) -> str | None:
        return self.claims.get("sid")


class AuthService:
    def __init__(self, platform: Any, options: ApiOptions):
        self.platform = platform
        self.options = options
        self._keys: tuple[float, list[str]] | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------ keys --
    def keys(self) -> list[str]:
        with self._lock:
            if self._keys and time.monotonic() - self._keys[0] < 30:
                return self._keys[1]
            cur = self.platform.secrets.get(JWT_SECRET)
            if not cur:
                self.platform.secrets.set(JWT_SECRET, secrets.token_urlsafe(64), description="API JWT signing key",
                                          actor="api")
                cur = self.platform.secrets.get(JWT_SECRET)
            keys = [cur]
            prev = self.platform.secrets.get(JWT_SECRET_PREVIOUS)
            if prev and prev != cur and self._previous_key_in_grace():
                keys.append(prev)
            self._keys = (time.monotonic(), keys)
            return keys

    def _previous_key_in_grace(self) -> bool:
        """The previous signing key only verifies tokens for as long as a token signed just before the
        rotation can live. Accepting it forever would make rotation useless after a key compromise: whoever
        holds the old key could keep minting fresh tokens. Keys supplied through the environment carry no
        timestamp and are trusted as configured."""
        info = next((i for i in self.platform.secrets.list() if i.name == JWT_SECRET_PREVIOUS), None)
        if info is None or info.updated_at is None:
            return True
        grace = max(self.options.access_token_ttl, self.options.step_up_ttl, self.options.mfa_challenge_ttl) + 60
        return _aware(utcnow()) < _aware(info.updated_at) + _dt.timedelta(seconds=grace)

    def invalidate_key_cache(self) -> None:
        with self._lock:
            self._keys = None

    def encode(self, claims: dict[str, Any], ttl: int) -> str:
        now = int(time.time())
        body = {"iss": ISSUER, "aud": AUDIENCE, "iat": now, "nbf": now, "exp": now + int(ttl),
                "jti": uuid.uuid4().hex, **claims}
        return jwt.encode(body, self.keys()[0], algorithm=self.options.jwt_algorithm)

    def decode(self, token: str, typ: str) -> dict[str, Any]:
        last: Exception | None = None
        for key in self.keys():
            try:
                claims = jwt.decode(token, key, algorithms=[self.options.jwt_algorithm], audience=AUDIENCE,
                                    issuer=ISSUER, options={"require": ["exp", "iat", "nbf", "iss", "aud", "sub", "typ", "jti"]}, leeway=5)
            except jwt.InvalidSignatureError as e:
                last = e
                continue
            except jwt.PyJWTError:
                raise AuthenticationError("token_invalid") from None
            if claims.get("typ") != typ:
                raise AuthenticationError("token_invalid")
            return claims
        raise AuthenticationError("token_invalid") from last

    # ------------------------------------------------------- sessions --
    def issue(self, user: User, *, amr: list[str], ip: str = "", user_agent: str = "", enrol_only: bool = False,
              family_id: str | None = None, parent_id: int | None = None,
              auth_time: _dt.datetime | None = None) -> dict[str, Any]:
        family_id = family_id or uuid.uuid4().hex
        # same clock as User.password_changed_at, so refresh() can tell whether the password changed since
        auth_time = auth_time or self.platform.security._now()
        refresh = REFRESH_PREFIX + secrets.token_urlsafe(32)
        now = utcnow()
        with self.platform.db.session_scope() as s:
            s.add(ApiRefreshToken(family_id=family_id, user_id=user.id, token_hash=_sha(refresh), parent_id=parent_id,
                                  amr=list(amr), auth_time=auth_time, created_at=now,
                                  expires_at=now + _dt.timedelta(seconds=self.options.refresh_token_ttl),
                                  ip=ip[:64], user_agent=user_agent[:300], enrol_only=enrol_only))
            # opportunistic cleanup of this user's long-expired tokens
            s.execute(delete(ApiRefreshToken).where(ApiRefreshToken.user_id == user.id,
                                                    ApiRefreshToken.expires_at < now - _dt.timedelta(days=1)))
        access = self.encode({"sub": user.username, "uid": user.id, "sid": family_id, "typ": "access", "amr": amr,
                              "auth_time": int(auth_time.timestamp()), "enrol": enrol_only,
                              "pwc": int(user.password_changed_at.timestamp())}, self.options.access_token_ttl)
        return {"access_token": access, "token_type": "bearer", "expires_in": self.options.access_token_ttl,
                "refresh_token": refresh, "refresh_expires_in": self.options.refresh_token_ttl,
                "mfa_enrolment_required": enrol_only}

    def refresh(self, token: str, *, ip: str = "", user_agent: str = "") -> dict[str, Any]:
        if not token or not token.startswith(REFRESH_PREFIX) or len(token) > 200:
            raise AuthenticationError("token_invalid")
        now = utcnow()
        with self.platform.db.session_scope() as s:
            row = s.execute(select(ApiRefreshToken).where(ApiRefreshToken.token_hash == _sha(token))).scalar_one_or_none()
            if row is None:
                raise AuthenticationError("token_invalid")
            if row.used_at is not None or row.revoked_at is not None:
                fam, uid = row.family_id, row.user_id
                s.execute(update(ApiRefreshToken).where(ApiRefreshToken.family_id == fam,
                                                        ApiRefreshToken.revoked_at.is_(None))
                          .values(revoked_at=now, revoked_reason="reuse_detected"))
                reuse = True
            else:
                reuse = False
                if row.expires_at <= now:
                    raise AuthenticationError("token_invalid")
                # compare-and-set: of two concurrent refreshes with the same token only one may win (a plain
                # read-modify-write lets both through under READ COMMITTED on PostgreSQL)
                won = s.execute(update(ApiRefreshToken).where(ApiRefreshToken.id == row.id,
                                                              ApiRefreshToken.used_at.is_(None),
                                                              ApiRefreshToken.revoked_at.is_(None))
                                .values(used_at=now).execution_options(synchronize_session=False)).rowcount
                fam, uid, amr, auth_time, parent, enrol = (row.family_id, row.user_id, list(row.amr or []),
                                                           row.auth_time, row.id, row.enrol_only)
                if won != 1:
                    s.execute(update(ApiRefreshToken).where(ApiRefreshToken.family_id == fam,
                                                            ApiRefreshToken.revoked_at.is_(None))
                              .values(revoked_at=now, revoked_reason="reuse_detected"))
                    reuse = True
                user = s.get(User, uid)
                stale = user is not None and _aware(user.password_changed_at) > _aware(auth_time)
        if reuse:
            self.platform.audit.record(str(uid), "auth.refresh_reuse", "session", fam, {"ip": ip})
            raise AuthenticationError("token_invalid", "refresh token reuse detected; session revoked")
        if user is None or not user.is_active:
            self.revoke_family(fam, "user_disabled")
            raise AuthenticationError("disabled")
        if stale:
            # the password was changed or reset (API, GUI or CLI) after this session logged in
            self.revoke_family(fam, "password_changed")
            raise AuthenticationError("token_invalid", "password changed; please log in again")
        return self.issue(user, amr=amr, ip=ip, user_agent=user_agent, family_id=fam, parent_id=parent,
                          auth_time=auth_time, enrol_only=enrol)

    def revoke_family(self, family_id: str, reason: str = "logout") -> int:
        with self.platform.db.session_scope() as s:
            return s.execute(update(ApiRefreshToken).where(ApiRefreshToken.family_id == family_id,
                                                           ApiRefreshToken.revoked_at.is_(None))
                             .values(revoked_at=utcnow(), revoked_reason=reason)).rowcount

    def revoke_user(self, user_id: int, reason: str) -> int:
        with self.platform.db.session_scope() as s:
            return s.execute(update(ApiRefreshToken).where(ApiRefreshToken.user_id == user_id,
                                                           ApiRefreshToken.revoked_at.is_(None))
                             .values(revoked_at=utcnow(), revoked_reason=reason)).rowcount

    def family_revoked(self, family_id: str) -> bool:
        with self.platform.db.session_scope(readonly=True) as s:
            row = s.execute(select(ApiRefreshToken.id).where(
                ApiRefreshToken.family_id == family_id, ApiRefreshToken.revoked_at.is_not(None),
                ApiRefreshToken.revoked_reason != "rotated").limit(1)).first()
            exists = s.execute(select(ApiRefreshToken.id).where(ApiRefreshToken.family_id == family_id).limit(1)).first()
        return row is not None or exists is None

    def list_sessions(self, user_id: int) -> list[ApiRefreshToken]:
        now = utcnow()
        with self.platform.db.session_scope(readonly=True) as s:
            return list(s.execute(select(ApiRefreshToken).where(
                ApiRefreshToken.user_id == user_id, ApiRefreshToken.revoked_at.is_(None),
                ApiRefreshToken.used_at.is_(None), ApiRefreshToken.expires_at > now)
                .order_by(ApiRefreshToken.id.desc())).scalars())

    # --------------------------------------------------------- bearer --
    def resolve(self, token: str) -> AuthInfo:
        token = (token or "").strip()
        sec = self.platform.security
        if token.startswith(sec.TOKEN_PREFIX):
            return AuthInfo(sec.authenticate_token(token), {"typ": "api_token"})
        claims = self.decode(token, "access")
        user = sec.get_user(str(claims["sub"]))
        if user is None or user.id != claims.get("uid"):
            raise AuthenticationError("token_invalid")
        if not user.is_active:
            raise AuthenticationError("disabled")
        if int(user.password_changed_at.timestamp()) != int(claims.get("pwc", -1)):
            raise AuthenticationError("token_invalid", "password changed; please log in again")
        if not claims.get("sid") or self.family_revoked(str(claims["sid"])):
            raise AuthenticationError("token_invalid", "session revoked")
        return AuthInfo(sec.principal_for(user), claims)

    # ------------------------------------------------------------ MFA --
    def challenge(self, user: User) -> str:
        return self.encode({"sub": user.username, "uid": user.id, "typ": "mfa"}, self.options.mfa_challenge_ttl)

    def verify_second_factor(self, username: str, *, totp: str | None, recovery_code: str | None,
                             source: str = "", password: str | None = None) -> User:
        """Check TOTP / recovery code (and optionally the password) with lockout accounting."""
        sec = self.platform.security
        now = sec._now()
        reason = ""
        with self.platform.db.session_scope() as s:
            u = s.execute(select(User).where(User.username == username.lower())).scalar_one_or_none()
            if u is None:
                reason = "invalid_credentials"
            elif u.locked_until is not None and u.locked_until > now:
                reason = "locked"
            elif not u.is_active:
                reason = "disabled"
            elif password is not None and not sec.verify_password(u.password_hash, password):
                reason = "invalid_credentials"
                sec._register_failure(u, now)
            elif u.mfa_enabled:
                ok = False
                if totp:
                    ok = sec._verify_totp(u, totp)
                elif recovery_code:
                    ok = sec._use_recovery_code(s, u, recovery_code, now)
                if not (totp or recovery_code):
                    reason = "mfa_required"
                elif not ok:
                    reason = "mfa_invalid"
                    sec._register_failure(u, now)
            elif password is None:
                reason = "mfa_invalid"      # no second factor configured: challenge cannot be completed
            if not reason:
                u.failed_logins, u.locked_until = 0, None
            user = u
        if reason:
            self.platform.audit.record(username, "auth.failure", "user", username, {"reason": reason, "source": source,
                                                                                  "step": "second_factor"})
            raise AuthenticationError(reason)
        return user

    def step_up(self, info: AuthInfo, *, password: str, totp: str | None = None, recovery_code: str | None = None,
                source: str = "") -> str:
        if info.via != "password":
            raise AuthenticationError("invalid_credentials", "step-up requires an interactive (password) session")
        user = self.verify_second_factor(info.principal.username, totp=totp, recovery_code=recovery_code,
                                         source=source, password=password)
        self.platform.audit.record(user.username, "auth.step_up", "user", user.username, {"source": source})
        return self.encode({"sub": user.username, "sid": info.session_id, "typ": "step_up"}, self.options.step_up_ttl)

    def check_step_up(self, info: AuthInfo, token: str | None) -> bool:
        if not token or info.via != "password":
            return False
        try:
            c = self.decode(token, "step_up")
        except AuthenticationError:
            return False
        return c.get("sub") == info.principal.username and c.get("sid") == info.session_id
