"""Users, roles & permissions (RBAC), argon2id passwords, TOTP MFA, API tokens (``platform.security``).

Built-in roles: ``admin`` (everything), ``analyst`` (run scans/crawls/research, manage vulns, export),
``auditor`` (read everything + audit log), ``viewer`` (read only). Domains add permissions with
:meth:`SecurityService.register_permission` (call in ``register(platform)``)::

    platform.security.register_permission("crawl:run", "Start crawls", roles=["analyst"])
    principal = platform.security.authenticate("alice", "pw", totp="123456")
    principal.require("crawl:run")             # raises PermissionDenied

Desktop single-user mode (``general.local_mode``) uses :meth:`SecurityService.local_principal`.
"""

from __future__ import annotations

import base64
import datetime as _dt
import fnmatch
import hashlib
import hmac
import logging
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import Boolean, ForeignKey, Integer, String, Text, delete, func, select
from sqlalchemy.orm import Mapped, mapped_column

from .config import SecuritySettings
from .crypto import EncryptedText
from .db import Base, BigIntPK, Database, JSONType, UTCDateTime, lock_key, utcnow

log = logging.getLogger(__name__)

# --------------------------------------------------------- permissions --
PERMISSIONS: dict[str, str] = {
    "scan:run": "Run website security/OSINT scans",
    "crawl:run": "Run website crawls",
    "vuln:read": "View vulnerability intelligence",
    "vuln:manage": "Manage inventory, SBOMs, vulnerability sync and rules",
    "research:run": "Run business/professional research queries",
    "research:read": "View research records",
    "data:read": "View collected data and reports",
    "data:export": "Export data and reports",
    "data:delete": "Delete collected data",
    "jobs:manage": "Cancel/retry background jobs and edit schedules",
    "ai:use": "Use AI-assisted research features",
    "users:manage": "Create and manage users, roles and tokens",
    "settings:manage": "Change settings, connectors and secrets",
    "audit:read": "Read and verify the audit log",
    "privacy:manage": "Handle consent and data-subject requests, retention",
    "backup:manage": "Create and restore backups",
}

BUILTIN_ROLES: dict[str, tuple[str, list[str]]] = {
    "admin": ("Full access", ["*"]),
    "analyst": ("Research and security analysis", [
        "scan:run", "crawl:run", "vuln:read", "vuln:manage", "research:run", "research:read", "data:read",
        "data:export", "jobs:manage", "ai:use"]),
    "auditor": ("Read-only access plus the audit log", [
        "vuln:read", "research:read", "data:read", "audit:read"]),
    "viewer": ("Read-only access", ["vuln:read", "research:read", "data:read"]),
}

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "qwertyuiop", "letmein", "welcome", "iloveyou",
    "admin", "administrator", "changeme", "passw0rd", "p@ssw0rd", "1q2w3e4r5t6y", "qwerty123456",
    "abc123456789", "trustno1", "monkey", "dragon", "football", "baseball", "sunshine", "princess",
    "superman", "starwars", "whatever", "correcthorsebatterystaple", "000000000000", "111111111111",
    "webcheckpro", "webcheck", "secret", "letmein123", "welcome123", "admin123456", "password1234",
}


class AuthenticationError(Exception):
    """``reason`` in: invalid_credentials, locked, disabled, mfa_required, mfa_invalid, token_invalid."""

    def __init__(self, reason: str, message: str | None = None):
        self.reason = reason
        super().__init__(message or reason.replace("_", " "))


class PermissionDenied(Exception):
    pass


class PasswordPolicyError(ValueError):
    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("; ".join(problems))


# -------------------------------------------------------------- models --
class Role(Base):
    __tablename__ = "roles"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    permissions: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    email: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_secret: Mapped[str | None] = mapped_column(EncryptedText("totp"), nullable=True)
    mfa_pending_secret: Mapped[str | None] = mapped_column(EncryptedText("totp-pending"), nullable=True)
    mfa_last_step: Mapped[int] = mapped_column(BigIntPK, nullable=False, default=0)
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_login_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    password_changed_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class UserRole(Base):
    __tablename__ = "user_roles"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(ForeignKey("roles.name", ondelete="CASCADE"), primary_key=True)


class RecoveryCode(Base):
    __tablename__ = "user_recovery_codes"
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    used_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class ApiToken(Base):
    __tablename__ = "api_tokens"
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    prefix: Mapped[str] = mapped_column(String(16), unique=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    scopes: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)   # [] = all user permissions
    expires_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_used_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    revoked_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


MODELS = (Role, User, UserRole, RecoveryCode, ApiToken)


# ----------------------------------------------------------- principal --
def permission_matches(granted: Iterable[str], wanted: str) -> bool:
    for g in granted:
        if g == "*" or g == wanted or (g.endswith(":*") and wanted.startswith(g[:-1])) or \
                ("*" in g and fnmatch.fnmatchcase(wanted, g)):
            return True
    return False


@dataclass(frozen=True)
class Principal:
    """An authenticated identity with its effective permissions."""
    username: str
    user_id: int | None
    roles: tuple[str, ...]
    permissions: frozenset[str]
    via: str = "password"                 # password | token | local | system
    needs_mfa_enrolment: bool = False
    token_id: int | None = None

    def has(self, permission: str) -> bool:
        return permission_matches(self.permissions, permission)

    def require(self, permission: str) -> None:
        if not self.has(permission):
            raise PermissionDenied(f"{self.username} lacks permission {permission!r}")

    @classmethod
    def system(cls, name: str = "system") -> "Principal":
        return cls(name, None, ("admin",), frozenset({"*"}), via="system")


@dataclass
class MfaEnrolment:
    secret: str
    provisioning_uri: str


def _norm_username(u: str) -> str:
    u = (u or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._@\-]{0,63}", u):
        raise ValueError("usernames: 1-64 chars of letters, digits, . _ @ - (starting alphanumeric)")
    return u


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _norm_code(code: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (code or "").lower())


# ------------------------------------------------------------- service --
class SecurityService:
    TOKEN_PREFIX = "wcp_"
    RECOVERY_CODES = 10

    def __init__(self, db: Database, settings: SecuritySettings, *, audit: Callable[..., Any] | None = None,
                 issuer: str = "WebCheck Pro", clock: Callable[[], float] = time.time):
        self.db = db
        self.settings = settings
        self._audit = audit or (lambda *a, **k: None)
        self.issuer = issuer
        self.clock = clock
        self.hasher = PasswordHasher(time_cost=settings.argon2_time_cost, memory_cost=settings.argon2_memory_kib,
                                     parallelism=settings.argon2_parallelism)
        self._dummy_hash = self.hasher.hash(secrets.token_urlsafe(16))
        self.permissions: dict[str, str] = dict(PERMISSIONS)
        self.role_defaults: dict[str, tuple[str, list[str]]] = {k: (d, list(p)) for k, (d, p) in BUILTIN_ROLES.items()}

    def _now(self) -> _dt.datetime:
        return _dt.datetime.fromtimestamp(self.clock(), _dt.timezone.utc)

    # ------------------------------------------------------ permissions --
    def register_permission(self, name: str, description: str, roles: Iterable[str] = ()) -> None:
        """Declare a permission and grant it to built-in roles (``admin`` always has everything)."""
        if not re.fullmatch(r"[a-z0-9_.-]+:[a-z0-9_.*-]+", name):
            raise ValueError("permission names look like 'domain:action'")
        self.permissions[name] = description
        for r in roles:
            if r in self.role_defaults and name not in self.role_defaults[r][1]:
                self.role_defaults[r][1].append(name)

    def sync_roles(self) -> None:
        """Upsert built-in roles with the current default permission sets (called on startup)."""
        with self.db.session_scope() as s:
            for name, (desc, perms) in self.role_defaults.items():
                role = s.get(Role, name)
                if role is None:
                    s.add(Role(name=name, description=desc, permissions=sorted(perms), builtin=True))
                elif role.builtin:
                    role.permissions = sorted(set(perms))
                    role.description = desc

    def create_role(self, name: str, permissions: Iterable[str], description: str = "", *, actor: str = "system") -> None:
        if name in self.role_defaults:
            raise ValueError("cannot redefine a built-in role")
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", name or ""):
            raise ValueError("role names: 1-64 chars of lowercase letters, digits, . _ - (starting alphanumeric)")
        permissions = list(permissions)
        unknown = [p for p in permissions if not self.is_known_permission(p)]
        if unknown:   # a typo would otherwise silently grant nothing (or something unintended later)
            raise ValueError(f"unknown permissions: {sorted(set(unknown))}")
        with self.db.session_scope() as s:
            role = s.get(Role, name) or Role(name=name, builtin=False)
            role.permissions, role.description = sorted(set(permissions)), description
            s.add(role)
        self._audit(actor, "role.save", "role", name, {"permissions": sorted(set(permissions))})

    def is_known_permission(self, perm: str) -> bool:
        """``*``, ``domain:*`` for a domain that has permissions, or a registered permission."""
        if perm == "*" or perm in self.permissions:
            return True
        if perm.endswith(":*"):
            return any(p.startswith(perm[:-1]) for p in self.permissions)
        return False

    def permission_matrix(self) -> dict[str, dict[str, bool]]:
        """``{role: {permission: granted}}`` for every stored role and registered permission – for
        reviews/exports of the RBAC configuration."""
        perms = sorted(self.permissions)
        return {r.name: {p: permission_matches(r.permissions or [], p) for p in perms} for r in self.list_roles()}

    def list_roles(self) -> list[Role]:
        with self.db.session_scope(readonly=True) as s:
            return list(s.execute(select(Role).order_by(Role.name)).scalars())

    # --------------------------------------------------------- passwords --
    def check_password_policy(self, password: str, username: str = "") -> list[str]:
        p = []
        st = self.settings
        if len(password) < st.password_min_length:
            p.append(f"must be at least {st.password_min_length} characters")
        if len(password) > 1024:
            p.append("must be at most 1024 characters")
        classes = sum(bool(re.search(rx, password)) for rx in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
        if classes < st.password_min_classes:
            p.append(f"must contain at least {st.password_min_classes} of: lowercase, uppercase, digit, symbol")
        if password.lower() in COMMON_PASSWORDS or len(set(password)) < 4:
            p.append("is too common or too repetitive")
        if username and len(username) >= 3 and username.lower() in password.lower():
            p.append("must not contain the username")
        return p

    def hash_password(self, password: str, username: str = "", *, enforce_policy: bool = True) -> str:
        if enforce_policy:
            problems = self.check_password_policy(password, username)
            if problems:
                raise PasswordPolicyError(problems)
        return self.hasher.hash(password)

    def verify_password(self, password_hash: str, password: str) -> bool:
        try:
            return self.hasher.verify(password_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    # ------------------------------------------------------------- users --
    def has_users(self) -> bool:
        with self.db.session_scope(readonly=True) as s:
            return bool(s.execute(select(func.count()).select_from(User)).scalar_one())

    def create_user(self, username: str, password: str, roles: Iterable[str] = ("viewer",), *,
                    display_name: str = "", email: str = "", actor: str = "system") -> User:
        uname = _norm_username(username)
        roles = list(dict.fromkeys(roles))
        pw_hash = self.hash_password(password, uname)
        with self.db.session_scope() as s:
            if s.execute(select(User.id).where(User.username == uname)).first():
                raise ValueError(f"user {uname!r} already exists")
            self._check_roles(s, roles)
            u = User(username=uname, display_name=display_name, email=email, password_hash=pw_hash)
            s.add(u)
            s.flush()
            for r in roles:
                s.add(UserRole(user_id=u.id, role=r))
        self._audit(actor, "user.create", "user", uname, {"roles": roles})
        return u

    def bootstrap_admin(self, username: str, password: str) -> User:
        """First-run: create the initial admin. Refuses if any user exists."""
        if self.has_users():
            raise ValueError("users already exist; bootstrap is only allowed on first run")
        return self.create_user(username, password, ["admin"], actor="bootstrap")

    def _check_roles(self, s: Any, roles: Iterable[str]) -> None:
        for r in roles:
            if s.get(Role, r) is None:
                raise ValueError(f"unknown role {r!r}")

    def get_user(self, username: str) -> User | None:
        with self.db.session_scope(readonly=True) as s:
            return s.execute(select(User).where(User.username == username.strip().lower())).scalar_one_or_none()

    def _user(self, s: Any, username: str) -> User:
        u = s.execute(select(User).where(User.username == username.strip().lower())).scalar_one_or_none()
        if u is None:
            raise KeyError(f"no such user {username!r}")
        return u

    def list_users(self) -> list[tuple[User, list[str]]]:
        with self.db.session_scope(readonly=True) as s:
            users = list(s.execute(select(User).order_by(User.username)).scalars())
            roles: dict[int, list[str]] = {}
            for ur in s.execute(select(UserRole)).scalars():
                roles.setdefault(ur.user_id, []).append(ur.role)
        return [(u, sorted(roles.get(u.id, []))) for u in users]

    def user_roles(self, user_id: int) -> list[str]:
        with self.db.session_scope(readonly=True) as s:
            return sorted(r for (r,) in s.execute(select(UserRole.role).where(UserRole.user_id == user_id)))

    def set_roles(self, username: str, roles: Iterable[str], *, actor: str = "system") -> None:
        roles = list(dict.fromkeys(roles))
        with self.db.session_scope() as s:
            self.db.advisory_lock(s, lock_key("wcp:admins"))
            u = self._user(s, username)
            self._check_roles(s, roles)
            if "admin" not in roles and self._is_last_admin(s, u.id):
                raise ValueError("cannot remove the admin role from the last active admin")
            s.execute(delete(UserRole).where(UserRole.user_id == u.id))
            for r in roles:
                s.add(UserRole(user_id=u.id, role=r))
        self._audit(actor, "user.roles", "user", username, {"roles": roles})

    def _is_last_admin(self, s: Any, user_id: int) -> bool:
        # callers hold the "wcp:admins" advisory lock: on PostgreSQL (READ COMMITTED) two concurrent
        # demotions could otherwise each see the other admin and leave none
        admins = s.execute(select(UserRole.user_id).join(User, User.id == UserRole.user_id).where(
            UserRole.role == "admin", User.is_active.is_(True))).scalars().all()
        return list(admins) == [user_id]

    def set_active(self, username: str, active: bool, *, actor: str = "system") -> None:
        with self.db.session_scope() as s:
            self.db.advisory_lock(s, lock_key("wcp:admins"))
            u = self._user(s, username)
            if not active and self._is_last_admin(s, u.id):
                raise ValueError("cannot disable the last active admin")
            u.is_active = active
        self._audit(actor, "user.enable" if active else "user.disable", "user", username, {})

    def delete_user(self, username: str, *, actor: str = "system") -> None:
        with self.db.session_scope() as s:
            self.db.advisory_lock(s, lock_key("wcp:admins"))
            u = self._user(s, username)
            if self._is_last_admin(s, u.id):
                raise ValueError("cannot delete the last active admin")
            s.delete(u)
        self._audit(actor, "user.delete", "user", username, {})

    def set_password(self, username: str, new_password: str, *, actor: str = "system",
                     current_password: str | None = None) -> None:
        with self.db.session_scope() as s:
            u = self._user(s, username)
            if current_password is not None and not self.verify_password(u.password_hash, current_password):
                raise AuthenticationError("invalid_credentials")
            u.password_hash = self.hash_password(new_password, u.username)
            u.password_changed_at = self._now()
            u.failed_logins = 0
            u.locked_until = None
        self._audit(actor, "user.password", "user", username, {})

    def unlock(self, username: str, *, actor: str = "system") -> None:
        with self.db.session_scope() as s:
            u = self._user(s, username)
            u.failed_logins, u.locked_until = 0, None
        self._audit(actor, "user.unlock", "user", username, {})

    # ----------------------------------------------------------- authn --
    def principal_for(self, user: User, *, via: str = "password", scopes: Iterable[str] | None = None,
                      token_id: int | None = None) -> Principal:
        with self.db.session_scope(readonly=True) as s:
            roles = sorted(r for (r,) in s.execute(select(UserRole.role).where(UserRole.user_id == user.id)))
            perms: set[str] = set()
            for role in s.execute(select(Role).where(Role.name.in_(roles))).scalars():
                perms.update(role.permissions or [])
        if scopes:
            scopes = list(scopes)
            perms = {sc for sc in scopes if permission_matches(perms, sc)}
        return Principal(user.username, user.id, tuple(roles), frozenset(perms), via,
                         needs_mfa_enrolment=bool(self.settings.mfa_required and not user.mfa_enabled
                                                  and via == "password"),
                         token_id=token_id)

    def local_principal(self) -> Principal:
        """Identity for desktop single-user mode (no login, full permissions)."""
        return Principal("local", None, ("admin",), frozenset({"*"}), via="local")

    def authenticate(self, username: str, password: str, totp: str | None = None, *,
                     recovery_code: str | None = None, source: str = "") -> Principal:
        """Verify password (+ TOTP or recovery code when MFA is enabled). Raises
        :class:`AuthenticationError`; failures count towards lockout."""
        try:
            uname = _norm_username(username)
        except ValueError:
            self.verify_password(self._dummy_hash, password)
            raise AuthenticationError("invalid_credentials") from None
        now = self._now()
        with self.db.session_scope() as s:
            u = s.execute(select(User).where(User.username == uname)).scalar_one_or_none()
            if u is None:
                self.verify_password(self._dummy_hash, password)
                reason = "invalid_credentials"
            elif not self.verify_password(u.password_hash, password):
                # checked before the lock state: a wrong password on a locked account gets the same
                # generic answer as on any other account (no account-existence oracle via "locked")
                reason = "invalid_credentials"
                if not (u.locked_until is not None and u.locked_until > now):
                    self._register_failure(u, now)
            elif u.locked_until is not None and u.locked_until > now:
                reason = "locked"           # only revealed to someone who knows the password
            elif not u.is_active:
                reason = "disabled"
            elif u.mfa_enabled and not totp and not recovery_code:
                reason = "mfa_required"     # correct password: not counted as failure
            elif u.mfa_enabled and totp and not self._verify_totp(u, totp):
                reason = "mfa_invalid"
                self._register_failure(u, now)
            elif u.mfa_enabled and not totp and recovery_code and not self._use_recovery_code(s, u, recovery_code, now):
                reason = "mfa_invalid"
                self._register_failure(u, now)
            else:
                reason = ""
                u.failed_logins, u.locked_until, u.last_login_at = 0, None, now
                if self.hasher.check_needs_rehash(u.password_hash):
                    u.password_hash = self.hasher.hash(password)
            user = u
        if reason:
            self._audit(uname, "auth.failure", "user", uname, {"reason": reason, "source": source})
            raise AuthenticationError(reason)
        self._audit(uname, "auth.login", "user", uname, {"source": source, "mfa": bool(user.mfa_enabled)})
        return self.principal_for(user)

    def _register_failure(self, u: User, now: _dt.datetime) -> None:
        u.failed_logins += 1
        if u.failed_logins >= self.settings.max_failed_logins:
            u.locked_until = now + _dt.timedelta(minutes=self.settings.lockout_minutes)
            u.failed_logins = 0
            log.warning("user %s locked after repeated failed logins", u.username)

    # --------------------------------------------------------------- MFA --
    def _verify_totp(self, u: User, code: str, secret: str | None = None) -> bool:
        secret = secret or u.mfa_secret
        code = re.sub(r"\s", "", code or "")
        if not secret or not re.fullmatch(r"\d{6}", code):
            return False
        totp = pyotp.TOTP(secret)
        now_step = int(self.clock() // totp.interval)
        for step in (now_step - 1, now_step, now_step + 1):
            if step <= (u.mfa_last_step or 0):
                continue          # replay protection: each code (time step) works once
            if hmac.compare_digest(totp.at(step * totp.interval), code):
                u.mfa_last_step = step
                return True
        return False

    def begin_mfa_enrolment(self, username: str, *, actor: str | None = None) -> MfaEnrolment:
        secret = pyotp.random_base32()
        with self.db.session_scope() as s:
            u = self._user(s, username)
            u.mfa_pending_secret = secret
        uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=self.issuer)
        self._audit(actor or username, "mfa.enrol_start", "user", username, {})
        return MfaEnrolment(secret, uri)

    def confirm_mfa(self, username: str, code: str, *, actor: str | None = None) -> list[str]:
        """Activate the pending TOTP secret if ``code`` is valid; returns fresh recovery codes."""
        failed = False
        with self.db.session_scope() as s:
            u = self._user(s, username)
            if not u.mfa_pending_secret:
                raise ValueError("no MFA enrolment in progress")
            now = self._now()
            if u.locked_until is not None and u.locked_until > now:
                raise AuthenticationError("locked")
            if not self._verify_totp(u, code, u.mfa_pending_secret):
                self._register_failure(u, now)      # committed: enrolment codes cannot be brute-forced
                failed = True
            else:
                u.mfa_secret, u.mfa_pending_secret, u.mfa_enabled = u.mfa_pending_secret, None, True
                u.failed_logins = 0
                codes = self._new_recovery_codes(s, u)
        if failed:
            self._audit(actor or username, "mfa.enrol_failure", "user", username, {})
            raise AuthenticationError("mfa_invalid")
        self._audit(actor or username, "mfa.enabled", "user", username, {})
        return codes

    def disable_mfa(self, username: str, *, actor: str = "system") -> None:
        with self.db.session_scope() as s:
            u = self._user(s, username)
            u.mfa_enabled, u.mfa_secret, u.mfa_pending_secret = False, None, None
            s.execute(delete(RecoveryCode).where(RecoveryCode.user_id == u.id))
        self._audit(actor, "mfa.disabled", "user", username, {})

    def regenerate_recovery_codes(self, username: str, *, actor: str | None = None) -> list[str]:
        with self.db.session_scope() as s:
            u = self._user(s, username)
            if not u.mfa_enabled:
                raise ValueError("MFA is not enabled")
            codes = self._new_recovery_codes(s, u)
        self._audit(actor or username, "mfa.recovery_codes", "user", username, {})
        return codes

    def _new_recovery_codes(self, s: Any, u: User) -> list[str]:
        s.execute(delete(RecoveryCode).where(RecoveryCode.user_id == u.id))
        codes = []
        for _ in range(self.RECOVERY_CODES):
            raw = base64.b32encode(secrets.token_bytes(7)).decode().lower().rstrip("=")[:10]
            code = f"{raw[:5]}-{raw[5:]}"
            codes.append(code)
            s.add(RecoveryCode(user_id=u.id, code_hash=_sha256(_norm_code(code))))
        return codes

    def _use_recovery_code(self, s: Any, u: User, code: str, now: _dt.datetime) -> bool:
        h = _sha256(_norm_code(code))
        rows = s.execute(select(RecoveryCode).where(RecoveryCode.user_id == u.id, RecoveryCode.used_at.is_(None))).scalars()
        for rc in rows:
            if hmac.compare_digest(rc.code_hash, h):
                rc.used_at = now
                return True
        return False

    # ------------------------------------------------------------ tokens --
    def create_token(self, username: str, name: str = "", *, scopes: Iterable[str] = (),
                     expires_days: float | None = None, actor: str | None = None) -> tuple[str, ApiToken]:
        """Create an API token; the plaintext is returned once and stored only as a hash.
        ``scopes`` restricts the token to a subset of the user's permissions ([] = all).
        ``expires_days`` defaults to ``security.token_default_days`` (0 = never)."""
        days = self.settings.token_default_days if expires_days is None else expires_days
        prefix = secrets.token_hex(4)
        secret = secrets.token_urlsafe(32)
        token = f"{self.TOKEN_PREFIX}{prefix}_{secret}"
        scopes = sorted(set(scopes))
        for sc in scopes:
            if not re.fullmatch(r"[a-z0-9_.*-]+(:[a-z0-9_.*-]+)?", sc):
                raise ValueError(f"invalid scope {sc!r}")
        with self.db.session_scope() as s:
            u = self._user(s, username)
            t = ApiToken(user_id=u.id, name=name[:200], prefix=prefix, token_hash=_sha256(token), scopes=scopes,
                         expires_at=self._now() + _dt.timedelta(days=days) if days else None)
            s.add(t)
            s.flush()
        self._audit(actor or username, "token.create", "api_token", str(t.id), {"user": username, "scopes": scopes})
        return token, t

    def revoke_token(self, token_id: int, *, actor: str = "system") -> bool:
        with self.db.session_scope() as s:
            t = s.get(ApiToken, token_id)
            if t is None or t.revoked_at is not None:
                return False
            t.revoked_at = self._now()
        self._audit(actor, "token.revoke", "api_token", str(token_id), {})
        return True

    def list_tokens(self, username: str | None = None) -> list[ApiToken]:
        with self.db.session_scope(readonly=True) as s:
            q = select(ApiToken).order_by(ApiToken.id)
            if username:
                q = q.join(User, User.id == ApiToken.user_id).where(User.username == username.lower())
            return list(s.execute(q).scalars())

    def authenticate_token(self, token: str) -> Principal:
        m = re.fullmatch(re.escape(self.TOKEN_PREFIX) + r"([0-9a-f]{8})_[A-Za-z0-9_\-]{20,}", (token or "").strip())
        if not m:
            raise AuthenticationError("token_invalid")
        now = self._now()
        with self.db.session_scope() as s:
            t = s.execute(select(ApiToken).where(ApiToken.prefix == m.group(1))).scalar_one_or_none()
            ok = t is not None and hmac.compare_digest(t.token_hash, _sha256(token.strip()))
            if not ok or t.revoked_at is not None or (t.expires_at is not None and t.expires_at <= now):
                raise AuthenticationError("token_invalid")
            u = s.get(User, t.user_id)
            if u is None or not u.is_active:
                raise AuthenticationError("disabled")
            t.last_used_at = now
            scopes, tid = list(t.scopes or []), t.id
        return self.principal_for(u, via="token", scopes=scopes or None, token_id=tid)
