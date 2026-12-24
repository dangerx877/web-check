"""Object- and function-level authorization helpers shared by the routers.

* **Job visibility** (OWASP API1/API5): the generic ``/jobs`` endpoints, the SSE stream and job exports
  must not reveal a job to a principal who could not read it through its own domain router. A job's
  kind prefix decides the permission (``research.*`` -> ``research:read``, ``ai.*`` -> ``ai:use``, ...).
* **No privilege escalation through user administration** (OWASP API5, ASVS 4.0.3 V4.1.3 / 5.0 V8.2):
  ``users:manage`` does not imply "may hand out every permission". A principal can only assign roles,
  define roles, mint tokens for or take over accounts whose permissions it holds itself. Admins
  (``*``) are unaffected.
"""

from __future__ import annotations

from typing import Any, Iterable

from sqlalchemy import and_, not_, or_

from .errors import ApiError

#: job kind prefix -> permission needed to see such jobs (most specific prefix wins).
#: Domain prefixes mirror ``routers.domains.DOMAINS`` (read permission of each domain router).
JOB_READ_PERMISSIONS: dict[str, str] = {
    "crawler.": "data:read",
    "vulnintel.": "vuln:read",
    "research.": "research:read",
    "analysis.": "data:read",
    "ai.": "ai:use",
    "platform.backup": "backup:manage",
    "privacy.": "privacy:manage",
}
DEFAULT_JOB_READ = "data:read"


def job_read_permission(kind: str) -> str:
    best = ""
    for prefix in JOB_READ_PERMISSIONS:
        if kind.startswith(prefix) and len(prefix) > len(best):
            best = prefix
    return JOB_READ_PERMISSIONS[best] if best else DEFAULT_JOB_READ


def may_read_job(principal: Any, kind: str) -> bool:
    return principal.has(DEFAULT_JOB_READ) and principal.has(job_read_permission(kind))


def readable_jobs_clause(principal: Any, kind_column: Any) -> Any | None:
    """SQL condition limiting a job query to kinds ``principal`` may read (None = no restriction)."""
    hidden = [p for p, perm in JOB_READ_PERMISSIONS.items() if not principal.has(perm)]
    if not hidden:
        return None
    # a hidden prefix may contain a more specific, visible one (none today, but keep it correct)
    conds = []
    for p in hidden:
        visible_sub = [q for q in JOB_READ_PERMISSIONS if q != p and q.startswith(p) and q not in hidden]
        cond = kind_column.startswith(p, autoescape=True)
        if visible_sub:
            cond = and_(cond, not_(or_(*[kind_column.startswith(q, autoescape=True) for q in visible_sub])))
        conds.append(cond)
    return not_(or_(*conds))


def ensure_job_readable(principal: Any, job: Any, what: str = "job") -> None:
    """404 (not 403) so job ids of other domains cannot be enumerated."""
    if not may_read_job(principal, job.kind):
        raise ApiError(404, f"{what} not found", code="not-found")


# ------------------------------------------------------------ escalation --
def missing_permissions(principal: Any, wanted: Iterable[str]) -> list[str]:
    return sorted({p for p in wanted if not principal.has(p)})


def role_permissions(security: Any, roles: Iterable[str]) -> set[str]:
    names = set(roles)
    perms: set[str] = set()
    for r in security.list_roles():
        if r.name in names:
            perms.update(r.permissions or [])
    return perms


def ensure_can_grant_roles(security: Any, principal: Any, roles: Iterable[str]) -> None:
    missing = missing_permissions(principal, role_permissions(security, roles))
    if missing:
        raise ApiError(403, f"cannot assign roles granting permissions you do not hold: {missing}",
                       code="privilege-escalation", permissions=missing)


def ensure_can_grant_permissions(principal: Any, permissions: Iterable[str]) -> None:
    missing = missing_permissions(principal, permissions)
    if missing:
        raise ApiError(403, f"cannot grant permissions you do not hold: {missing}", code="privilege-escalation",
                       permissions=missing)


def ensure_can_manage_user(security: Any, principal: Any, user: Any) -> None:
    """The acting principal must hold every permission of ``user`` (else resetting that user's password,
    MFA or tokens would be a way to obtain them)."""
    if principal.user_id is not None and principal.user_id == user.id:
        return
    target = security.principal_for(user)
    missing = missing_permissions(principal, target.permissions)
    if missing:
        raise ApiError(403, f"user {user.username!r} holds permissions you do not hold: {missing}",
                       code="privilege-escalation", permissions=missing)
