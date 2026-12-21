"""Domain routers (crawler, vulnintel, research, analysis, ai) – the router plugin mechanism.

Contract for a domain package ``webcheck_pro.<domain>``:

* Optionally provide a module ``webcheck_pro.<domain>.api_routes`` with
  ``get_router(platform) -> fastapi.APIRouter``. It is mounted at ``/api/v1/<domain>``. Every route must
  use one access dependency from :mod:`webcheck_pro.api.deps` (``require("perm")``, ``authenticated()``,
  ``public()``) – the route-walker test fails otherwise. Use ``api_state(request).platform`` to reach the
  platform, raise :class:`webcheck_pro.api.errors.ApiError` for problem responses, keep handlers sync
  (``def``; they run in the thread pool) unless they only await.
* Without ``api_routes`` the API mounts the **generic router** below, which works with whatever job
  handlers the domain registered (kinds ``<domain>.*``):

  ``GET  /<domain>/status``       installed?, load error, registered job kinds
  ``GET  /<domain>/jobs``         the domain's jobs (paginated)
  ``POST /<domain>/jobs``         enqueue ``{"kind": "<domain>.x", "payload": {...}}``

  If the domain package is not loaded every endpoint answers ``503 module-not-installed``.
"""

from __future__ import annotations

import importlib
import importlib.util
import logging
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from webcheck_pro.platform.jobs import Job

from .. import schemas as S
from ..auth import AuthInfo
from ..deps import Page, actor, api_state, pagination, require
from ..errors import ApiError
from ._util import job_dict, page_out, paged

log = logging.getLogger(__name__)

#: domain -> (read permission, run permission)
DOMAINS: dict[str, tuple[str, str]] = {
    "crawler": ("data:read", "crawl:run"),
    "vulnintel": ("vuln:read", "vuln:manage"),
    "research": ("research:read", "research:run"),
    "analysis": ("data:read", "research:run"),
    "ai": ("ai:use", "ai:use"),
}


def _module_state(platform: Any, domain: str) -> tuple[bool, str | None]:
    name = f"webcheck_pro.{domain}"
    if name in platform.plugins:
        return True, None
    if name in platform.plugin_errors:
        return False, "module failed to load (see server log / `python -m webcheck_pro plugins`)"
    return False, "module not installed"


def generic_router(domain: str, read_perm: str, run_perm: str) -> APIRouter:
    r = APIRouter(prefix=f"/{domain}", tags=[domain])

    def ensure(request: Request) -> Any:
        st = api_state(request)
        ok, err = _module_state(st.platform, domain)
        if not ok:
            raise ApiError(503, f"{domain}: {err}", code="module-not-installed", domain=domain)
        return st

    def kinds(st: Any) -> list[dict]:
        reg = st.platform.jobs.registry
        return [{"kind": k, "description": reg.get(k).description} for k in reg.kinds() if k.startswith(domain + ".")]

    @r.get("/status", response_model=S.DomainStatus, name=f"{domain}_status")
    def status(request: Request, _: AuthInfo = Depends(require(read_perm))) -> dict:
        st = api_state(request)
        ok, err = _module_state(st.platform, domain)
        return {"domain": domain, "installed": ok, "error": err, "job_kinds": kinds(st) if ok else [],
                "router": "generic"}

    @r.get("/jobs", response_model=S.Page[S.JobOut], name=f"{domain}_jobs")
    def jobs(request: Request, page: Page = Depends(pagination), _: AuthInfo = Depends(require(read_perm))) -> dict:
        st = ensure(request)
        q = select(Job).where(Job.kind.like(domain + ".%"))
        rows, total = paged(st.platform, q, page, [Job.id.desc()])
        return page_out([job_dict(j, full=False) for j in rows], total, page)

    @r.post("/jobs", response_model=S.JobOut, status_code=202, name=f"{domain}_enqueue")
    def enqueue(body: S.DomainJobIn, request: Request, info: AuthInfo = Depends(require(run_perm))) -> dict:
        st = ensure(request)
        if not body.kind.startswith(domain + ".") or body.kind not in st.platform.jobs.registry:
            raise ApiError(422, f"unknown job kind {body.kind!r} for {domain}; see GET /{domain}/status",
                           code="invalid-request")
        jid = st.platform.jobs.enqueue(body.kind, body.payload, priority=body.priority,
                                       created_by=info.principal.username)
        st.platform.audit.record(actor(info), f"{domain}.job_enqueue", "job", str(jid), {"kind": body.kind})
        return job_dict(st.platform.jobs.get(jid))

    return r


def domain_routers(platform: Any) -> tuple[list[tuple[APIRouter, str]], dict[str, str]]:
    """[(router, mount prefix)], {domain: 'domain'|'generic'|'not-installed'}"""
    routers: list[tuple[APIRouter, str]] = []
    status: dict[str, str] = {}
    for domain, (rp, wp) in DOMAINS.items():
        mod_name = f"webcheck_pro.{domain}.api_routes"
        loaded = f"webcheck_pro.{domain}" in platform.plugins
        router = None
        if loaded:
            try:
                if importlib.util.find_spec(mod_name) is not None:
                    router = importlib.import_module(mod_name).get_router(platform)
            except Exception:  # noqa: BLE001 - a broken domain router must not take the API down
                log.exception("domain router %s failed; using the generic router", mod_name)
                router = None
        if router is not None:
            routers.append((router, f"/{domain}"))
            status[domain] = "domain"
        else:
            routers.append((generic_router(domain, rp, wp), ""))
            status[domain] = "generic" if loaded else "not-installed"
    return routers, status
