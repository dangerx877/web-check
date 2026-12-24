"""Vulnerability intelligence: NVD 2.0, CVE List V5, CWE, CVSS, EPSS, CISA KEV, OSV / GitHub advisories, software
inventory of owned assets, CPE / purl matching, SBOM import/export, prioritisation, history and notifications.

See ``docs/VULNINTEL.md``. Entry points: :func:`register` (plugin) and :class:`VulnIntelService`.
"""

from __future__ import annotations

from typing import Any

from .service import VulnIntelError, VulnIntelService  # noqa: F401

#: default cron per job (UTC; spread off the hour). Users edit schedules via ``schedules`` CLI / GUI.
DEFAULT_SCHEDULES = {
    "kev": "23 5 * * *", "epss": "47 7 * * *", "nvd": "13 3 * * *", "cvelist": "37 3 * * *",
    "osv": "29 4 * * *", "ghsa": "53 3 * * *", "cwe": "41 2 * * 0",
}


def _sync_job(source: str):
    def job(ctx: Any, payload: dict) -> dict:
        from webcheck_pro.platform.jobs import PermanentJobError
        from webcheck_pro.platform.connectors import ConnectorNotReady
        from .sources import Syncer
        svc = VulnIntelService(ctx.platform)
        try:
            stats = Syncer(ctx.platform, progress=lambda f, m: ctx.progress(f, m),
                           check_cancelled=ctx.check_cancelled).run(source, payload or {})
        except ConnectorNotReady as e:
            raise PermanentJobError(str(e)) from None
        if source not in ("cwe",) and svc._has_components():
            stats["matching"] = svc.run_matching(actor=f"job:{ctx.job_id}")
        return stats
    job.__name__ = f"sync_{source}"
    return job


def _match_job(ctx: Any, payload: dict) -> dict:
    return VulnIntelService(ctx.platform).run_matching(payload.get("asset_id"), actor=f"job:{ctx.job_id}")


def _snapshot_job(ctx: Any, payload: dict) -> dict:
    return {"assets": VulnIntelService(ctx.platform).snapshot(payload.get("day"))}


def register(platform: Any) -> None:
    from webcheck_pro.platform.migrations import create_tables

    from . import cli
    from .models import ALL_MODELS
    from .sources import CONNECTORS, SOURCES

    platform.migrations.register("vulnintel", 1, [create_tables(*ALL_MODELS)], "vulnerability intelligence schema")
    for c in CONNECTORS:
        platform.connectors.register(c)
    reg = platform.jobs.registry
    for s in SOURCES:
        reg.register(f"vulnintel.sync_{s}", _sync_job(s), max_attempts=3, description=f"Synchronise {s} vulnerability data")
    reg.register("vulnintel.match", _match_job, max_attempts=2, description="Match inventory against vulnerabilities")
    reg.register("vulnintel.snapshot", _snapshot_job, max_attempts=2, description="Daily vulnerability count snapshot")

    def purge(p: Any, cutoff: Any) -> int:
        return VulnIntelService(p).purge_history(cutoff)

    platform.privacy.register_retention_handler("vulnintel_history", purge,
                                                "vulnerability record history and daily trend snapshots")
    platform.privacy.register_erasure_handler("vulnintel_people", VulnIntelService.erase_person)
    cli.register_commands(platform)

    def ready(p: Any) -> None:
        opts = p.config.connectors.get("vulnintel", {}) if hasattr(p.config, "connectors") else {}
        crons = {**DEFAULT_SCHEDULES, **(opts.get("schedules") or {})}
        for s in SOURCES:
            p.scheduler.ensure(f"vulnintel.sync_{s}", f"vulnintel.sync_{s}", cron=crons[s],
                               description=f"Synchronise {s} vulnerability data")
        p.scheduler.ensure("vulnintel.snapshot", "vulnintel.snapshot", cron="55 23 * * *",
                           description="Daily vulnerability count snapshot per asset")
        VulnIntelService(p).ensure_default_rules()

    platform.on_ready(ready)
