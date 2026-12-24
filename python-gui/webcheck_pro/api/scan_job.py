"""Background job ``scanner.scan``: runs the existing scanner engine (:class:`webcheck_pro.core.engine.Scanner`)
inside a platform job, streaming module progress/logs into job events. Registered by the API package
only if no other package registered the kind first."""

from __future__ import annotations

import threading
from typing import Any

from webcheck_pro.platform.jobs import JobCancelled, JobContext, PermanentJobError

KIND = "scanner.scan"


def summarise(report: dict[str, Any]) -> dict[str, Any]:
    return {"target": report.get("target"), "host": report.get("host"), "score": report.get("score"),
            "grade": report.get("grade"), "severity_counts": report.get("severity_counts"),
            "findings": len(report.get("findings") or []), "modules": len(report.get("results") or [])}


def run_scan(ctx: JobContext, payload: dict) -> dict:
    from webcheck_pro.core.context import ScanConfig
    from webcheck_pro.core.engine import Scanner
    try:
        cfg = ScanConfig.for_profile(payload.get("profile", "standard"),
                                     authorized=bool(payload.get("authorized", False)),
                                     use_third_party=bool(payload.get("use_third_party", True)),
                                     timeout=float(payload.get("timeout", 10.0)),
                                     request_delay=float(payload.get("request_delay", 0.0)),
                                     verify_tls=bool(payload.get("verify_tls", True)))
        scanner = Scanner(payload["target"], cfg, modules=payload.get("modules") or None,
                          on_log=lambda m: ctx.log(str(m)[:2000]))
    except (KeyError, ValueError) as e:
        raise PermanentJobError(f"invalid scan request: {e}") from None
    runnable, _ = scanner.plan()
    total = max(1, len(scanner.selected))
    done = [0]

    def on_result(r: Any) -> None:
        done[0] += 1
        state = "error" if r.error else ("skipped" if r.skipped else f"{len(r.findings)} finding(s)")
        ctx.progress(done[0] / total, f"{r.module}: {state}")

    scanner.on_result = on_result
    stop = threading.Event()

    def watch() -> None:
        while not stop.wait(0.5):
            if ctx.is_cancelled():
                scanner.cancel()
                return

    watcher = threading.Thread(target=watch, name=f"scan-cancel-{ctx.job_id}", daemon=True)
    watcher.start()
    try:
        report = scanner.run()
    finally:
        stop.set()
    if scanner.ctx.cancel_event.is_set():
        raise JobCancelled()
    d = report.to_dict()
    ctx.progress(1.0, f"finished: score {d['score']} ({d['grade']}), {len(d['findings'])} findings", force=True)
    return {"summary": summarise(d), "report": d}


def ensure_registered(platform: Any) -> bool:
    reg = platform.jobs.registry
    if KIND in reg:
        return False
    reg.register(KIND, run_scan, max_attempts=1, description="Website security/OSINT scan (scanner engine)")
    return True
