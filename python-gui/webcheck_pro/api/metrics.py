"""Minimal Prometheus text-format metrics (no client library dependency)."""

from __future__ import annotations

import threading
import time
from typing import Any

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)


def _esc(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(d: dict[str, str]) -> str:
    if not d:
        return ""
    return "{" + ",".join(f'{k}="{_esc(v)}"' for k, v in sorted(d.items())) + "}"


def _num(v: float) -> str:
    if v == float("inf"):
        return "+Inf"
    if float(v).is_integer():
        return str(int(v))
    return repr(float(v))


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started = time.time()
        self.requests: dict[tuple[str, str, str], int] = {}
        self.durations: dict[tuple[str, str], list[float]] = {}   # bucket counts + [sum, count]
        self.in_flight = 0
        self.rate_limited = 0
        self.auth_failures = 0

    def observe(self, method: str, route: str, status: int, seconds: float) -> None:
        with self._lock:
            k = (method, route, str(status))
            self.requests[k] = self.requests.get(k, 0) + 1
            h = self.durations.get((method, route))
            if h is None:
                h = self.durations[(method, route)] = [0.0] * (len(BUCKETS) + 2)
            for i, b in enumerate(BUCKETS):
                if seconds <= b:
                    h[i] += 1
            h[-2] += seconds
            h[-1] += 1

    def render(self, platform: Any = None) -> str:
        lines: list[str] = []

        def head(name: str, typ: str, help_: str) -> None:
            lines.append(f"# HELP {name} {help_}")
            lines.append(f"# TYPE {name} {typ}")

        with self._lock:
            reqs = dict(self.requests)
            durs = {k: list(v) for k, v in self.durations.items()}
            in_flight, limited, authf = self.in_flight, self.rate_limited, self.auth_failures
        head("wcp_http_requests_total", "counter", "HTTP requests by method, route template and status.")
        for (m, r, s), n in sorted(reqs.items()):
            lines.append(f"wcp_http_requests_total{_labels({'method': m, 'route': r, 'status': s})} {n}")
        head("wcp_http_request_duration_seconds", "histogram", "HTTP request duration.")
        for (m, r), h in sorted(durs.items()):
            base = {"method": m, "route": r}
            for i, b in enumerate(BUCKETS):
                lines.append(f"wcp_http_request_duration_seconds_bucket{_labels({**base, 'le': _num(b)})} {_num(h[i])}")
            lines.append(f"wcp_http_request_duration_seconds_bucket{_labels({**base, 'le': '+Inf'})} {_num(h[-1])}")
            lines.append(f"wcp_http_request_duration_seconds_sum{_labels(base)} {_num(h[-2])}")
            lines.append(f"wcp_http_request_duration_seconds_count{_labels(base)} {_num(h[-1])}")
        head("wcp_http_requests_in_flight", "gauge", "Requests currently being processed.")
        lines.append(f"wcp_http_requests_in_flight {in_flight}")
        head("wcp_http_rate_limited_total", "counter", "Requests rejected by the rate limiter.")
        lines.append(f"wcp_http_rate_limited_total {limited}")
        head("wcp_auth_failures_total", "counter", "Failed authentication attempts.")
        lines.append(f"wcp_auth_failures_total {authf}")
        head("wcp_process_start_time_seconds", "gauge", "API process start time (unix seconds).")
        lines.append(f"wcp_process_start_time_seconds {_num(round(self.started, 3))}")
        if platform is not None:
            lines.extend(job_metrics(platform))
        return "\n".join(lines) + "\n"


def job_metrics(platform: Any) -> list[str]:
    """Queue depth and recent job durations, read from the database (cluster-wide)."""
    import datetime as _dt

    from sqlalchemy import func, select

    from webcheck_pro.platform.jobs import Job
    out: list[str] = []
    try:
        stats = platform.jobs.stats()
        since = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=24)
        with platform.db.session_scope(readonly=True) as s:
            rows = s.execute(select(Job.kind, Job.status, Job.started_at, Job.finished_at).where(
                Job.finished_at.is_not(None), Job.finished_at >= since, Job.started_at.is_not(None))).all()
            depth = s.execute(select(Job.kind, func.count()).where(Job.status == "queued").group_by(Job.kind)).all()
    except Exception:  # noqa: BLE001 - metrics must not fail because the DB is down
        return ["# HELP wcp_up Database reachable.", "# TYPE wcp_up gauge", "wcp_up 0"]
    out += ["# HELP wcp_up Database reachable.", "# TYPE wcp_up gauge", "wcp_up 1"]
    out += ["# HELP wcp_jobs Jobs by status.", "# TYPE wcp_jobs gauge"]
    for st, n in sorted(stats.items()):
        out.append(f"wcp_jobs{_labels({'status': st})} {n}")
    out += ["# HELP wcp_job_queue_depth Queued jobs by kind.", "# TYPE wcp_job_queue_depth gauge"]
    for kind, n in sorted(depth):
        out.append(f"wcp_job_queue_depth{_labels({'kind': kind})} {n}")
    agg: dict[tuple[str, str], list[float]] = {}
    for kind, status, st, fin in rows:
        a = agg.setdefault((kind, status), [0.0, 0])
        a[0] += max(0.0, (fin - st).total_seconds())
        a[1] += 1
    out += ["# HELP wcp_job_duration_seconds Duration of jobs finished in the last 24 hours.",
            "# TYPE wcp_job_duration_seconds summary"]
    for (kind, status), (total, n) in sorted(agg.items()):
        lab = {"kind": kind, "status": status}
        out.append(f"wcp_job_duration_seconds_sum{_labels(lab)} {_num(round(total, 6))}")
        out.append(f"wcp_job_duration_seconds_count{_labels(lab)} {int(n)}")
    return out
