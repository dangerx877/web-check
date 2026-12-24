"""Docker HEALTHCHECK: GET /api/v1/health for the `api` role, healthy otherwise."""

from __future__ import annotations

import os
import sys
import urllib.request


def _role() -> str:
    try:
        with open("/proc/1/cmdline", "rb") as fh:
            args = [a.decode("utf-8", "replace") for a in fh.read().split(b"\0") if a]
    except OSError:
        return "api"
    for a in args:
        if a in ("api", "worker", "scheduler", "bootstrap", "migrate", "init"):
            return a
    return "other"


def main() -> int:
    if _role() != "api":
        return 0
    port = os.environ.get("WCP_API_PORT", "8765")
    base = os.environ.get("WCP__API__BASE_PATH", "/api/v1").rstrip("/")
    url = f"http://127.0.0.1:{port}{base}/health"
    try:
        with urllib.request.urlopen(url, timeout=4) as r:  # nosec B310 - fixed loopback http URL
            return 0 if 200 <= r.status < 300 else 1
    except Exception as e:  # noqa: BLE001
        print(f"unhealthy: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
