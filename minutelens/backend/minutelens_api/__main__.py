"""Run the API: `python -m minutelens_api`. Binds 127.0.0.1:8000 by default (SR-05): put Caddy or
`tailscale serve` in front for TLS. Never expose plain HTTP on a public interface."""
from __future__ import annotations

import ipaddress
import logging
import os
import sys

from . import logsafe


def startup_problem(s, env) -> str | None:
    """Configuration that must stop the server (SR-40)."""
    if (env.get("MINUTELENS_DOMAIN") or "").strip() and not s.trusted_proxies:
        return ("MINUTELENS_DOMAIN is set (Caddy profile) but MINUTELENS_TRUSTED_PROXIES is empty: every client "
                "would share Caddy's IP for rate limits. Set MINUTELENS_TRUSTED_PROXIES=172.28.0.10 "
                "(docker-compose.yml sets it by default).")
    return None


def main() -> None:
    from .config import Settings
    s = Settings.from_env()
    logsafe.install(s.log_level, s.log_dir, s.log_retention_days)
    problem = startup_problem(s, os.environ)
    if problem:
        logging.getLogger("minutelens").error("%s", problem)
        sys.exit(2)
    host = os.environ.get("MINUTELENS_BIND", "127.0.0.1")
    port = int(os.environ.get("MINUTELENS_PORT", "8000"))
    try:
        public = not (ipaddress.ip_address(host).is_loopback or ipaddress.ip_address(host).is_private
                      or ipaddress.ip_address(host) in ipaddress.ip_network("100.64.0.0/10"))
    except ValueError:
        public = True
    if host == "0.0.0.0" and os.environ.get("MINUTELENS_IN_CONTAINER") != "1":
        public = True
    if public and os.environ.get("MINUTELENS_ALLOW_PUBLIC_BIND") != "1":
        logging.getLogger("minutelens").error(
            "refusing to bind plain HTTP on %s; bind 127.0.0.1 / a tailnet IP, or run inside the container", host)
        sys.exit(2)
    import uvicorn
    from .app import create_app
    app = create_app(s)
    uvicorn.run(app, host=host, port=port, access_log=False, server_header=False, date_header=False,
                proxy_headers=False, log_config=None, timeout_graceful_shutdown=10)


if __name__ == "__main__":
    main()
