"""``python -m webcheck_pro api [--host H] [--port P] [--tls-cert F --tls-key F] [--insecure-http]``.

Runs uvicorn programmatically with the default asyncio loop (no uvloop; works on Windows). Binding to a
non-loopback address requires TLS (``--tls-cert/--tls-key`` or ``api.tls_cert/tls_key``) or the explicit
``--insecure-http`` flag / ``WCP_API_ALLOW_INSECURE_HTTP=true`` (e.g. in a container behind a TLS-terminating reverse proxy – then also set
``WCP_API_BEHIND_TLS=true`` for HSTS and ``WCP_API_TRUST_PROXY_HEADERS=true`` for client IPs).
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from typing import Any


def is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def configure_parser(p: argparse.ArgumentParser) -> None:
    p.add_argument("--host", default=None, help="bind address (default: api.host, 127.0.0.1)")
    p.add_argument("--port", type=int, default=None, help="port (default: api.port, 8765)")
    p.add_argument("--tls-cert", default=None, help="PEM certificate file (enables HTTPS)")
    p.add_argument("--tls-key", default=None, help="PEM private key file")
    p.add_argument("--insecure-http", action="store_true",
                   help="allow plain HTTP on a non-loopback address (only behind a TLS reverse proxy)")
    p.add_argument("--no-worker", action="store_true", help="do not run an in-process job worker")
    p.add_argument("--with-scheduler", action="store_true", help="also run the scheduler in this process")
    p.add_argument("--rotate-jwt-secret", action="store_true",
                   help="generate a new JWT signing key (previous key stays valid for verification) and exit")
    p.add_argument("--log-level", default="info", choices=["critical", "error", "warning", "info", "debug"])


def check_bind(host: str, tls: bool, insecure: bool) -> str | None:
    """Returns an error message if the combination is refused, else None."""
    if is_loopback(host) or tls:
        return None
    if insecure:
        return None
    return (f"refusing to serve plain HTTP on non-loopback address {host!r}: configure --tls-cert/--tls-key "
            "or pass --insecure-http when a TLS-terminating reverse proxy sits in front")


def run_command(platform: Any, args: argparse.Namespace) -> int:
    from .auth import rotate_jwt_secret
    if args.rotate_jwt_secret:
        rotate_jwt_secret(platform, actor="cli")
        print("JWT signing key rotated; tokens signed with the previous key remain valid until they expire.")
        return 0
    cfg = platform.config.api
    host = args.host or cfg.host
    port = args.port or cfg.port
    from .options import ApiOptions
    opts = ApiOptions.from_platform(platform)
    cert = args.tls_cert or opts.tls_cert
    key = args.tls_key or opts.tls_key
    if bool(cert) != bool(key):
        print("error: --tls-cert and --tls-key must be given together", file=sys.stderr)
        return 2
    insecure = args.insecure_http or opts.allow_insecure_http
    err = check_bind(host, bool(cert), insecure)
    if err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    if insecure and not is_loopback(host) and not cert:
        print("WARNING: serving plain HTTP on a public interface; credentials are only protected if a TLS "
              "reverse proxy terminates connections in front of this server.", file=sys.stderr)
    import uvicorn

    from .app import create_app
    app = create_app(platform, tls_cert=cert or "", tls_key=key or "")
    if not args.no_worker:
        platform.start_background(worker=True, scheduler=args.with_scheduler)
    try:
        uvicorn.run(app, host=host, port=port, loop="asyncio", http="h11", log_level=args.log_level,
                    ssl_certfile=cert or None, ssl_keyfile=key or None, proxy_headers=False, server_header=False,
                    date_header=True)
    finally:
        platform.stop_background()
    return 0
