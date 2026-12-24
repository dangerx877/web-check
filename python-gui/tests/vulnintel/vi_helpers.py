"""Shared helpers for tests/vulnintel (plain module with a unique name so that test files import it instead of
``conftest``: several test folders have a conftest.py, and ``from conftest import ...`` picks whichever
was imported first when more than one folder is collected in one pytest run)."""

from __future__ import annotations

from pathlib import Path

import httpx

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "vulnintel"


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()


class Router:
    """url-prefix -> handler(request) | (status, body, headers). Records every request."""

    def __init__(self) -> None:
        self.routes: list[tuple[str, object]] = []
        self.requests: list[httpx.Request] = []

    def add(self, prefix: str, resp: object) -> None:
        self.routes.insert(0, (prefix, resp))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)
        for prefix, resp in self.routes:
            if url.startswith(prefix):
                if callable(resp):
                    return resp(request)
                status, body, headers = resp  # type: ignore[misc]
                return httpx.Response(status, content=body, headers=headers or {})
        return httpx.Response(404, content=b"not found")


def open_platform(home: Path, router: Router, url: str | None = None, schema: str = ""):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(home, transport=httpx.MockTransport(router), database_url=url, database_schema=schema,
                             migrate=False)
    p.load_plugins(["webcheck_pro.vulnintel"])
    assert "webcheck_pro.vulnintel" in p.plugins, p.plugin_errors
    p.migrate()
    p.ready()
    return p
