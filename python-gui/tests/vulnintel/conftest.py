"""vulnintel fixtures: platform with the vulnintel plugin on SQLite and PostgreSQL (if reachable), plus an
``httpx.MockTransport`` router serving the recorded fixtures (tests/fixtures/vulnintel – test data only)."""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "platform"))

from pf_pg import PG_URL, drop_schema, pg_available  # noqa: E402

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


@pytest.fixture
def router() -> Router:
    return Router()


@pytest.fixture(params=["sqlite", "postgresql"])
def vplatform(request, tmp_path, router):
    if request.param == "postgresql":
        if not pg_available():
            pytest.skip("PostgreSQL not reachable")
        schema = "wcpv_" + uuid.uuid4().hex[:12]
        p = open_platform(tmp_path / "pg", router, PG_URL, schema)
        yield p
        p.close()
        drop_schema(schema)
    else:
        p = open_platform(tmp_path / "sq", router)
        yield p
        p.close()


@pytest.fixture
def splatform(tmp_path, router):
    p = open_platform(tmp_path / "sq1", router)
    yield p
    p.close()


@pytest.fixture
def svc(vplatform):
    from webcheck_pro.vulnintel import VulnIntelService
    return VulnIntelService(vplatform)
