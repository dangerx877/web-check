"""Fixtures for research tests. DB tests run on SQLite and (if reachable) PostgreSQL.

HTTP is served by ``Router`` (an ``httpx.MockTransport``) from the real-format fixtures in
``tests/fixtures/research`` (test data only – never shipped as application data).
"""

from __future__ import annotations

import os
import pathlib
import sys
import uuid

import httpx
import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "platform"))
from pf_pg import PG_URL, drop_schema, pg_available  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from research_helpers import Router  # noqa: E402


@pytest.fixture
def router() -> Router:
    return Router()


@pytest.fixture(params=["sqlite", "postgresql"])
def backend(request):
    if request.param == "postgresql":
        if not pg_available():
            pytest.skip("PostgreSQL not reachable")
        schema = "wcpr_" + uuid.uuid4().hex[:12]
        yield PG_URL, schema
        drop_schema(schema)
    else:
        yield None, ""


def _open(tmp, router, url, schema, **kw):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp, transport=httpx.MockTransport(router), database_url=url, database_schema=schema,
                             migrate=False, http__max_retries=1, http__max_retry_after=1, **kw)
    p.load_plugins(["webcheck_pro.research"])
    assert not p.plugin_errors, p.plugin_errors
    p.migrate()
    p.ready()
    return p


@pytest.fixture
def make_rp(tmp_path, backend, router):
    url, schema = backend
    made = []

    def factory(sub: str = "home", **kw):
        p = _open(tmp_path / sub, router, url, schema, **kw)
        made.append(p)
        return p
    yield factory
    for p in made:
        p.close()


@pytest.fixture
def rp(make_rp):
    """Research platform on the parametrised backend."""
    return make_rp()


@pytest.fixture
def srp(tmp_path, router):
    """SQLite-only research platform (connector parsing tests)."""
    p = _open(tmp_path / "sq", router, None, "")
    yield p
    p.close()


def pytest_collection_modifyitems(config, items):
    if os.environ.get("WCP_LIVE") == "1":
        return
    skip = pytest.mark.skip(reason="live network test (set WCP_LIVE=1)")
    for it in items:
        if "live" in it.keywords:
            it.add_marker(skip)


def pytest_configure(config):
    config.addinivalue_line("markers", "live: hits real external APIs (WCP_LIVE=1)")
