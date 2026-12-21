"""Crawler test fixtures: platform on SQLite and PostgreSQL (if reachable) with the crawler plugin, and
a local test website."""

from __future__ import annotations

import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "platform"))

from pf_pg import PG_URL, drop_schema, pg_available  # noqa: E402
import site_server  # noqa: E402


def open_platform(home, url=None, schema=""):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(home, database_url=url, database_schema=schema, migrate=False)
    p.load_plugins(["webcheck_pro.crawler"])
    assert "webcheck_pro.crawler" in p.plugins, p.plugin_errors
    p.migrate()
    p.ready()
    return p


@pytest.fixture(params=["sqlite", "postgresql"])
def cplatform(request, tmp_path):
    if request.param == "postgresql":
        if not pg_available():
            pytest.skip("PostgreSQL not reachable")
        schema = "wcpc_" + uuid.uuid4().hex[:12]
        p = open_platform(tmp_path / "pg", PG_URL, schema)
        yield p
        p.close()
        drop_schema(schema)
    else:
        p = open_platform(tmp_path / "sq")
        yield p
        p.close()


@pytest.fixture
def splatform(tmp_path):
    p = open_platform(tmp_path / "sq1")
    yield p
    p.close()


@pytest.fixture
def site():
    st = site_server.SiteState()
    srv, url = site_server.start(st)
    yield st, url
    srv.shutdown()
    srv.server_close()
