"""Fixtures for API tests: platform on SQLite and (if reachable) PostgreSQL, app factory, users per role."""

from __future__ import annotations

import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from api_helpers import Api, Clock, build_app, make  # noqa: E402
from pf_pg import PG_URL, drop_schema, pg_available  # noqa: E402

@pytest.fixture(params=["sqlite", "postgresql"])
def platform(request, tmp_path):
    if request.param == "postgresql":
        if not pg_available():
            pytest.skip("PostgreSQL not reachable")
        schema = "wcpa_" + uuid.uuid4().hex[:12]
        p = make(tmp_path / "pg", PG_URL, schema)
        yield p
        p.close()
        drop_schema(schema)
    else:
        p = make(tmp_path / "sq")
        yield p
        p.close()


@pytest.fixture
def sqlite_platform(tmp_path):
    p = make(tmp_path / "sq1")
    yield p
    p.close()


@pytest.fixture
def clock(platform):
    c = Clock()
    platform.security.clock = c
    return c


@pytest.fixture
def api(platform):
    from fastapi.testclient import TestClient
    with TestClient(build_app(platform)) as c:
        yield Api(platform, c)


@pytest.fixture
def roles_api(api):
    for role in ("admin", "analyst", "auditor", "viewer"):
        api.user(role + "1", [role])
    api.hdr = {role: api.headers(role + "1") for role in ("admin", "analyst", "auditor", "viewer")}
    return api
