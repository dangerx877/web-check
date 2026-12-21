"""Fixtures for analysis tests: DB tests run on SQLite and (if reachable) PostgreSQL.

Same pattern as tests/platform/conftest.py (PostgreSQL URL from WCP_TEST_PG_URL, fresh schema per test).
All records used in these tests are synthetic test data created in the tests themselves.
"""

from __future__ import annotations

import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "platform"))

from pf_pg import PG_URL, drop_schema, pg_available  # noqa: E402


def _open(path, url=None, schema=""):
    from webcheck_pro.analysis import get_service, register
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(path, database_url=url, database_schema=schema, migrate=False)
    register(p)
    p.migrate()
    p.ready()
    return p, get_service(p)


@pytest.fixture(params=["sqlite", "postgresql"])
def backend(request):
    if request.param == "postgresql":
        if not pg_available():
            pytest.skip("PostgreSQL not reachable")
        schema = "wcpa_" + uuid.uuid4().hex[:12]
        yield PG_URL, schema
        drop_schema(schema)
    else:
        yield None, ""


@pytest.fixture
def an(tmp_path, backend):
    """(platform, AnalysisService) on the parametrised backend."""
    url, schema = backend
    p, svc = _open(tmp_path / "home", url, schema)
    yield p, svc
    p.close()


@pytest.fixture
def an_sqlite(tmp_path):
    p, svc = _open(tmp_path / "sq")
    yield p, svc
    p.close()
