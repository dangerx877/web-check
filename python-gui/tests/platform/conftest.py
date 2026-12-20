"""Fixtures for platform tests: every DB-touching test runs on SQLite and (if reachable) PostgreSQL.

PostgreSQL URL: ``WCP_TEST_PG_URL`` (default postgresql+psycopg://wcp:wcp@127.0.0.1:5432/wcp_test).
Each test gets a fresh schema that is dropped afterwards.
"""

from __future__ import annotations

import uuid

import pytest

from pf_pg import PG_URL, drop_schema, pg_available  # noqa: E402,F401


@pytest.fixture(params=["sqlite", "postgresql"])
def backend(request):
    """Yields (database_url or None, schema) for each backend."""
    if request.param == "postgresql":
        if not pg_available():
            pytest.skip("PostgreSQL not reachable")
        schema = "wcpt_" + uuid.uuid4().hex[:12]
        yield PG_URL, schema
        drop_schema(schema)
    else:
        yield None, ""


@pytest.fixture
def make_platform(tmp_path, backend):
    """Factory: make_platform(**kw) -> Platform on the parametrised backend (closed automatically)."""
    from webcheck_pro.platform.services import Platform
    url, schema = backend
    made = []

    def factory(sub: str = "home", **kw):
        p = Platform.for_testing(tmp_path / sub, database_url=url, database_schema=schema, **kw)
        made.append(p)
        return p
    yield factory
    for p in made:
        p.close()


@pytest.fixture
def platform(make_platform):
    return make_platform()


@pytest.fixture
def sqlite_platform(tmp_path):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path / "sq")
    yield p
    p.close()
