"""vulnintel fixtures: platform with the vulnintel plugin on SQLite and PostgreSQL (if reachable), plus an
``httpx.MockTransport`` router serving the recorded fixtures (tests/fixtures/vulnintel – test data only)."""

from __future__ import annotations

import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "platform"))

from pf_pg import PG_URL, drop_schema, pg_available  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vi_helpers import Router, open_platform  # noqa: E402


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
