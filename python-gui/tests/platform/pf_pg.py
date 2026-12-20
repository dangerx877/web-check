"""PostgreSQL helpers shared by the platform tests (importable as ``pf_pg``)."""

from __future__ import annotations

import os

PG_URL = os.environ.get("WCP_TEST_PG_URL", "postgresql+psycopg://wcp:wcp@127.0.0.1:5432/wcp_test")
_pg_ok: bool | None = None


def pg_available() -> bool:
    global _pg_ok
    if _pg_ok is None:
        try:
            import psycopg
            dsn = PG_URL.replace("postgresql+psycopg://", "postgresql://")
            with psycopg.connect(dsn, connect_timeout=3) as c:
                c.execute("SELECT 1")
            _pg_ok = True
        except Exception:  # noqa: BLE001
            _pg_ok = False
    return _pg_ok


def drop_schema(schema: str) -> None:
    import psycopg
    dsn = PG_URL.replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
