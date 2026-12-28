import datetime as dt
import json
import pathlib

import httpx
import pytest
import pytest_asyncio

FIX = pathlib.Path(__file__).parent / "fixtures"
UTC = dt.timezone.utc


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()


def fixture_json(name: str):
    return json.loads(fixture_bytes(name))


def T(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


@pytest_asyncio.fixture
async def client():
    async with httpx.AsyncClient() as c:
        yield c


SEC_ENV = {"MINUTELENS_SEC_USER_AGENT": "MinuteLens-Test ops@example.org"}
