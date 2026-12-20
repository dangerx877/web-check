import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import vulnerable_server as vs  # noqa: E402


def _serve(handler):
    srv, url = vs.start(handler)
    yield url
    srv.shutdown()


@pytest.fixture(scope="session")
def vuln_url():
    yield from _serve(vs.VulnerableHandler)


@pytest.fixture(scope="session")
def hardened_url():
    yield from _serve(vs.HardenedHandler)


@pytest.fixture(scope="session")
def soft404_url():
    yield from _serve(vs.Soft404Handler)
