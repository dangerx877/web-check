"""Fixtures for AI tests. The mock transports below are TEST fixtures that emulate the providers'
documented wire protocols (Ollama, OpenAI-compatible, Anthropic Messages) – not application behaviour."""

from __future__ import annotations

import os
import sys
from typing import Any

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ai_helpers import MockLLM, load_docs  # noqa: E402


def pytest_configure(config):
    config.addinivalue_line("markers", "live: needs a real local model server (set WCP_AI_LIVE=1)")


@pytest.fixture
def mock_llm():
    return MockLLM()


@pytest.fixture
def make_ai_platform(tmp_path):
    from webcheck_pro.platform.services import Platform
    made = []

    def factory(mock: Any = None, *, provider: str = "ollama", model: str = "llama3.1", secrets: dict | None = None,
                index_docs: bool = True, **overrides: Any):
        handler = mock if mock is not None else MockLLM()
        kw = {"ai__provider": provider, "ai__model": model} if provider else {}
        kw.update(overrides)
        p = Platform.for_testing(tmp_path / f"p{len(made)}", transport=httpx.MockTransport(handler),
                                 load_plugins=False, migrate=False, **kw)
        import webcheck_pro.ai as ai
        ai.register(p)
        p.migrate()
        p.ready()
        for k, v in (secrets or {}).items():
            p.secrets.set(k, v)
        if index_docs:
            for d in load_docs():
                p.search.index(d["namespace"], d["doc_id"], title=d["title"], body=d["body"], fields=d["fields"])
        made.append(p)
        return p
    yield factory
    for p in made:
        p.close()
