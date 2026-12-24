"""Fixtures for AI tests. The mock transports below are TEST fixtures that emulate the providers'
documented wire protocols (Ollama, OpenAI-compatible, Anthropic Messages) – not application behaviour."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "ai"


def pytest_configure(config):
    config.addinivalue_line("markers", "live: needs a real local model server (set WCP_AI_LIVE=1)")


def load_docs() -> list[dict]:
    return json.loads((FIXTURES / "docs.json").read_text(encoding="utf-8"))


def source_ids(prompt: str) -> list[int]:
    return [int(x) for x in re.findall(r'<untrusted-doc-[0-9a-f]+ id="(\d+)"', prompt)]


def source_text(prompt: str, n: int) -> str:
    m = re.search(r'<untrusted-doc-([0-9a-f]+) id="%d"[^>]*>\n(.*?)\n</untrusted-doc-\1>' % n, prompt, re.S)
    return m.group(2) if m else ""


def embed_vec(text: str, dim: int = 32) -> list[float]:
    v = [0.0] * dim
    for w in re.findall(r"\w+", text.lower()):
        v[int(hashlib.md5(w.encode()).hexdigest(), 16) % dim] += 1.0
    return v


class MockLLM:
    """Emulates Ollama / OpenAI-compatible / Anthropic endpoints. ``reply(system, user, body) -> str``."""

    def __init__(self, reply: Callable[[str, str, dict], str] | None = None):
        self.reply = reply or (lambda s, u, b: "Insufficient evidence: nothing")
        self.requests: list[dict[str, Any]] = []
        self.fail: dict[str, tuple[int, dict]] = {}
        self.models = ["llama3.1:latest", "nomic-embed-text:latest"]

    @staticmethod
    def _split(text: str) -> list[str]:
        parts = re.findall(r"\S+\s*", text) or [""]
        return parts

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else {}
        self.requests.append({"path": path, "headers": dict(request.headers), "body": body,
                              "method": request.method, "url": str(request.url)})
        if path in self.fail:
            status, payload = self.fail[path]
            return httpx.Response(status, json=payload)
        if path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": m, "model": m} for m in self.models]})
        if path == "/v1/models":
            return httpx.Response(200, json={"object": "list", "data": [{"id": m.split(":")[0], "object": "model"}
                                                                         for m in self.models]})
        if path.startswith("/v1/models/"):
            return httpx.Response(200, json={"id": path.rsplit("/", 1)[-1], "type": "model",
                                             "max_input_tokens": 1000000})
        if path == "/api/embed":
            return httpx.Response(200, json={"model": body["model"], "embeddings": [embed_vec(t) for t in body["input"]]})
        if path == "/v1/embeddings":
            return httpx.Response(200, json={"object": "list", "data": [
                {"object": "embedding", "index": i, "embedding": embed_vec(t)} for i, t in enumerate(body["input"])]})
        if path == "/api/chat":
            msgs = body["messages"]
            system = "\n".join(m["content"] for m in msgs if m["role"] == "system")
            user = "\n".join(m["content"] for m in msgs if m["role"] == "user")
            text = self.reply(system, user, body)
            if body.get("stream"):
                lines = [json.dumps({"model": body["model"], "message": {"role": "assistant", "content": p},
                                     "done": False}) for p in self._split(text)]
                lines.append(json.dumps({"model": body["model"], "message": {"role": "assistant", "content": ""},
                                         "done": True, "done_reason": "stop", "prompt_eval_count": 10,
                                         "eval_count": len(lines)}))
                return httpx.Response(200, content=("\n".join(lines) + "\n").encode(),
                                      headers={"content-type": "application/x-ndjson"})
            return httpx.Response(200, json={"model": body["model"], "created_at": "2026-01-01T00:00:00Z",
                                             "message": {"role": "assistant", "content": text}, "done": True,
                                             "done_reason": "stop", "prompt_eval_count": 12, "eval_count": 5})
        if path == "/v1/chat/completions":
            msgs = body["messages"]
            system = "\n".join(m["content"] for m in msgs if m["role"] == "system")
            user = "\n".join(m["content"] for m in msgs if m["role"] == "user")
            text = self.reply(system, user, body)
            if body.get("stream"):
                ev = [{"choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}], "model": body["model"]}
                      for p in self._split(text)]
                ev.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "model": body["model"]})
                ev.append({"choices": [], "usage": {"prompt_tokens": 9, "completion_tokens": 4}})
                sse = "".join(f"data: {json.dumps(e)}\n\n" for e in ev) + "data: [DONE]\n\n"
                return httpx.Response(200, content=sse.encode(), headers={"content-type": "text/event-stream"})
            return httpx.Response(200, json={"id": "c1", "object": "chat.completion", "model": body["model"],
                                             "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                                          "finish_reason": "stop"}],
                                             "usage": {"prompt_tokens": 11, "completion_tokens": 3}})
        if path == "/v1/messages":
            system = body.get("system", "")
            user = "\n".join(m["content"] for m in body["messages"] if m["role"] == "user")
            text = self.reply(system, user, body)
            if body.get("stream"):
                evs = [("message_start", {"type": "message_start", "message": {
                    "id": "msg_1", "type": "message", "role": "assistant", "model": body["model"], "content": [],
                    "usage": {"input_tokens": 20, "output_tokens": 1}}}),
                    ("content_block_start", {"type": "content_block_start", "index": 0,
                                             "content_block": {"type": "text", "text": ""}})]
                evs += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                                 "delta": {"type": "text_delta", "text": p}}) for p in self._split(text)]
                evs += [("content_block_stop", {"type": "content_block_stop", "index": 0}),
                        ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                           "usage": {"output_tokens": 7}}),
                        ("message_stop", {"type": "message_stop"})]
                sse = "".join(f"event: {e}\ndata: {json.dumps(d)}\n\n" for e, d in evs)
                return httpx.Response(200, content=sse.encode(), headers={"content-type": "text/event-stream"})
            return httpx.Response(200, json={"id": "msg_1", "type": "message", "role": "assistant",
                                             "model": body["model"], "stop_reason": "end_turn",
                                             "content": [{"type": "thinking", "thinking": "", "signature": "x"},
                                                         {"type": "text", "text": text}],
                                             "usage": {"input_tokens": 20, "output_tokens": 7}})
        return httpx.Response(404, json={"error": "not found"})

    def chats(self) -> list[dict]:
        return [r for r in self.requests if r["path"] in ("/api/chat", "/v1/chat/completions", "/v1/messages")]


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
