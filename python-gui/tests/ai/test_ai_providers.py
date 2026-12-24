"""Provider request/response mapping, streaming, errors, timeouts, cancellation (protocol mocks)."""

from __future__ import annotations

import json
import os

import httpx
import pytest

from ai_helpers import FIXTURES, MockLLM
from webcheck_pro.ai import (AINotConfigured, AIProviderError, AITimeout, AICancelled, AIService, AIConfig,
                             build_provider, Message)
from webcheck_pro.ai.streaming import CancelToken


def _raw_platform(make_ai_platform, handler, **kw):
    return make_ai_platform(handler, index_docs=False, **kw)


def test_ollama_chat_mapping(make_ai_platform):
    m = MockLLM(lambda s, u, b: "hello world")
    p = _raw_platform(make_ai_platform, m)
    prov = AIService(p).provider()
    res = prov.chat([Message("user", "hi")], system="sys", max_tokens=50, temperature=0.3)
    assert res.text == "hello world" and res.provider == "ollama"
    assert res.usage.input_tokens == 12 and res.usage.output_tokens == 5 and res.stop_reason == "stop"
    req = m.chats()[0]
    assert req["url"] == "http://127.0.0.1:11434/api/chat"
    b = req["body"]
    assert b["model"] == "llama3.1" and b["stream"] is False
    assert b["messages"][0] == {"role": "system", "content": "sys"}
    assert b["options"]["num_predict"] == 50 and b["options"]["temperature"] == 0.3


def test_ollama_streaming_fixture(make_ai_platform):
    data = (FIXTURES / "ollama_chat_stream.ndjson").read_bytes()
    p = _raw_platform(make_ai_platform, lambda r: httpx.Response(200, content=data))
    prov = AIService(p).provider()
    deltas = []
    res = prov.chat([Message("user", "q")], stream=True, on_delta=deltas.append)
    assert deltas == ["Acme runs ", "nginx [1]."]
    assert res.text == "Acme runs nginx [1]." and res.usage.input_tokens == 26 and res.usage.output_tokens == 7


def test_openai_compatible_stream_fixture_and_mapping(make_ai_platform):
    data = (FIXTURES / "openai_chat_stream.sse").read_bytes()
    seen = {}

    def h(r):
        seen["url"], seen["body"] = str(r.url), json.loads(r.content)
        return httpx.Response(200, content=data, headers={"content-type": "text/event-stream"})
    p = _raw_platform(make_ai_platform, h, provider="openai_compatible", model="qwen2.5-7b-instruct",
                      ai__base_url="http://localhost:1234")
    prov = AIService(p).provider()
    assert prov.is_local
    out = list(prov.stream_chat([Message("user", "q")], system="s"))
    assert "".join(out) == "Acme runs nginx [1]."
    assert prov.last_result.usage.input_tokens == 31 and prov.last_result.stop_reason == "stop"
    assert seen["url"] == "http://localhost:1234/v1/chat/completions"
    assert seen["body"]["stream"] is True and seen["body"]["max_tokens"] > 0


def test_openai_compatible_nonstream_and_embeddings(make_ai_platform):
    m = MockLLM(lambda s, u, b: "fine")
    p = _raw_platform(make_ai_platform, m, provider="openai_compatible", model="llama3.1",
                      ai__base_url="http://127.0.0.1:8080/v1", connectors__ai__embedding_model="emb")
    prov = AIService(p).provider()
    assert prov.chat([Message("user", "x")]).text == "fine"
    vecs = prov.embed(["a b", "c"])
    assert len(vecs) == 2 and len(vecs[0]) == 32
    assert prov.health()["ok"]


def test_anthropic_request_format_and_stream(make_ai_platform):
    data = (FIXTURES / "anthropic_messages_stream.sse").read_bytes()
    seen = {}

    def h(r):
        seen["headers"], seen["body"], seen["url"] = dict(r.headers), json.loads(r.content), str(r.url)
        return httpx.Response(200, content=data, headers={"content-type": "text/event-stream"})
    p = _raw_platform(make_ai_platform, h, provider="anthropic", model="", ai__allow_cloud=True,
                      secrets={"ai.anthropic_api_key": "sk-ant-test-key"})
    prov = AIService(p).provider()
    assert prov.model == "claude-opus-5-6" and not prov.is_local
    deltas = []
    res = prov.chat([Message("user", "q")], system="sys", stream=True, on_delta=deltas.append)
    assert res.text == "Acme runs nginx [1]." and res.usage.input_tokens == 42 and res.usage.output_tokens == 9
    assert seen["url"] == "https://api.anthropic.com/v1/messages"
    assert seen["headers"]["x-api-key"] == "sk-ant-test-key"
    assert seen["headers"]["anthropic-version"] == "2026-10-21"
    assert seen["headers"]["anthropic-beta"] == "server-side-fallback-2026-07-01"
    b = seen["body"]
    assert b["system"] == "sys" and b["stream"] is True and b["fallbacks"] == "default"
    assert "temperature" not in b and b["max_tokens"] >= 16000


def test_anthropic_nonstream_skips_thinking_and_refusal(make_ai_platform):
    m = MockLLM(lambda s, u, b: "answer")
    p = _raw_platform(make_ai_platform, m, provider="anthropic", model="claude-opus-5-5", ai__allow_cloud=True,
                      secrets={"ai.anthropic_api_key": "k"})
    prov = AIService(p).provider()
    assert prov.chat([Message("user", "q")]).text == "answer"
    p2 = _raw_platform(make_ai_platform, lambda r: httpx.Response(200, json={
        "type": "message", "content": [], "stop_reason": "refusal", "stop_details": {"category": "cyber"},
        "usage": {"input_tokens": 1, "output_tokens": 0}}), provider="anthropic", model="claude-opus-5-5",
        secrets={"ai.anthropic_api_key": "k"})
    with pytest.raises(AIProviderError, match="declined"):
        AIService(p2).provider().chat([Message("user", "q")])


def test_anthropic_without_key_not_configured(make_ai_platform):
    p = _raw_platform(make_ai_platform, MockLLM(), provider="anthropic", model="claude-opus-5-5")
    with pytest.raises(AINotConfigured, match="API key"):
        AIService(p).provider()


def test_no_model_configured(make_ai_platform):
    m = MockLLM()
    p = _raw_platform(make_ai_platform, m, provider="")
    svc = AIService(p)
    st = svc.status()
    assert st["configured"] is False and "no model configured" in st["message"]
    for call in (lambda: svc.ask("what server does acme use?"), lambda: svc.summarize(text="Some text here."),
                 lambda: svc.generate_report("acme"), lambda: svc.fact_check("Acme uses nginx"),
                 lambda: svc.nl_to_query("nginx vulns")):
        with pytest.raises(AINotConfigured, match="no model configured"):
            call()
    # deterministic features still work and say so
    ents = svc.extract_entities("CVE-2021-23017 affects nginx at 10.0.0.1")
    assert ents["llm_status"] == "no model configured" and ents["llm_used"] is False
    assert {e["type"] for e in ents["entities"]} >= {"cve", "ip"}
    assert m.requests == []


def test_http_errors_and_timeouts(make_ai_platform):
    m = MockLLM()
    m.fail["/api/chat"] = (404, {"error": "model 'llama3.1' not found, try pulling it first"})
    p = _raw_platform(make_ai_platform, m)
    prov = AIService(p).provider()
    with pytest.raises(AIProviderError, match="not found") as ei:
        prov.chat([Message("user", "q")])
    assert ei.value.status == 404
    with pytest.raises(AIProviderError, match="not found"):
        prov.chat([Message("user", "q")], stream=True)

    def slow(r):
        raise httpx.ReadTimeout("timed out", request=r)
    p2 = _raw_platform(make_ai_platform, slow)
    prov2 = AIService(p2).provider()
    with pytest.raises(AITimeout):
        prov2.chat([Message("user", "q")])
    with pytest.raises(AITimeout):
        prov2.chat([Message("user", "q")], stream=True)
    h = prov2.health()
    assert h["ok"] is False


def test_stream_truncated_is_error(make_ai_platform):
    line = json.dumps({"model": "x", "message": {"content": "partial"}, "done": False}) + "\n"
    p = _raw_platform(make_ai_platform, lambda r: httpx.Response(200, content=line.encode()))
    with pytest.raises(AIProviderError, match="before done"):
        AIService(p).provider().chat([Message("user", "q")], stream=True)


def test_stream_cancellation(make_ai_platform):
    m = MockLLM(lambda s, u, b: "one two three four five six")
    p = _raw_platform(make_ai_platform, m)
    prov = AIService(p).provider()
    tok = CancelToken()
    got = []

    def on_delta(t):
        got.append(t)
        tok.cancel()
    with pytest.raises(AICancelled):
        prov.chat([Message("user", "q")], stream=True, on_delta=on_delta, cancel=tok)
    assert len(got) == 1


def test_health_and_model_listing(make_ai_platform):
    m = MockLLM()
    p = _raw_platform(make_ai_platform, m)
    h = AIService(p).status()["health"]
    assert h["ok"] and "llama3.1:latest" in h["models"]
    m.models = ["mistral:latest"]
    p2 = _raw_platform(make_ai_platform, m)
    h2 = AIService(p2).status()["health"]
    assert not h2["ok"] and "not available" in h2["message"]


def test_config_locality():
    cfg = AIConfig(provider="openai_compatible", model="m", base_url="http://192.168.1.20:8000/v1")
    assert cfg.is_local
    assert not AIConfig(provider="openai_compatible", model="m", base_url="https://llm.example.com/v1").is_local
    assert not AIConfig(provider="anthropic", model="m", base_url="http://127.0.0.1").is_local


@pytest.mark.live
@pytest.mark.skipif(not os.environ.get("WCP_AI_LIVE"), reason="live Ollama test (set WCP_AI_LIVE=1)")
def test_live_ollama(tmp_path):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path, ai__provider="ollama", ai__model=os.environ.get("WCP_AI_MODEL", "llama3.1"))
    try:
        import webcheck_pro.ai as ai
        ai.register(p)
        assert AIService(p).status()["health"]["ok"]
    finally:
        p.close()
