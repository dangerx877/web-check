"""LLM provider abstraction and implementations.

All providers talk plain HTTP through the platform HTTP client (``platform.http``) so they share the
SSRF guard, rate limits, proxy/TLS settings and test transports – no vendor SDK is required.

* :class:`OllamaProvider` – local Ollama (``/api/chat`` NDJSON streaming, ``/api/embed``, ``/api/tags``).
* :class:`OpenAICompatibleProvider` – llama.cpp server, LM Studio, vLLM, LocalAI... and (``cloud=True``)
  the OpenAI API or any hosted OpenAI-compatible endpoint (``/chat/completions`` SSE, ``/embeddings``,
  ``/models``).
* :class:`AnthropicProvider` – Claude Messages API (``/v1/messages`` SSE), API key from the SecretStore.
"""

from __future__ import annotations

import json
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Sequence

from ..platform.http import DeadlineExceeded, HttpClient, HttpError, ScopeError, TransportError
from .config import ANTHROPIC_API_VERSION, AIConfig, host_is_local
from .errors import (AICancelled, AIInvalidOutput, AINotConfigured, AIProviderError, AITimeout, AIUnsupported)
from .jsonutil import provider_schema
from .streaming import CancelToken, as_cancel_token, iter_ndjson, iter_sse, stream_lines


@dataclass
class Message:
    role: str           # "user" | "assistant"
    content: str


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0

    def to_dict(self) -> dict[str, int]:
        return {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens}


@dataclass
class ChatResult:
    text: str
    model: str
    provider: str
    usage: Usage = field(default_factory=Usage)
    stop_reason: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    truncated: bool = False
    latency: float = 0.0


def _msgs(messages: Sequence[Message | dict]) -> list[dict[str, str]]:
    out = []
    for m in messages:
        role, content = (m.role, m.content) if isinstance(m, Message) else (m["role"], m["content"])
        if role not in ("user", "assistant"):
            raise ValueError(f"unsupported message role {role!r} (pass system prompts via system=)")
        out.append({"role": role, "content": content})
    if not out:
        raise ValueError("at least one message is required")
    return out


class LLMProvider:
    """Base class. Subclasses implement ``_chat_once``, ``_chat_stream`` and optionally ``embed``."""

    name = "base"
    supports_embeddings = False

    def __init__(self, config: AIConfig, http: HttpClient, api_key: str | None = None):
        self.config = config
        self.http = http
        self.api_key = api_key
        self.model = config.model
        self.base_url = config.base_url.rstrip("/")

    # ------------------------------------------------------------ info --
    @property
    def is_local(self) -> bool:
        return host_is_local(self.base_url)

    def describe(self) -> dict[str, Any]:
        return {"provider": self.name, "model": self.model, "base_url": self.base_url, "local": self.is_local,
                "embeddings": self.supports_embeddings and bool(self.config.embedding_model)}

    # ------------------------------------------------------------- api --
    def chat(self, messages: Sequence[Message | dict], *, system: str = "", tools: list[dict] | None = None,
             max_tokens: int | None = None, temperature: float | None = None, stream: bool = False,
             on_delta: Callable[[str], None] | None = None, cancel: Any = None,
             json_schema: dict | None = None) -> ChatResult:
        """Send a chat request. Tools are passed through to the model but **never executed** here:
        requested calls are returned in :attr:`ChatResult.tool_calls` for the caller to vet."""
        msgs = _msgs(messages)
        token = as_cancel_token(cancel)
        if token is not None:
            token.raise_if_cancelled()
        max_tokens = max_tokens or self.config.max_output_tokens
        temperature = self.config.temperature if temperature is None else temperature
        t0 = time.monotonic()
        if stream:
            res = None
            for kind, value in self._chat_stream(msgs, system, tools, max_tokens, temperature, token, json_schema):
                if kind == "delta":
                    if on_delta is not None and value:
                        on_delta(value)
                else:
                    res = value
            if res is None:
                raise AIProviderError("stream ended without a final message", provider=self.name)
        else:
            res = self._chat_once(msgs, system, tools, max_tokens, temperature, token, json_schema)
        res.latency = time.monotonic() - t0
        return res

    def stream_chat(self, messages: Sequence[Message | dict], **kw: Any) -> Iterator[str]:
        """Generator of text deltas; the final :class:`ChatResult` is stored in ``self.last_result``."""
        msgs = _msgs(messages)
        token = as_cancel_token(kw.get("cancel"))
        self.last_result = None
        for kind, value in self._chat_stream(msgs, kw.get("system", ""), kw.get("tools"),
                                             kw.get("max_tokens") or self.config.max_output_tokens,
                                             self.config.temperature if kw.get("temperature") is None
                                             else kw["temperature"], token, kw.get("json_schema")):
            if kind == "delta":
                yield value
            else:
                self.last_result = value

    def embed(self, texts: Sequence[str], model: str | None = None) -> list[list[float]]:
        raise AIUnsupported(f"{self.name} provider does not support embeddings")

    def list_models(self) -> list[str]:
        return []

    def health(self) -> dict[str, Any]:
        info = self.describe()
        try:
            models = self.list_models()
        except Exception as e:  # noqa: BLE001 - health must never raise
            return {**info, "ok": False, "message": str(e) or type(e).__name__, "models": []}
        ok = (not models) or self._model_listed(models)
        msg = "ok" if ok else f"model {self.model!r} not available (have: {', '.join(models[:10])})"
        return {**info, "ok": ok, "message": msg, "models": models}

    def _model_listed(self, models: list[str]) -> bool:
        want = self.model.lower()
        names = {m.lower() for m in models}
        return want in names or f"{want}:latest" in names or want.removesuffix(":latest") in names

    # ------------------------------------------------------------ http --
    def _headers(self) -> dict[str, str]:
        return {}

    def _post(self, path: str, body: dict, token: CancelToken | None) -> dict:
        url = self.base_url + path
        try:
            resp = self.http.request("POST", url, json=body, headers=self._headers(), timeout=self.config.timeout,
                                     deadline=self.config.timeout + 5, max_bytes=self.config.max_response_bytes)
        except (DeadlineExceeded,) as e:
            raise AITimeout(f"{self.name} timed out: {e}", provider=self.name) from None
        except TransportError as e:
            if "Timeout" in str(e):
                raise AITimeout(f"{self.name} timed out ({e})", provider=self.name) from None
            raise AIProviderError(f"cannot reach {self.name} at {self.base_url}: {e}", provider=self.name) from None
        except ScopeError as e:
            raise AIProviderError(str(e), provider=self.name) from None
        except HttpError as e:
            raise AIProviderError(f"{self.name}: {e}", provider=self.name) from None
        if token is not None:
            token.raise_if_cancelled()
        if resp.status >= 400:
            from .streaming import _error_message
            raise AIProviderError(f"{self.name}: {_error_message(resp.status, resp.content)}", status=resp.status,
                                  provider=self.name)
        try:
            data = resp.json()
        except ValueError:
            raise AIProviderError(f"{self.name}: invalid JSON response", provider=self.name) from None
        if not isinstance(data, dict):
            raise AIProviderError(f"{self.name}: unexpected response shape", provider=self.name)
        return data

    def _get(self, path: str) -> dict:
        try:
            resp = self.http.request("GET", self.base_url + path, headers=self._headers(),
                                     timeout=min(self.config.timeout, 15.0), deadline=20.0, cache_ttl=0, retries=0)
        except HttpError as e:
            raise AIProviderError(f"cannot reach {self.name} at {self.base_url}: {e}", provider=self.name) from None
        if resp.status >= 400:
            from .streaming import _error_message
            raise AIProviderError(f"{self.name}: {_error_message(resp.status, resp.content)}", status=resp.status,
                                  provider=self.name)
        try:
            return resp.json()
        except ValueError:
            raise AIProviderError(f"{self.name}: invalid JSON response", provider=self.name) from None

    def _lines(self, path: str, body: dict, token: CancelToken | None) -> Iterator[str]:
        return stream_lines(self.http, self.base_url + path, body, headers=self._headers(),
                            timeout=self.config.timeout, idle_timeout=self.config.stream_idle_timeout,
                            max_bytes=self.config.max_response_bytes, cancel=token, provider=self.name)

    # ---------------------------------------------------- subclass api --
    def _chat_once(self, msgs, system, tools, max_tokens, temperature, token, json_schema) -> ChatResult:
        raise NotImplementedError

    def _chat_stream(self, msgs, system, tools, max_tokens, temperature, token, json_schema
                     ) -> Iterator[tuple[str, Any]]:
        raise NotImplementedError


# =================================================================== Ollama ==
class OllamaProvider(LLMProvider):
    name = "ollama"
    supports_embeddings = True

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    def _body(self, msgs, system, tools, max_tokens, temperature, json_schema, stream: bool) -> dict:
        messages = ([{"role": "system", "content": system}] if system else []) + msgs
        body: dict[str, Any] = {"model": self.model, "messages": messages, "stream": stream,
                                "options": {"temperature": temperature, "num_predict": max_tokens,
                                            "num_ctx": self.config.max_context_tokens}}
        if json_schema is not None and self.config.structured_output:
            body["format"] = json_schema
        if tools:
            body["tools"] = tools
        return body

    @staticmethod
    def _tool_calls(msg: dict) -> list[dict]:
        out = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            out.append({"name": fn.get("name", ""), "arguments": fn.get("arguments", {})})
        return out

    def _result(self, data: dict, text: str, tool_calls: list[dict]) -> ChatResult:
        reason = data.get("done_reason") or ("stop" if data.get("done") else "")
        return ChatResult(text=text, model=data.get("model", self.model), provider=self.name,
                          usage=Usage(int(data.get("prompt_eval_count") or 0), int(data.get("eval_count") or 0)),
                          stop_reason=reason, tool_calls=tool_calls, truncated=reason == "length")

    def _chat_once(self, msgs, system, tools, max_tokens, temperature, token, json_schema) -> ChatResult:
        data = self._post("/api/chat", self._body(msgs, system, tools, max_tokens, temperature, json_schema, False),
                          token)
        if data.get("error"):
            raise AIProviderError(f"ollama: {data['error']}", provider=self.name)
        msg = data.get("message") or {}
        return self._result(data, str(msg.get("content") or ""), self._tool_calls(msg))

    def _chat_stream(self, msgs, system, tools, max_tokens, temperature, token, json_schema):
        body = self._body(msgs, system, tools, max_tokens, temperature, json_schema, True)
        parts: list[str] = []
        calls: list[dict] = []
        final: dict = {}
        for obj in iter_ndjson(self._lines("/api/chat", body, token)):
            if obj.get("error"):
                raise AIProviderError(f"ollama: {obj['error']}", provider=self.name)
            msg = obj.get("message") or {}
            delta = str(msg.get("content") or "")
            calls += self._tool_calls(msg)
            if delta:
                parts.append(delta)
                yield "delta", delta
            if obj.get("done"):
                final = obj
                break
        if not final:
            raise AIProviderError("ollama stream ended before done=true", provider=self.name)
        yield "done", self._result(final, "".join(parts), calls)

    def embed(self, texts: Sequence[str], model: str | None = None) -> list[list[float]]:
        model = model or self.config.embedding_model
        if not model:
            raise AINotConfigured("no embedding model configured (connectors.ai.embedding_model)")
        data = self._post("/api/embed", {"model": model, "input": list(texts)}, None)
        embs = data.get("embeddings")
        if not isinstance(embs, list) or len(embs) != len(texts):
            raise AIProviderError("ollama: embedding count mismatch", provider=self.name)
        return [[float(x) for x in e] for e in embs]

    def list_models(self) -> list[str]:
        data = self._get("/api/tags")
        return [str(m.get("name") or m.get("model")) for m in data.get("models", []) if isinstance(m, dict)]


# ======================================================= OpenAI-compatible ==
class OpenAICompatibleProvider(LLMProvider):
    name = "openai_compatible"
    supports_embeddings = True

    def __init__(self, config: AIConfig, http: HttpClient, api_key: str | None = None, *, cloud: bool = False):
        super().__init__(config, http, api_key)
        self.cloud = cloud
        if cloud:
            self.name = "openai"
        parts = urllib.parse.urlsplit(self.base_url)
        if parts.path in ("", "/"):
            self.base_url = self.base_url.rstrip("/") + "/v1"

    @property
    def is_local(self) -> bool:
        return (not self.cloud) and host_is_local(self.base_url)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    def _body(self, msgs, system, tools, max_tokens, temperature, json_schema, stream: bool) -> dict:
        messages = ([{"role": "system", "content": system}] if system else []) + msgs
        body: dict[str, Any] = {"model": self.model, "messages": messages, "stream": stream}
        if self.cloud:
            body["max_completion_tokens"] = max_tokens
        else:
            body["max_tokens"] = max_tokens
            body["temperature"] = temperature
        if stream:
            body["stream_options"] = {"include_usage": True}
        if json_schema is not None and self.config.structured_output:
            if self.cloud:
                # OpenAI strict mode: closed objects, every property required, no length/range keywords
                remote = provider_schema(json_schema, "openai")
                if remote is not None:
                    body["response_format"] = {"type": "json_schema",
                                               "json_schema": {"name": "result", "schema": remote, "strict": True}}
            else:
                # llama.cpp / vLLM / LM Studio compile the full schema to a grammar (non-strict)
                body["response_format"] = {"type": "json_schema",
                                           "json_schema": {"name": "result", "schema": json_schema}}
        if tools:
            body["tools"] = tools
        return body

    def _chat_once(self, msgs, system, tools, max_tokens, temperature, token, json_schema) -> ChatResult:
        data = self._post("/chat/completions",
                          self._body(msgs, system, tools, max_tokens, temperature, json_schema, False), token)
        choices = data.get("choices") or []
        if not choices:
            raise AIProviderError(f"{self.name}: response has no choices", provider=self.name)
        ch = choices[0]
        msg = ch.get("message") or {}
        calls = [{"name": (tc.get("function") or {}).get("name", ""),
                  "arguments": (tc.get("function") or {}).get("arguments", "")} for tc in msg.get("tool_calls") or []]
        usage = data.get("usage") or {}
        reason = ch.get("finish_reason") or ""
        return ChatResult(text=str(msg.get("content") or ""), model=data.get("model", self.model), provider=self.name,
                          usage=Usage(int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)),
                          stop_reason=reason, tool_calls=calls, truncated=reason == "length")

    def _chat_stream(self, msgs, system, tools, max_tokens, temperature, token, json_schema):
        body = self._body(msgs, system, tools, max_tokens, temperature, json_schema, True)
        parts: list[str] = []
        usage = Usage()
        reason, model = "", self.model
        done = False
        for ev in iter_sse(self._lines("/chat/completions", body, token)):
            if ev.data.strip() == "[DONE]":
                done = True
                break
            try:
                obj = json.loads(ev.data)
            except ValueError:
                raise AIProviderError(f"{self.name}: malformed SSE data", provider=self.name) from None
            if obj.get("error"):
                err = obj["error"]
                raise AIProviderError(f"{self.name}: {err.get('message') if isinstance(err, dict) else err}",
                                      provider=self.name)
            model = obj.get("model") or model
            if obj.get("usage"):
                u = obj["usage"]
                usage = Usage(int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0))
            for ch in obj.get("choices") or []:
                delta = str((ch.get("delta") or {}).get("content") or "")
                if delta:
                    parts.append(delta)
                    yield "delta", delta
                if ch.get("finish_reason"):
                    reason = ch["finish_reason"]
        if not done and not reason:
            raise AIProviderError(f"{self.name}: stream ended unexpectedly", provider=self.name)
        yield "done", ChatResult("".join(parts), model, self.name, usage, reason, [], reason == "length")

    def embed(self, texts: Sequence[str], model: str | None = None) -> list[list[float]]:
        model = model or self.config.embedding_model
        if not model:
            raise AINotConfigured("no embedding model configured (connectors.ai.embedding_model)")
        data = self._post("/embeddings", {"model": model, "input": list(texts)}, None)
        items = sorted(data.get("data") or [], key=lambda d: d.get("index", 0))
        if len(items) != len(texts):
            raise AIProviderError(f"{self.name}: embedding count mismatch", provider=self.name)
        return [[float(x) for x in d.get("embedding") or []] for d in items]

    def list_models(self) -> list[str]:
        data = self._get("/models")
        return [str(m.get("id")) for m in data.get("data", []) if isinstance(m, dict) and m.get("id")]


# ================================================================ Anthropic ==
#: Models that accept the server-side refusal ``fallbacks`` parameter (Anthropic docs, 2026-12).
_FALLBACK_MODELS = ("claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-6", "claude-opus-5-5", "claude-opus-5",
                    "claude-sonnet-5-6", "claude-sonnet-5-5")
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicProvider(LLMProvider):
    """Claude Messages API over raw HTTPS. Current API version ``2026-10-21``: sampling parameters
    (temperature/top_p/top_k) are not sent; depth is controlled with ``output_config.effort``."""

    name = "anthropic"
    min_max_tokens = 16000   # thinking shares max_tokens on current models; never lowball it

    @property
    def is_local(self) -> bool:
        return False

    def _headers(self) -> dict[str, str]:
        if not self.api_key:
            raise AINotConfigured("Anthropic API key not set (secret 'ai.anthropic_api_key')")
        h = {"x-api-key": self.api_key, "anthropic-version": ANTHROPIC_API_VERSION}
        if self._use_fallbacks():
            h["anthropic-beta"] = _FALLBACK_BETA
        return h

    def _use_fallbacks(self) -> bool:
        return bool(self.config.anthropic_fallbacks) and self.model in _FALLBACK_MODELS

    def _body(self, msgs, system, tools, max_tokens, json_schema, stream: bool) -> dict:
        body: dict[str, Any] = {"model": self.model, "max_tokens": max(max_tokens, self.min_max_tokens),
                                "messages": msgs}
        if system:
            body["system"] = system
        if stream:
            body["stream"] = True
        oc: dict[str, Any] = {}
        if self.config.anthropic_effort:
            oc["effort"] = self.config.anthropic_effort
        if json_schema is not None and self.config.structured_output:
            # raw schemas are sent unchanged by the API: drop keywords it rejects (enforced locally)
            remote = provider_schema(json_schema, "anthropic")
            if remote is not None:
                oc["format"] = {"type": "json_schema", "schema": remote}
        if oc:
            body["output_config"] = oc
        if self._use_fallbacks():
            fb = self.config.anthropic_fallbacks
            body["fallbacks"] = "default" if fb == "default" else [{"model": fb}]
        if tools:
            body["tools"] = tools
        return body

    def _check_stop(self, reason: str, details: Any) -> None:
        if reason == "schema_enforcement_failed":
            # Opus/Sonnet 5.6: the output never matched the schema; content may be empty or cut short
            raise AIInvalidOutput("anthropic: the model output did not match the requested JSON schema "
                                  "(schema_enforcement_failed); the response was discarded")
        if reason == "refusal":
            cat = (details or {}).get("category") if isinstance(details, dict) else None
            raise AIProviderError(f"anthropic: request declined by the model (category: {cat or 'unspecified'})",
                                  provider=self.name)

    def _chat_once(self, msgs, system, tools, max_tokens, temperature, token, json_schema) -> ChatResult:
        data = self._post("/v1/messages", self._body(msgs, system, tools, max_tokens, json_schema, False), token)
        if data.get("type") == "error":
            raise AIProviderError(f"anthropic: {(data.get('error') or {}).get('message')}", provider=self.name)
        reason = data.get("stop_reason") or ""
        self._check_stop(reason, data.get("stop_details"))
        text, calls = [], []
        for block in data.get("content") or []:
            if block.get("type") == "text":
                text.append(block.get("text") or "")
            elif block.get("type") == "tool_use":
                calls.append({"id": block.get("id"), "name": block.get("name"), "arguments": block.get("input")})
        u = data.get("usage") or {}
        return ChatResult("".join(text), data.get("model", self.model), self.name,
                          Usage(int(u.get("input_tokens") or 0), int(u.get("output_tokens") or 0)),
                          reason, calls, reason == "max_tokens")

    def _chat_stream(self, msgs, system, tools, max_tokens, temperature, token, json_schema):
        body = self._body(msgs, system, tools, max_tokens, json_schema, True)
        parts: list[str] = []
        usage = Usage()
        reason, details, model = "", None, self.model
        stopped = False
        for ev in iter_sse(self._lines("/v1/messages", body, token)):
            if not ev.data:
                continue
            try:
                obj = json.loads(ev.data)
            except ValueError:
                raise AIProviderError("anthropic: malformed SSE data", provider=self.name) from None
            typ = obj.get("type") or ev.event
            if typ == "error":
                raise AIProviderError(f"anthropic: {(obj.get('error') or {}).get('message')}", provider=self.name)
            if typ == "message_start":
                m = obj.get("message") or {}
                model = m.get("model") or model
                usage.input_tokens = int((m.get("usage") or {}).get("input_tokens") or 0)
            elif typ == "content_block_delta":
                d = obj.get("delta") or {}
                if d.get("type") == "text_delta" and d.get("text"):
                    parts.append(d["text"])
                    yield "delta", d["text"]
            elif typ == "message_delta":
                d = obj.get("delta") or {}
                reason = d.get("stop_reason") or reason
                details = d.get("stop_details") or details
                usage.output_tokens = int((obj.get("usage") or {}).get("output_tokens") or usage.output_tokens)
            elif typ == "message_stop":
                stopped = True
                break
        if not stopped:
            raise AIProviderError("anthropic: stream ended before message_stop", provider=self.name)
        self._check_stop(reason, details)
        yield "done", ChatResult("".join(parts), model, self.name, usage, reason, [], reason == "max_tokens")

    def health(self) -> dict[str, Any]:
        info = self.describe()
        if not self.api_key:
            return {**info, "ok": False, "message": "API key not set (secret 'ai.anthropic_api_key')", "models": []}
        try:
            data = self._get(f"/v1/models/{urllib.parse.quote(self.model, safe='')}")
        except Exception as e:  # noqa: BLE001
            return {**info, "ok": False, "message": str(e), "models": []}
        return {**info, "ok": True, "message": "ok", "models": [str(data.get("id", self.model))],
                "context_window": data.get("max_input_tokens")}


# ================================================================= factory ==
def build_provider(config: AIConfig, platform: Any) -> LLMProvider:
    """Create the configured provider or raise :class:`AINotConfigured`."""
    probs = [p for p in config.problems() if "no model configured" in p or "unknown ai.provider" in p]
    if probs:
        raise AINotConfigured("; ".join(probs))
    api_key = None
    if config.api_key_secret and getattr(platform, "secrets", None) is not None:
        try:
            api_key = platform.secrets.get(config.api_key_secret)
        except Exception:  # noqa: BLE001
            api_key = None
    if config.provider in ("anthropic", "openai") and not api_key:
        raise AINotConfigured(f"{config.provider} API key not set: store it with "
                              f"`python -m webcheck_pro secrets set {config.api_key_secret}`")
    host = (urllib.parse.urlsplit(config.base_url).hostname or "").lower()
    local = host_is_local(config.base_url)
    rate = max(0.1, config.requests_per_minute / 60.0) * 4   # transport-level; request budget enforced above
    http = platform.http.client(f"ai.{config.provider}", rate=rate, burst=max(2, config.max_concurrent * 2),
                                allow_hosts=(host,) if local and host else (), max_bytes=config.max_response_bytes,
                                cache_ttl=0)
    if config.provider == "ollama":
        return OllamaProvider(config, http, api_key)
    if config.provider == "openai_compatible":
        return OpenAICompatibleProvider(config, http, api_key)
    if config.provider == "openai":
        return OpenAICompatibleProvider(config, http, api_key, cloud=True)
    if config.provider == "anthropic":
        return AnthropicProvider(config, http, api_key)
    raise AINotConfigured(f"unknown ai.provider {config.provider!r}")


__all__ = ["Message", "Usage", "ChatResult", "LLMProvider", "OllamaProvider", "OpenAICompatibleProvider",
           "AnthropicProvider", "build_provider", "AICancelled"]
