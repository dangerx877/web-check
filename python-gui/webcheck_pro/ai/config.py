"""AI configuration resolved from the platform config.

Core keys live in the ``[ai]`` section (``provider``, ``model``, ``base_url``, ``timeout``,
``allow_cloud``). Extended keys are read from ``[ai]`` when the platform defines them, otherwise from
the ``[connectors.ai]`` table (``python -m webcheck_pro config set connectors.ai.embedding_model
nomic-embed-text``). Secrets (API keys) are never in the config: they live in the SecretStore.
"""

from __future__ import annotations

import ipaddress
import urllib.parse
from dataclasses import dataclass, field, fields
from typing import Any

PROVIDERS = ("ollama", "openai_compatible", "anthropic", "openai")
OLLAMA_DEFAULT_URL = "http://127.0.0.1:11434"
DEFAULT_BASE_URLS = {
    "ollama": OLLAMA_DEFAULT_URL,
    "openai_compatible": "http://127.0.0.1:8080/v1",
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com/v1",
}
#: Default model for the optional Anthropic provider (current Claude Opus model). Claude Opus 5.6 needs
#: an organisation with 30-day data retention; under zero data retention set ``ai.model =
#: "claude-opus-5-5"``.
ANTHROPIC_DEFAULT_MODEL = "claude-opus-5-6"
ANTHROPIC_API_VERSION = "2026-10-21"
DEFAULT_SECRET_NAMES = {
    "anthropic": "ai.anthropic_api_key",
    "openai": "ai.openai_api_key",
    "openai_compatible": "ai.openai_compatible_api_key",
    "ollama": "ai.ollama_api_key",
}
DEFAULT_NAMESPACES = ["crawl", "vuln", "research", "scan"]


def _as_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _as_list(v: Any) -> list[str]:
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v if str(x)]
    return [s.strip() for s in str(v).split(",") if s.strip()]


def host_is_local(url: str) -> bool:
    """True for loopback / private-network / ``localhost`` / ``*.local`` hosts (data stays on-site)."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower().strip("[]")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local") \
            or host.endswith(".lan") or host.endswith(".internal") or host == "host.docker.internal":
        return True
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


@dataclass
class AIConfig:
    provider: str = ""
    model: str = ""
    base_url: str = ""
    timeout: float = 120.0
    allow_cloud: bool = False
    # ---- extended
    embedding_model: str = ""
    max_context_tokens: int = 8192
    max_output_tokens: int = 1024
    temperature: float = 0.1
    privacy_mode: str = "local_only"          # local_only | allow_cloud_personal
    allow_cloud_personal_data: bool = False
    api_key_secret: str = ""
    requests_per_minute: float = 60.0
    max_concurrent: int = 2
    structured_output: bool = True            # send JSON schema to providers that support it
    anthropic_effort: str = ""                # "" (model default) | low | medium | high | xhigh | max
    anthropic_fallbacks: str = "default"      # server-side refusal fallback ("" disables)
    top_k: int = 8
    chunk_tokens: int = 320
    chunk_overlap: int = 40
    namespaces: list[str] = field(default_factory=lambda: list(DEFAULT_NAMESPACES))
    personal_namespaces: list[str] = field(default_factory=list)
    stream_idle_timeout: float = 60.0
    max_response_bytes: int = 8_000_000

    # ------------------------------------------------------------------
    @classmethod
    def from_platform_config(cls, config: Any) -> "AIConfig":
        ai = getattr(config, "ai", None)
        extra = dict((getattr(config, "connectors", {}) or {}).get("ai", {}) or {})
        kw: dict[str, Any] = {}
        for f in fields(cls):
            if ai is not None and hasattr(ai, f.name):
                kw[f.name] = getattr(ai, f.name)
            elif f.name in extra:
                kw[f.name] = extra[f.name]
        cfg = cls()
        for k, v in kw.items():
            cur = getattr(cfg, k)
            try:
                if isinstance(cur, bool):
                    v = _as_bool(v)
                elif isinstance(cur, int):
                    v = int(v)
                elif isinstance(cur, float):
                    v = float(v)
                elif isinstance(cur, list):
                    v = _as_list(v)
                else:
                    v = "" if v is None else str(v)
            except (TypeError, ValueError):
                continue
            setattr(cfg, k, v)
        cfg.provider = (cfg.provider or "").strip().lower()
        # The platform default base_url is the Ollama address; use per-provider defaults otherwise.
        if cfg.provider and cfg.provider != "ollama" and (not cfg.base_url or cfg.base_url.rstrip("/") == OLLAMA_DEFAULT_URL):
            cfg.base_url = DEFAULT_BASE_URLS[cfg.provider] if cfg.provider in DEFAULT_BASE_URLS else cfg.base_url
        if not cfg.base_url and cfg.provider in DEFAULT_BASE_URLS:
            cfg.base_url = DEFAULT_BASE_URLS[cfg.provider]
        if cfg.provider == "anthropic" and not cfg.model:
            cfg.model = ANTHROPIC_DEFAULT_MODEL
        if not cfg.api_key_secret and cfg.provider in DEFAULT_SECRET_NAMES:
            cfg.api_key_secret = DEFAULT_SECRET_NAMES[cfg.provider]
        cfg.max_output_tokens = max(16, cfg.max_output_tokens)
        cfg.max_context_tokens = max(512, cfg.max_context_tokens)
        cfg.chunk_tokens = max(32, min(cfg.chunk_tokens, 4000))
        cfg.chunk_overlap = max(0, min(cfg.chunk_overlap, cfg.chunk_tokens // 2))
        cfg.top_k = max(1, min(cfg.top_k, 50))
        return cfg

    # ------------------------------------------------------------------
    @property
    def configured(self) -> bool:
        return self.provider in PROVIDERS and bool(self.model)

    @property
    def is_local(self) -> bool:
        """Whether prompts stay on this machine / local network."""
        if self.provider in ("anthropic", "openai"):
            return False
        return host_is_local(self.base_url)

    def problems(self) -> list[str]:
        p = []
        if not self.provider:
            p.append("no model configured: set ai.provider (ollama, openai_compatible, anthropic, openai)")
        elif self.provider not in PROVIDERS:
            p.append(f"unknown ai.provider {self.provider!r}")
        if self.provider and not self.model:
            p.append("no model configured: set ai.model (e.g. 'llama3.1' for Ollama)")
        if self.privacy_mode not in ("local_only", "allow_cloud_personal"):
            p.append("connectors.ai.privacy_mode must be local_only or allow_cloud_personal")
        return p

    def to_public_dict(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in fields(self)}
