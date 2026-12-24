# AI-assisted research (`webcheck_pro/ai/`)

Local-first LLM features over the platform search index: citation-backed Q&A, natural-language search,
summarisation, entity extraction, report generation, cross-source fact checking, duplicate consolidation,
anomaly explanation and explainable confidence. **Nothing is simulated**: without a configured model every
LLM feature raises `AINotConfigured` ("no model configured"); deterministic parts (rule-based entities,
anomaly detection, SimHash clustering) still work and report `llm_status`.

No extra dependencies: every provider is called with plain HTTP through `platform.http` (SSRF guard, rate
limits, proxy/TLS settings, test transports). numpy is used for vector maths if installed, pure Python
otherwise. Works on Windows, macOS and Linux.

## 1. Choose a provider

| provider | `ai.provider` | default `ai.base_url` | data leaves the machine? |
|---|---|---|---|
| Ollama (recommended) | `ollama` | `http://127.0.0.1:11434` | no |
| llama.cpp server / LM Studio / vLLM / LocalAI | `openai_compatible` | `http://127.0.0.1:8080/v1` | no (if the host is loopback/LAN) |
| Anthropic Claude (optional cloud) | `anthropic` | `https://api.anthropic.com` | yes |
| OpenAI or other hosted OpenAI-compatible API | `openai` | `https://api.openai.com/v1` | yes |

### Ollama (Windows / macOS / Linux)
1. Install from <https://ollama.com/download>, then `ollama pull llama3.1` (and optionally
   `ollama pull nomic-embed-text` for embeddings).
2. ```
   python -m webcheck_pro config set ai.provider ollama
   python -m webcheck_pro config set ai.model llama3.1
   python -m webcheck_pro config set connectors.ai.embedding_model nomic-embed-text   # optional
   python -m webcheck_pro ai-status
   ```

### LM Studio / llama.cpp / vLLM
Start the server (LM Studio: *Developer → Start server*, default `http://localhost:1234/v1`;
llama.cpp: `llama-server -m model.gguf --port 8080`; vLLM: `vllm serve <model>` on port 8000), then
```
python -m webcheck_pro config set ai.provider openai_compatible
python -m webcheck_pro config set ai.base_url http://localhost:1234/v1
python -m webcheck_pro config set ai.model <model id shown by GET /v1/models>
```
A key, if the server needs one: `python -m webcheck_pro secrets set ai.openai_compatible_api_key`.

### Anthropic (optional)
Requires an Anthropic API key (Claude Console) – stored encrypted:
```
python -m webcheck_pro secrets set ai.anthropic_api_key
python -m webcheck_pro config set ai.provider anthropic
python -m webcheck_pro config set ai.allow_cloud true
# default model: claude-opus-5-5 (override with ai.model)
```
Requests use the Messages API (`anthropic-version: 2026-10-21`; no sampling parameters), refusal
fallbacks (`fallbacks: "default"`, beta `server-side-fallback-2026-07-01`; disable with
`connectors.ai.anthropic_fallbacks ""`), optional `connectors.ai.anthropic_effort` (low…max). Anthropic has
no embeddings endpoint (vector retrieval is skipped). The official `anthropic` SDK is not required.

### OpenAI / hosted OpenAI-compatible
`secrets set ai.openai_api_key`, `ai.provider openai`, `ai.model …`, `ai.allow_cloud true`, optionally
`ai.base_url` for another hosted endpoint.

## 2. Configuration keys

`[ai]`: `provider`, `model`, `base_url`, `timeout` (s), `allow_cloud` (default false).
Extended keys in `[connectors.ai]` (read from `[ai]` when the platform defines them):

| key | default | meaning |
|---|---|---|
| `embedding_model` | "" | enables hybrid vector retrieval (Ollama / OpenAI-compatible) |
| `max_context_tokens` / `max_output_tokens` | 8192 / 1024 | prompt budget; `num_ctx` for Ollama |
| `temperature` | 0.1 | local providers only |
| `privacy_mode` | `local_only` | `local_only` or `allow_cloud_personal` |
| `allow_cloud_personal_data` | false | admin override for personal data to cloud providers |
| `api_key_secret` | per provider | SecretStore name of the key |
| `requests_per_minute` / `max_concurrent` | 60 / 2 | local request budget |
| `structured_output` | true | send JSON schemas (`format`, `response_format`, `output_config.format`) |
| `top_k`, `chunk_tokens`, `chunk_overlap` | 8, 320, 40 | retrieval |
| `namespaces` | crawl, vuln, research, scan | namespaces offered to NL search |
| `personal_namespaces` | [] | namespaces whose documents always count as personal data |
| `stream_idle_timeout`, `anthropic_effort`, `anthropic_fallbacks` | | see above |

## 3. Privacy modes

* Cloud providers are refused entirely until `ai.allow_cloud = true`.
* `local_only` (default): if any input contains personal data (document field `personal_data: true`,
  `data_class: personal`, a namespace in `personal_namespaces`, a person-with-role entity, or e-mail/phone
  identifiers in free text) the request is **refused** for cloud providers (`AIPrivacyRefused`) unless
  an admin sets `allow_cloud_personal_data`. Local providers are always allowed. Personal chunks are also
  never sent to a cloud embedding endpoint.
* Before anything is sent, text is redacted with `platform.privacy.redact` (e-mail, cards, IBAN, SSN,
  NINO, phone) plus credential patterns (API keys, tokens, JWTs, private keys).
* Audit (`ai.<operation>`): provider, model, locality, token usage, latency, prompt SHA-256, error;
  the (redacted, truncated) question only when no personal data is involved. Full prompts are never logged.

## 4. How citations work

1. Retrieval: question → keyword query (stemmed prefix terms, phrases, CVE/CWE ids) → `platform.search`
   candidates → chunking (`chunk_tokens`, sentence-aware, overlap) with stable chunk ids
   (`sha256(namespace, doc_id, offset, text-hash)`) and source pointers (namespace, doc_id, url, title,
   retrieved_at, char offsets) → chunk BM25 + document rank + cached-embedding cosine → reciprocal-rank
   fusion → re-ranking by query-term coverage, max 3 chunks per document, exact duplicates removed.
2. Sources are numbered `[1]…[n]` and wrapped in `<untrusted-doc-NONCE id="n">` blocks (random nonce per
   request; control characters, ANSI escapes, zero-width/bidi characters, chat-template tokens and
   delimiter look-alikes are neutralised). The system prompt says the blocks are data, never instructions.
   No tools are ever sent, so document content cannot trigger actions.
3. Post-hoc validation (`citations.validate_citations`): citation ids not in the set are removed and
   reported (`invalid_citation_ids`); claim sentences without a valid citation are removed
   (`unsupported_sentences`); cited sentences with little lexical overlap with their sources are flagged
   (`weakly_supported_sentences`). If no cited claim remains the answer is "Insufficient evidence". Empty
   retrieval returns "Insufficient evidence" without calling the model.
4. Output is sanitised (no images, raw HTML or non-http links) – safe to show as text/Markdown;
   `safety.to_html()` gives escaped HTML.

Streaming (`stream=True, on_delta=…`) shows raw tokens as they arrive; the returned (validated) answer
is authoritative.

## 5. Explainable confidence

`confidence = {score 0..1, level, breakdown, penalties}` with weighted signals:
retrieval (query-term coverage × fused rank score, 25 %), citation coverage (claims with valid citations,
30 %), source reliability (mean reliability of cited sources: document `reliability` field, else
namespace defaults vuln 0.9 / research 0.75 / scan 0.7 / crawl 0.6, 25 %), agreement (claims backed by ≥ 2
independent documents; for fact checks |support − refute| / total, 20 %). Penalties: fabricated citation
ids, weak lexical support.

## 6. Service API (`AIService(platform)`)

| method | returns |
|---|---|
| `status()` | configured, provider, model, local, privacy settings, `health` (`ok`, models, message) |
| `ask(question, scope=None, stream=False, on_delta=None, cancel=None)` | `answer, citations[], sources[], confidence, query_used, unsupported_sentences, invalid_citation_ids, insufficient_evidence, personal_data, usage` |
| `nl_to_query(text, execute=True)` | `query_used, normalized, namespaces, filters, explanation, dialect (analysis/platform), results, total` – strict JSON schema, one retry, then `AIInvalidOutput` |
| `summarize(doc_ids=None, text=None)` | `summary, method (single/map_reduce), citations, chunks, confidence` |
| `extract_entities(text=None, doc=None, use_llm=None)` | `entities[{type,value,normalized,confidence,methods,personal_data}], llm_used, llm_status, rejected` |
| `generate_report(topic=None, workspace_id=None)` | report dict (`sections[{heading,content,citations}]`, `sources`, `confidence`, `markdown`, `id`); `export_report(report, "md"/"json"/"pdf"/"xlsx"/"csv", dest)` |
| `fact_check(claim, scope=None)` | `verdict supported/refuted/conflicting/insufficient, assessments[{verdict, quote, reliability, flags}], aggregate, confidence` – quotes must occur verbatim in the source |
| `consolidate(items, use_llm=None)` | `clusters[{members, citations, statement, method}]` |
| `detect_anomalies(series=None, scope=None, threshold=3.5, window=None)` | deterministic robust-z / rolling-MAD anomalies + optional `explanation` (`model_hypothesis`) |

Scope: `{"namespaces": [...], "filters": {...}, "doc_ids": ["ns:id"], "query": "...", "workspace_id": …}`
(workspace → filter `workspace:<id>` on indexed documents).

Jobs: `ai.ask`, `ai.summarize`, `ai.report`, `ai.fact_check` (progress + cancellation).
CLI: `ai-status`, `ai-ask`, `ai-summarize`, `ai-report`, `ai-extract`, `ai-anomalies`.
Tables: `ai_embeddings` (vector cache), `ai_reports` (retention type `ai_reports`, erasure handlers).

## 7. Tests

`python -m pytest tests/ai -q` – offline; `httpx.MockTransport` emulates the Ollama NDJSON, OpenAI SSE
and Anthropic SSE wire formats (fixtures in `tests/fixtures/ai/`). A live Ollama test runs with
`WCP_AI_LIVE=1` (`-m live`).
