Test fixtures for tests/ai (never shipped as application data).

* `ollama_chat_stream.ndjson`, `openai_chat_stream.sse`, `anthropic_messages_stream.sse` – recorded-format
  streaming responses following the providers' documented wire formats (Ollama /api/chat NDJSON,
  OpenAI Chat Completions SSE, Anthropic Messages SSE).
* `docs.json` – small documents indexed into a temporary platform search index, including a
  prompt-injection document.
