"""Streaming transport helpers: SSE / NDJSON line parsing over the platform HTTP client, with
cancellation, deadlines, size caps and the platform SSRF/scope + rate-limit checks."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterator

import httpx

from ..platform.http import DeadlineExceeded, HttpClient, ScopeError
from .errors import AICancelled, AIProviderError, AITimeout


class CancelToken:
    """Thread-safe cancellation flag; also accepts a callable (e.g. a job's ``is_cancelled``)."""

    def __init__(self, check: Callable[[], bool] | None = None):
        self._event = threading.Event()
        self._check = check

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        if self._event.is_set():
            return True
        if self._check is not None:
            try:
                if self._check():
                    self._event.set()
                    return True
            except Exception:  # noqa: BLE001
                return False
        return False

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise AICancelled("operation cancelled")


def as_cancel_token(cancel: Any) -> CancelToken | None:
    if cancel is None or isinstance(cancel, CancelToken):
        return cancel
    if isinstance(cancel, threading.Event):
        return CancelToken(cancel.is_set)
    if callable(cancel):
        return CancelToken(cancel)
    raise TypeError("cancel must be a CancelToken, threading.Event or callable")


def _error_message(status: int, body: bytes) -> str:
    text = body[:4000].decode("utf-8", "replace")
    try:
        data = json.loads(text)
        err = data.get("error", data) if isinstance(data, dict) else data
        if isinstance(err, dict):
            text = str(err.get("message") or err.get("error") or err)
        elif isinstance(err, str):
            text = err
    except ValueError:
        pass
    return f"HTTP {status}: {text[:500]}"


def stream_lines(client: HttpClient, url: str, body: dict, *, headers: dict[str, str] | None = None,
                 timeout: float = 120.0, idle_timeout: float = 60.0, max_bytes: int = 8_000_000,
                 cancel: CancelToken | None = None, provider: str = "") -> Iterator[str]:
    """POST ``body`` as JSON and yield decoded response lines as they arrive."""
    try:
        client.check_scope(url)
    except ScopeError as e:
        raise AIProviderError(str(e), provider=provider) from None
    host = (httpx.URL(url).host or "").lower()
    if not client._bucket(host).acquire(timeout=timeout):   # noqa: SLF001 - platform rate limiter
        raise AITimeout("rate-limit wait exceeds the timeout", provider=provider)
    hdrs = {**client.headers, **(headers or {}), "Content-Type": "application/json"}
    deadline = time.monotonic() + timeout
    t = httpx.Timeout(idle_timeout, connect=min(10.0, timeout))
    try:
        with client._client.stream("POST", url, headers=hdrs, content=json.dumps(body).encode("utf-8"),  # noqa: SLF001
                                   timeout=t) as resp:
            if resp.status_code >= 400:
                raw = resp.read()
                raise AIProviderError(_error_message(resp.status_code, raw), status=resp.status_code,
                                      provider=provider)
            total = 0
            buf = ""
            for piece in resp.iter_text():
                if cancel is not None and cancel.cancelled:
                    raise AICancelled("stream cancelled")
                if time.monotonic() > deadline:
                    raise AITimeout(f"{provider or 'provider'} stream exceeded {timeout:.0f}s", provider=provider)
                total += len(piece)
                if total > max_bytes:
                    raise AIProviderError("streamed response too large", provider=provider)
                buf += piece
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    yield line.rstrip("\r")
                    if cancel is not None and cancel.cancelled:
                        raise AICancelled("stream cancelled")
            if buf:
                yield buf.rstrip("\r")
    except httpx.TimeoutException as e:
        raise AITimeout(f"{provider or 'provider'} timed out: {type(e).__name__}", provider=provider) from None
    except httpx.TransportError as e:
        raise AIProviderError(f"cannot reach {provider or 'provider'} at {host}: {type(e).__name__}: {e}",
                              provider=provider) from None
    except DeadlineExceeded as e:
        raise AITimeout(str(e), provider=provider) from None


@dataclass
class SSEEvent:
    event: str
    data: str


def iter_sse(lines: Iterator[str]) -> Iterator[SSEEvent]:
    """Parse Server-Sent Events (``event:``/``data:`` fields, blank-line terminated, ``:`` comments)."""
    event, data = "", []
    for line in lines:
        if line == "":
            if data or event:
                yield SSEEvent(event or "message", "\n".join(data))
            event, data = "", []
            continue
        if line.startswith(":"):
            continue
        name, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if name == "event":
            event = value
        elif name == "data":
            data.append(value)
    if data or event:
        yield SSEEvent(event or "message", "\n".join(data))


def iter_ndjson(lines: Iterator[str]) -> Iterator[dict]:
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            raise AIProviderError(f"malformed NDJSON line: {line[:200]}") from None
        if isinstance(obj, dict):
            yield obj
