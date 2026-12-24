"""Streaming download of large feed files to a private temp file through the platform HTTP client.

``platform.http`` buffers responses in memory (capped by ``http.max_response_bytes``) – fine for API pages,
not for multi-hundred-megabyte bulk archives (OSV ``all.zip``, CVE List V5 releases, EPSS CSV). This helper
reuses the client's SSRF scope check, per-host token bucket, user agent, proxy/TLS settings and transport
(so ``httpx.MockTransport`` works in tests) but streams the body to disk with a hard byte cap, follows
redirects manually (re-checking scope, dropping credentials across hosts) and supports conditional GETs
(ETag / Last-Modified) so unchanged feeds are not downloaded again.
"""

from __future__ import annotations

import os
import tempfile
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import httpx

from webcheck_pro.platform.http import (DeadlineExceeded, HttpClient, HttpError, HttpStatusError, HttpResponse,
                                        ResponseTooLarge, ScopeError, TransportError)

_CRED_HEADERS = ("authorization", "cookie", "x-api-key", "apikey", "api-key")


@dataclass
class Download:
    path: Path | None          # None when not modified (304)
    status: int
    url: str
    etag: str | None
    last_modified: str | None
    size: int
    not_modified: bool = False

    def cleanup(self) -> None:
        if self.path is not None:
            try:
                self.path.unlink()
            except OSError:
                pass


def download(client: HttpClient, url: str, *, dest_dir: Path | None = None, max_bytes: int = 2 * 1024 ** 3,
             headers: Mapping[str, str] | None = None, etag: str | None = None, last_modified: str | None = None,
             deadline: float = 3600.0, max_redirects: int = 10, retries: int = 2) -> Download:
    hdrs = {**client.headers, **(headers or {})}
    if etag:
        hdrs["If-None-Match"] = etag
    if last_modified:
        hdrs["If-Modified-Since"] = last_modified
    factory = client.factory
    end = factory.clock() + deadline
    attempt = 0
    while True:
        try:
            return _download_once(client, url, hdrs, dest_dir, max_bytes, end, max_redirects)
        except (TransportError, _Retryable) as e:
            if attempt >= retries or factory.clock() >= end:
                if isinstance(e, _Retryable):
                    raise HttpStatusError(e.response) from None
                raise
            attempt += 1
            factory.sleep(min(30.0, factory.settings.backoff_base * 2 ** attempt))


class _Retryable(Exception):
    def __init__(self, response: HttpResponse):
        self.response = response


def _download_once(client: HttpClient, url: str, hdrs: dict, dest_dir: Path | None, max_bytes: int, end: float,
                   max_redirects: int) -> Download:
    factory = client.factory
    for _hop in range(max_redirects + 1):
        client.check_scope(url)
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not client._bucket(host).acquire(timeout=max(0.0, end - factory.clock())):
            raise DeadlineExceeded(f"rate limit wait for {host} exceeds the deadline")
        t = factory.settings.timeout
        try:
            req = client._client.build_request("GET", url, headers=hdrs, timeout=httpx.Timeout(t, connect=min(t, 10.0)))
            resp = client._client.send(req, stream=True)
        except httpx.TransportError as e:
            raise TransportError(f"{type(e).__name__}: {e} (GET {url})") from e
        try:
            if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                nxt = urllib.parse.urljoin(url, resp.headers["location"])
                if urllib.parse.urlsplit(nxt).scheme not in ("http", "https"):
                    raise ScopeError(f"refusing redirect to non-http(s) URL {nxt!r}")
                if urllib.parse.urlsplit(nxt).hostname != urllib.parse.urlsplit(url).hostname:
                    hdrs = {k: v for k, v in hdrs.items() if k.lower() not in _CRED_HEADERS}
                url = nxt
                continue
            if resp.status_code == 304:
                return Download(None, 304, url, resp.headers.get("etag"), resp.headers.get("last-modified"), 0, True)
            if resp.status_code in (429, 500, 502, 503, 504):
                resp.read()
                raise _Retryable(HttpResponse(str(resp.url), resp.status_code, resp.headers, resp.content[:2000]))
            if not (200 <= resp.status_code < 300):
                resp.read()
                raise HttpStatusError(HttpResponse(str(resp.url), resp.status_code, resp.headers, resp.content[:2000]))
            if dest_dir is not None:
                dest_dir.mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(prefix="wcp-feed-", suffix=".bin", dir=str(dest_dir) if dest_dir else None)
            size = 0
            out_fh = None
            try:
                out_fh = os.fdopen(fd, "wb")      # closed by the with-block before any cleanup delete (Windows)
                with out_fh as out:
                    for chunk in resp.iter_bytes(256 * 1024):     # transfer-decoded (gzip) by httpx
                        if factory.clock() > end:
                            raise DeadlineExceeded(f"deadline exceeded while downloading {url}")
                        size += len(chunk)
                        if size > max_bytes:
                            raise ResponseTooLarge(f"download from {url} exceeds {max_bytes} bytes")
                        out.write(chunk)
            except BaseException:
                if out_fh is None:
                    os.close(fd)
                Path(name).unlink(missing_ok=True)
                raise
            return Download(Path(name), resp.status_code, url, resp.headers.get("etag"),
                            resp.headers.get("last-modified"), size)
        finally:
            resp.close()
    raise HttpError(f"too many redirects for {url}")


def get_with_backoff(client: HttpClient, url: str, *, params: Mapping[str, Any] | None = None,
                     headers: Mapping[str, str] | None = None, attempts: int = 6, base_delay: float = 6.0,
                     retry_statuses: tuple[int, ...] = (403, 429, 500, 502, 503, 504),
                     timeout: float | None = None, deadline: float | None = None,
                     max_bytes: int | None = None, sleep: Any = None) -> HttpResponse:
    """GET with exponential backoff on throttling statuses that the generic client does not retry
    (the NVD API answers 403 when the rolling rate window is exceeded and 503 under load)."""
    sleep = sleep or client.factory.sleep
    last: HttpResponse | None = None
    for i in range(attempts):
        r = client.get(url, params=params, headers=headers, timeout=timeout, deadline=deadline, max_bytes=max_bytes,
                       retries=0)
        if r.status not in retry_statuses:
            return r
        last = r
        if i < attempts - 1:
            ra = r.headers.get("retry-after")
            try:
                delay = float(ra) if ra else base_delay * (2 ** i)
            except ValueError:
                delay = base_delay * (2 ** i)
            sleep(min(delay, 300.0))
    assert last is not None
    return last


__all__ = ["Download", "download", "get_with_backoff"]
