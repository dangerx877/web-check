"""Shared helpers for tests/research (plain module with a unique name so that test files import it instead of
``conftest``: several test folders have a conftest.py, and ``from conftest import ...`` picks whichever
was imported first when more than one folder is collected in one pytest run)."""

from __future__ import annotations

import json
import pathlib

import httpx

FIX = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "research"


def fixture_text(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def fixture_json(name: str):
    return json.loads(fixture_text(name))


class Router:
    """Route ``(host, path)`` → handler/response. Unrouted requests return 404 and are recorded."""

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], object] = {}
        self.requests: list[httpx.Request] = []

    def add(self, url: str, response=None, *, json_file: str | None = None, text_file: str | None = None,
            status: int = 200, headers: dict | None = None, content_type: str | None = None) -> "Router":
        u = httpx.URL(url)
        if response is None:
            if json_file:
                body, ct = fixture_text(json_file).encode(), "application/json"
            elif text_file:
                body = fixture_text(text_file).encode()
                ct = "text/html; charset=utf-8" if text_file.endswith(".html") else "application/xml"
            else:
                body, ct = b"", "text/plain"
            response = (status, {"content-type": content_type or ct, **(headers or {})}, body)
        self.routes[(u.host, u.path)] = response
        return self

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        r = self.routes.get((request.url.host, request.url.path))
        if r is None:
            return httpx.Response(404, json={"message": "not routed"})
        if callable(r):
            return r(request)
        status, headers, body = r
        return httpx.Response(status, headers=headers, content=body)

    def hits(self, host: str, path: str | None = None) -> list[httpx.Request]:
        return [q for q in self.requests if q.url.host == host and (path is None or q.url.path == path)]
