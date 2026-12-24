"""Shared helpers for the API tests (importable as ``api_helpers``)."""

from __future__ import annotations

import os
import sys
import time

import pyotp

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "platform"))

PASSWORD = "Correct-Horse-42!"
FAST = dict(rate_limit_per_ip=100000.0, rate_limit_burst=100000, rate_limit_per_user=100000.0,
            rate_limit_user_burst=100000, login_rate_per_minute=100000.0)


class Clock:
    def __init__(self) -> None:
        self.t = time.time()

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float = 30.0) -> None:
        self.t += s


def make(tmp_path, url=None, schema=""):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path, database_url=url, database_schema=schema, migrate=False)
    p.load_plugins(["webcheck_pro.api"])
    p.migrate()
    p.ready()
    return p


class Api:
    """TestClient wrapper with login helpers."""

    def __init__(self, platform, client):
        self.p = platform
        self.c = client

    def user(self, name: str, roles: list[str]) -> str:
        self.p.security.create_user(name, PASSWORD, roles)
        return name

    def login(self, name: str, password: str = PASSWORD, **extra) -> dict:
        r = self.c.post("/api/v1/auth/login", json={"username": name, "password": password, **extra})
        assert r.status_code == 200, r.text
        return r.json()

    def headers(self, name: str) -> dict:
        return {"Authorization": "Bearer " + self.login(name)["access_token"]}

    def get(self, path, **kw):
        return self.c.get("/api/v1" + path, **kw)

    def post(self, path, **kw):
        return self.c.post("/api/v1" + path, **kw)


def build_app(platform, **opts):
    from webcheck_pro.api import create_app
    return create_app(platform, **{**FAST, **opts})



def totp_at(secret: str, t: float) -> str:
    return pyotp.TOTP(secret).at(t)
