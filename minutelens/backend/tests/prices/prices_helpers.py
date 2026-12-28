"""Shared helpers for price-feed tests (module name is unique so it cannot clash with other agents' tests). No network: every HTTP call is mocked with respx; websockets are fakes."""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import sys

BACKEND = pathlib.Path(__file__).resolve().parents[2]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

FIX = pathlib.Path(__file__).parent / "fixtures"
UTC = dt.timezone.utc

FAKE_ALPACA_ENV = {"ALPACA_API_KEY_ID": "PKTESTKEYID000000000", "ALPACA_API_SECRET_KEY": "test-secret-not-real-0000"}
FAKE_MASSIVE_ENV = {"MASSIVE_API_KEY": "test-massive-key-not-real"}


def fixture(name: str):
    return json.loads((FIX / name).read_text())["response"]


def utc(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(UTC)


class Clock:
    def __init__(self, t: str | dt.datetime):
        self.t = utc(t) if isinstance(t, str) else t

    def __call__(self) -> dt.datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += dt.timedelta(seconds=seconds)


class FakeWS:
    """Scripted websocket: recv() returns each scripted frame (JSON-encoded); an Exception item is raised;
    the end of the script raises ConnectionError (a disconnect)."""

    def __init__(self, frames, clock: Clock | None = None, tick: float = 0.0):
        self.frames = list(frames)
        self.sent: list[dict] = []
        self.clock, self.tick = clock, tick

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def send(self, msg: str) -> None:
        self.sent.append(json.loads(msg))

    async def recv(self) -> str:
        if self.clock and self.tick:
            self.clock.advance(self.tick)
        if not self.frames:
            raise ConnectionError("closed by fake server")
        f = self.frames.pop(0)
        if isinstance(f, Exception):
            raise f
        return json.dumps(f)


class FakeConnector:
    def __init__(self, sockets):
        self.sockets = list(sockets)
        self.urls: list[str] = []

    def __call__(self, url: str):
        self.urls.append(url)
        if not self.sockets:
            raise OSError("no more fake sockets")
        return self.sockets.pop(0)


async def no_sleep(_s: float) -> None:
    return None

SECRETS = [*FAKE_ALPACA_ENV.values(), *FAKE_MASSIVE_ENV.values()]
