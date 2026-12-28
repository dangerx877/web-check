"""In-process event bus for /v1/stream with a bounded replay buffer (count- and time-bounded).

Event ids are decimal integers (contract §12: Last-Event-ID is a decimal of at most 20 digits). The first id of a
process is boot_ms × 1000, so ids keep increasing across restarts; an id older than the buffer (or from a previous
process) gets a `status` event with resync=true, telling the phone to backfill through /v1/bars and /v1/news/search."""
from __future__ import annotations

import asyncio
import collections
import json
import time
from dataclasses import dataclass
from typing import Any, Callable


@dataclass
class Event:
    id: int
    type: str
    data: str
    ids: frozenset[str] | None       # instruments this event concerns; None = everyone
    ts: float


class EventBus:
    def __init__(self, max_events: int = 2000, max_age_s: float = 600.0, clock: Callable[[], float] = time.time):
        self.clock = clock
        self.seq = int(clock() * 1000) * 1000
        self.first_seq = self.seq + 1
        self.buf: collections.deque[Event] = collections.deque(maxlen=max_events)
        self.max_age_s = max_age_s
        self.subscribers: set["Subscription"] = set()

    def publish(self, type_: str, data: dict[str, Any], ids: set[str] | frozenset[str] | None = None) -> Event:
        self.seq += 1
        ev = Event(self.seq, type_, json.dumps(data, separators=(",", ":"), default=str),
                   frozenset(ids) if ids is not None else None, self.clock())
        self.buf.append(ev)
        self._trim()
        for s in list(self.subscribers):
            if s.wants(ev):
                s.push(ev)
        return ev

    def _trim(self) -> None:
        cutoff = self.clock() - self.max_age_s
        while self.buf and self.buf[0].ts < cutoff:
            self.buf.popleft()

    def subscribed_ids(self) -> set[str]:
        out: set[str] = set()
        for s in self.subscribers:
            out |= s.ids
        return out

    def subscribe(self, ids: set[str], last_event_id: int | None) -> tuple["Subscription", list[Event], bool]:
        """Returns (subscription, events to replay, resync_needed)."""
        self._trim()
        sub = Subscription(self, ids)
        replay: list[Event] = []
        resync = False
        if last_event_id is not None:
            oldest = self.buf[0].id if self.buf else self.seq + 1
            if last_event_id < self.first_seq - 1 or last_event_id > self.seq or last_event_id < oldest - 1:
                resync = True
            replay = [e for e in self.buf if e.id > last_event_id and sub.wants(e)]
        self.subscribers.add(sub)
        return sub, replay, resync


class Subscription:
    def __init__(self, bus: EventBus, ids: set[str]):
        self.bus, self.ids = bus, set(ids)
        self.q: asyncio.Queue[Event] = asyncio.Queue(maxsize=1000)
        self.overflow = False

    def wants(self, ev: Event) -> bool:
        return ev.ids is None or bool(ev.ids & self.ids)

    def push(self, ev: Event) -> None:
        try:
            self.q.put_nowait(ev)
        except asyncio.QueueFull:
            self.overflow = True        # slow consumer: the stream is closed and the phone resumes/backfills

    def close(self) -> None:
        self.bus.subscribers.discard(self)


def format_event(ev: Event) -> bytes:
    return f"id: {ev.id}\nevent: {ev.type}\ndata: {ev.data}\n\n".encode()


def format_plain(type_: str, data: dict[str, Any], id_: int | None = None) -> bytes:
    head = f"id: {id_}\n" if id_ is not None else ""
    return f"{head}event: {type_}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode()
