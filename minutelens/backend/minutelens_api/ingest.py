"""Continuous monitoring on the backend (the phone never polls in the background).

* News: each configured news provider is polled on its own schedule (max of MINUTELENS_NEWS_POLL_S and the adapter's
  min_poll_interval_s / poll_interval_s, so free quotas are respected; a provider rate_limited error pauses it for
  retry_after_s). New stories get first_received_at = the moment the response arrived, are matched + clustered and
  published as SSE `news` events. Each success/failure is recorded as coverage.
* Prices: the primary price provider's stream() is subscribed for the watched ids (MINUTELENS_WATCH_IDS ∪ ids of open
  SSE streams). Final/corrected bars are cached and published as `bar` events, quotes as `quote` events. When the
  stream drops (or is unsupported) the loop polls quotes every MINUTELENS_QUOTE_POLL_S and, after every reconnect,
  backfills missed bars since the last stored bar through provider.bars().
* Retention: purge job every purge_interval_s.
"""
from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import logging
from typing import Any

from . import timeutil
from .core import Core, bar_json, quote_json
from .errors import ApiError

log = logging.getLogger("minutelens.ingest")
MAX_BACKFILL = dt.timedelta(hours=6)
MAX_POLL_BAR_IDS = 10


class Monitor:
    def __init__(self, core: Core):
        self.core = core
        self.tasks: list[asyncio.Task] = []
        self.news_last_ok: dict[str, dt.datetime] = {}
        self.ids_changed = asyncio.Event()
        self._ids: tuple[str, ...] = ()
        self.need_backfill = True

    # ---- lifecycle -----------------------------------------------------------------------------------------
    def start(self) -> None:
        for p in self.core.registry.configured_news():
            self.tasks.append(asyncio.create_task(self._news_loop(p), name=f"news:{p.name}"))
        self.tasks.append(asyncio.create_task(self.seed_instruments(), name="seed"))
        self.tasks.append(asyncio.create_task(self._price_loop(), name="prices"))
        self.tasks.append(asyncio.create_task(self._purge_loop(), name="purge"))

    async def stop(self) -> None:
        for t in self.tasks:
            t.cancel()
        for t in self.tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        self.tasks.clear()

    def watched_ids(self) -> list[str]:
        return sorted(set(self.core.s.watch_ids) | self.core.bus.subscribed_ids())

    def notify_ids_changed(self) -> None:
        ids = tuple(self.watched_ids())
        if ids != self._ids:
            self.ids_changed.set()

    async def seed_instruments(self) -> None:
        """Make sure watched instruments are in the matching universe (looked up once via the price provider)."""
        core = self.core
        ps = core.registry.configured_prices()
        if not ps:
            return
        known = core.stories.known_instrument_ids()
        for iid in core.s.watch_ids:
            if iid in known:
                continue
            try:
                res = await core.call(ps[0], lambda iid=iid: ps[0].search(core.client, iid.split(":", 1)[1], 5),
                                      record=False)
            except ApiError:
                continue
            core.stories.upsert_instruments([i for i in res if getattr(i, "instrument_id", None) == iid], core.now_ms())

    # ---- news ----------------------------------------------------------------------------------------------
    async def poll_news_once(self, p: Any) -> int:
        """One poll of one provider. Returns the number of new stories. Records coverage either way."""
        core = self.core
        now = core.now()
        last = self.news_last_ok.get(p.name)
        start = (last - dt.timedelta(minutes=2)) if last else now - dt.timedelta(seconds=core.s.news_lookback_s)
        tickers = [i.split(":", 1)[1] for i in self.watched_ids()]
        interval = core.news_interval(p)
        try:
            # one attempt per scheduled poll: the next poll is the retry (saves free quota)
            raws = await core.call(p, lambda: p.fetch(core.client, q=None, symbols=tickers, start=start, end=now,
                                                      limit=100), attempts=1)
        except ApiError as e:
            core.coverage.failure(p.name, "news", core.now_ms(), e.message)
            raise
        received_ms = core.now_ms()
        new = core.ingest_raw(list(raws), received_ms)
        core.coverage.success(p.name, "news", received_ms, interval)
        self.news_last_ok[p.name] = now
        return len(new)

    async def _news_loop(self, p: Any) -> None:
        while True:
            delay = self.core.news_interval(p)
            try:
                await self.poll_news_once(p)
            except asyncio.CancelledError:
                raise
            except ApiError as e:
                if e.retry_after_s:
                    delay = max(delay, float(e.retry_after_s))
            except Exception:  # noqa: BLE001
                log.exception("news poll %s crashed", p.name)
            await asyncio.sleep(delay)

    # ---- prices --------------------------------------------------------------------------------------------
    def handle_price_item(self, p: Any, item: Any) -> None:
        core = self.core
        now_ms = core.now_ms()
        feed = core.price_feed(p, None)
        if hasattr(item, "start") and hasattr(item, "close"):            # Bar
            if item.status == "partial":
                return
            b = bar_json(item, feed)
            changed, _ = core.market.put_bars(p.name, "raw", [b], now_ms)
            core.tracker.ok(p.name, now_ms, timeutil.to_ms(item.end))
            for cb in changed:
                core.bus.publish("bar", cb, ids={item.instrument_id})
        elif hasattr(item, "last_price"):                                 # Quote
            q = quote_json(item, feed)
            core.market.put_quote(p.name, q, now_ms)
            lt = getattr(item, "last_trade_at", None)
            core.tracker.ok(p.name, now_ms, timeutil.to_ms(lt) if lt else None)
            core.bus.publish("quote", q, ids={item.instrument_id})
        core.coverage.success(p.name, "prices", now_ms, float(getattr(p, "expected_interval_s", 60.0)))

    async def backfill(self, p: Any, ids: list[str]) -> int:
        """Fetch bars missed since the last stored bar (capped at 6 h) and publish new/corrected ones."""
        core = self.core
        now = core.now()
        published = 0
        for iid in ids:
            last_end = core.market.last_bar_end_ms(iid, p.name)
            start = timeutil.from_ms(last_end) if last_end else now - dt.timedelta(minutes=30)
            start = max(start, now - MAX_BACKFILL)
            if start >= now:
                continue
            bars, afeed = await core.call(p, lambda iid=iid, start=start: p.bars(core.client, iid, start, now, "raw"))
            feed = core.price_feed(p, afeed)
            out = [bar_json(b, feed) for b in bars if b.status != "partial"]
            for b in core.market.put_bars(p.name, "raw", out, core.now_ms())[0]:
                core.bus.publish("bar", b, ids={iid})
                published += 1
        return published

    async def poll_prices_once(self, p: Any, ids: list[str]) -> None:
        core = self.core
        quotes, afeed = await core.call(p, lambda: p.quotes(core.client, ids))
        feed = core.price_feed(p, afeed)
        now_ms = core.now_ms()
        for q in quotes:
            qj = quote_json(q, feed)
            core.market.put_quote(p.name, qj, now_ms)
            core.bus.publish("quote", qj, ids={q.instrument_id})
        await self.backfill(p, ids[:MAX_POLL_BAR_IDS])
        core.coverage.success(p.name, "prices", core.now_ms(), core.s.quote_poll_s)

    async def _consume_stream(self, p: Any, ids: list[str]) -> None:
        try:
            it = p.stream(ids, client=self.core.client)
        except TypeError:                     # adapter without the client parameter
            it = p.stream(ids)
        async for item in it:
            self.handle_price_item(p, item)

    async def _price_loop(self) -> None:
        core = self.core
        failures = 0
        while True:
            self.ids_changed.clear()
            ps = core.registry.configured_prices()
            ids = self.watched_ids()
            self._ids = tuple(ids)
            if not ps or not ids:
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self.ids_changed.wait(), timeout=30)
                continue
            p = ps[0]
            try:
                if self.need_backfill:
                    await self.backfill(p, ids)
                    self.need_backfill = False
                if getattr(p, "supports_stream", True):
                    stream_task = asyncio.create_task(self._consume_stream(p, ids))
                    change_task = asyncio.create_task(self.ids_changed.wait())
                    done, _ = await asyncio.wait({stream_task, change_task}, return_when=asyncio.FIRST_COMPLETED)
                    for t in (stream_task, change_task):
                        if t not in done:
                            t.cancel()
                            with contextlib.suppress(asyncio.CancelledError, Exception):
                                await t
                    if stream_task in done:
                        stream_task.result()          # raises if the stream failed
                        raise ConnectionError("stream ended")
                    failures = 0
                    continue                          # ids changed: resubscribe
                await self.poll_prices_once(p, ids)
                failures = 0
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self.ids_changed.wait(), timeout=core.s.quote_poll_s)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                failures += 1
                self.need_backfill = True
                msg = getattr(e, "message", None) or type(e).__name__
                core.tracker.fail(p.name, core.now_ms(), str(msg))
                core.coverage.failure(p.name, "prices", core.now_ms(), f"stream: {msg}")
                # Fall back to polling while the stream is down, so the phone still gets ≥ 1 update/minute.
                with contextlib.suppress(Exception):
                    await self.poll_prices_once(p, ids)
                await asyncio.sleep(min(core.s.quote_poll_s, 2 ** min(failures, 6)))

    # ---- retention -----------------------------------------------------------------------------------------
    def purge_once(self) -> dict[str, int]:
        s = self.core.s
        res = self.core.db.purge(self.core.now_ms(), stories_days=s.retention_stories_days,
                                 coverage_days=s.retention_coverage_days, bars_days=s.retention_bars_days,
                                 quotes_days=s.retention_quotes_days)
        log.info("retention purge: %s", " ".join(f"{k}={v}" for k, v in res.items()))
        return res

    async def _purge_loop(self) -> None:
        while True:
            try:
                self.purge_once()
            except Exception:  # noqa: BLE001
                log.exception("purge failed")
            await asyncio.sleep(self.core.s.purge_interval_s)
