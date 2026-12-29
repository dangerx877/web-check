"""Backend core: provider access with caching, budgets, retries and circuit breakers; conversion of adapter objects
to contract JSON. Never substitutes sample data: failures surface as provider_unavailable or as an `outage` in feed."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
from typing import Any, Awaitable, Callable
from zoneinfo import ZoneInfo

import httpx

from . import timeutil
from .auth import AuthService
from .cache import TTLCache
from .config import Settings
from .db import Database
from .egress import CallMeter, blocked_counter, current_meter, make_ws_connect
from .errors import ApiError, from_provider_error
from .events import EventBus
from .feeds import FeedTracker, MarketClock, _calendar_module, feed_dict
from .ratelimit import DailyBudget
from .registry import Registry
from .resilience import CircuitBreaker, call_with_resilience
from .store import CoverageStore, MarketCache, StoryStore
from .universe import Universe

log = logging.getLogger("minutelens.core")
ET = ZoneInfo("America/New_York")


def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f == f and f not in (float("inf"), float("-inf")) else None


def instrument_json(i: Any) -> dict[str, Any]:
    g = lambda k, d=None: getattr(i, k, d)  # noqa: E731
    return {"instrument_id": g("instrument_id"), "symbol": g("symbol"), "mic": g("mic"),
            "exchange_name": g("exchange_name", ""), "country": g("country", "US"), "currency": g("currency", "USD"),
            "asset_type": g("asset_type", "stock"), "name": g("name", ""), "sector": g("sector"),
            "industry": g("industry"), "aliases": list(g("aliases", ()) or ()), "cik": g("cik"), "figi": g("figi"),
            "active": bool(g("active", True))}


def quote_json(q: Any, feed: dict[str, Any]) -> dict[str, Any]:
    last, prev = _num(getattr(q, "last_price", None)), _num(getattr(q, "prev_regular_close", None))
    change = (last - prev) if last is not None and prev is not None else None
    pct = (100.0 * change / prev) if change is not None and prev else None
    vol = getattr(q, "day_volume", None)
    return {"instrument_id": q.instrument_id, "last_price": last,
            "last_trade_at": timeutil.fmt(getattr(q, "last_trade_at", None)), "prev_regular_close": prev,
            "change": round(change, 6) if change is not None else None,
            "change_pct": round(pct, 6) if pct is not None else None,
            "day_volume": int(vol) if isinstance(vol, (int, float)) else None,
            "session": getattr(q, "session", "closed"), "source": getattr(q, "source", ""), "feed": feed}


def bar_json(b: Any, feed: dict[str, Any]) -> dict[str, Any]:
    return {"instrument_id": b.instrument_id, "start": timeutil.fmt(b.start, "second"),
            "end": timeutil.fmt(b.end, "second"), "open": b.open, "high": b.high, "low": b.low, "close": b.close,
            "volume": int(b.volume), "trade_count": getattr(b, "trade_count", None), "vwap": getattr(b, "vwap", None),
            "session": b.session, "status": b.status, "revision": int(getattr(b, "revision", 0) or 0),
            "source": getattr(b, "source", ""), "feed": feed}


class Core:
    def __init__(self, settings: Settings, db: Database, registry: Registry, client: httpx.AsyncClient | None,
                 clock: Callable[[], dt.datetime] = timeutil.utcnow):
        self.s, self.db, self.registry, self.client, self.clock = settings, db, registry, client, clock
        self.auth = AuthService(db, access_ttl_s=settings.access_ttl_s, refresh_ttl_s=settings.refresh_ttl_s,
                                enroll_ttl_s=settings.enroll_ttl_s)
        self.stories = StoryStore(db)
        self.coverage = CoverageStore(db)
        self.market = MarketCache(db)
        self.tracker = FeedTracker()
        self.mclock = MarketClock()
        self.bus = EventBus(max_events=settings.sse_buffer)
        self.cache = TTLCache()
        self.budget = DailyBudget(settings.provider_daily_budget)
        self.breakers: dict[str, CircuitBreaker] = {}
        self.tracker.listeners.append(self._on_health_change)
        # Contract §13.8: the websocket hook handed to price adapters (allow-listed, token-safe errors).
        self.ws_connect = make_ws_connect(registry.allowed_hosts(), proxy=settings.egress_proxy)
        self.partial_bars: dict[str, dict[str, Any]] = {}     # forming bar per instrument (recorded adapters)
        self.watch_dropped = 0
        # QA-03: matching universe from watched ids + SEC's ticker files, independent of a price key.
        self.universe = Universe(self)
        self.stories.link_hook = self.universe.augment_links

    # ---- helpers -----------------------------------------------------------------------------------------
    def now(self) -> dt.datetime:
        return self.clock()

    def now_ms(self) -> int:
        return timeutil.to_ms(self.clock())

    def breaker(self, name: str) -> CircuitBreaker:
        if name not in self.breakers:
            self.breakers[name] = CircuitBreaker(name, self.s.breaker_failures, self.s.breaker_reset_s)
        return self.breakers[name]

    def _on_health_change(self, provider: str, healthy: bool) -> None:
        # Contract §13.5 SSE status event: {provider, mode, as_of, outage}.
        p = next((x for x in [*self.registry.prices, *self.registry.news] if x.name == provider), None)
        if p is not None and p in self.registry.prices:
            f = self.price_feed(p, None)
        elif p is not None:
            f = self.news_feed(p)
        else:
            f = {"mode": "stale", "as_of": None}
        self.bus.publish("status", {"provider": provider, "mode": f["mode"], "as_of": f["as_of"],
                                    "outage": self.tracker.outage(provider), "healthy": healthy,
                                    "at": timeutil.fmt_ms(self.now())})

    def charge(self, device_id: str | None, calls: int = 1) -> None:
        if device_id is None:
            return
        wait = self.budget.charge(device_id, self.now_ms(), calls)
        if wait:
            raise ApiError("rate_limited", "Daily provider-call budget for this device is used up.", retryable=True,
                           retry_after_s=wait)

    async def call(self, provider: Any, fn: Callable[[], Awaitable[Any]], *, device_id: str | None = None,
                   record: bool = True, attempts: int | None = None) -> Any:
        """Run one provider call with budget, retries, breaker and health tracking. Raises ApiError.

        SR-33: the device's daily budget is charged per *upstream HTTP call*. One unit is reserved before the
        adapter runs (so a request that reaches an adapter always costs at least one), and every further request the
        adapter makes through the shared client (one per symbol for Finnhub /quote, one per page, one per retry)
        is charged as it is sent. When the budget runs out mid-call the call stops with 429 rate_limited. The
        process-wide per-host limiter (egress.HostLimiter) refuses calls with 503 provider_unavailable +
        retry_after_s. Neither of our own limits counts as a provider failure."""
        if self.client is None:
            raise ApiError("provider_unavailable", "Outbound HTTP is not available.", retryable=True,
                           provider=provider.name)
        self.charge(device_id)
        meter = CallMeter((lambda n: self.budget.charge(device_id, self.now_ms(), n)) if device_id else None)

        async def metered() -> Any:
            meter.budget_wait = meter.host_wait = None
            token = current_meter.set(meter)
            try:
                return await fn()
            except Exception:
                if meter.budget_wait:
                    raise _OwnLimit("budget", meter.budget_wait, provider.name) from None
                if meter.host_wait:
                    raise _OwnLimit("host", meter.host_wait, provider.name) from None
                raise
            finally:
                current_meter.reset(token)

        try:
            res = await call_with_resilience(self.breaker(provider.name), metered,
                                             attempts=attempts or self.s.retry_attempts, base_s=self.s.retry_base_s)
        except asyncio.CancelledError:
            raise
        except _OwnLimit as e:
            log.warning("provider %s call stopped by our own %s limit", provider.name, e.kind)
            if e.kind == "budget":
                raise ApiError("rate_limited", "Daily provider-call budget for this device is used up.",
                               retryable=True, retry_after_s=e.retry_after_s) from None
            raise ApiError("provider_unavailable", "The server's call limit for this provider is reached; "
                           "try again shortly.", retryable=True, provider=provider.name,
                           retry_after_s=e.retry_after_s) from None
        except Exception as e:  # noqa: BLE001
            code = getattr(e, "code", None)
            if record and code not in ("invalid_input", "not_found"):
                self.tracker.fail(provider.name, self.now_ms(), _safe_msg(e))
            log.warning("provider %s call failed: %s (%s)", provider.name, type(e).__name__, code)
            raise from_provider_error(e) from None
        if record:
            self.tracker.ok(provider.name, self.now_ms())
        return res

    def primary_price(self) -> Any:
        ps = self.registry.configured_prices()
        if not ps:
            raise ApiError("provider_not_configured", "No price provider is configured on the server. "
                           "Add provider keys (see deploy/README.md).", provider=(self.registry.prices[0].name
                                                                                 if self.registry.prices else None))
        return ps[0]

    def price_feed(self, p: Any, adapter_feed: Any | None) -> dict[str, Any]:
        return feed_dict(provider=p.name, adapter_feed=adapter_feed, now=self.now(), clock=self.mclock,
                         tracker=self.tracker, expected_interval_s=float(getattr(p, "expected_interval_s", 60.0)),
                         coverage_note=str(getattr(p, "coverage_note", "") or ""))

    def news_interval(self, p: Any) -> float:
        return max(self.s.news_poll_s, float(getattr(p, "min_poll_interval_s", 0) or 0),
                   float(getattr(p, "poll_interval_s", 0) or 0))

    def news_feed(self, p: Any) -> dict[str, Any]:
        note = str(getattr(p, "coverage_note", "") or f"{p.name}: {', '.join(getattr(p, 'kinds', ()))}")
        return feed_dict(provider=p.name, adapter_feed=None, now=self.now(), clock=_AlwaysOpen(),
                         tracker=self.tracker, expected_interval_s=self.news_interval(p), coverage_note=note)

    # ---- instruments ---------------------------------------------------------------------------------------
    async def search_instruments(self, q: str, limit: int, device_id: str | None) -> dict[str, Any]:
        providers = self.registry.configured_prices()
        if not providers:
            self.primary_price()
        last_err: ApiError | None = None
        for p in providers:
            key = ("search", p.name, q.lower(), limit)
            hit = self.cache.get(key)
            if hit is not None:
                return hit
            try:
                res = await self.call(p, lambda p=p: p.search(self.client, q, limit), device_id=device_id)
            except ApiError as e:
                if e.code == "rate_limited" and e.status == 429:
                    raise
                last_err = e
                continue
            res = list(res)[:limit]
            self.stories.upsert_instruments(res, self.now_ms())
            out = {"instruments": [instrument_json(i) for i in res], "provider": p.name}
            self.cache.set(key, out, 3600)
            return out
        assert last_err is not None
        raise last_err

    # ---- quotes --------------------------------------------------------------------------------------------
    async def get_quotes(self, ids: list[str], device_id: str | None) -> dict[str, Any]:
        p = self.primary_price()
        key = ("quotes", p.name, tuple(sorted(set(ids))))     # SR-33: reordered ids hit the same cache entry
        hit = self.cache.get(key)
        if hit is not None:
            return hit
        try:
            quotes, afeed = await self.call(p, lambda: p.quotes(self.client, ids), device_id=device_id)
        except ApiError as e:
            if e.code == "rate_limited" and e.status == 429:
                raise
            # Outage: serve the last real quotes we stored (never invented ones), flagged stale with the outage.
            cached = self.market.get_quotes(p.name, ids)
            if not cached:
                raise
            feed = self.price_feed(p, None)
            feed["mode"] = "stale"
            feed["outage"] = self.tracker.outage(p.name) or {"since": timeutil.fmt_ms(self.now()),
                                                            "message": e.message, "provider": p.name}
            return {"quotes": [{**cached[i], "feed": feed} for i in ids if i in cached], "feed": feed}
        feed = self.price_feed(p, afeed)
        if getattr(afeed, "as_of", None) is not None:
            self.tracker.ok(p.name, self.now_ms(), timeutil.to_ms(afeed.as_of))
        wanted = set(ids)
        out = [quote_json(q, feed) for q in quotes if getattr(q, "instrument_id", None) in wanted]
        now_ms = self.now_ms()
        for q in out:
            self.market.put_quote(p.name, q, now_ms)
        res = {"quotes": out, "feed": feed}
        self.cache.set(key, res, 5)
        return res

    # ---- bars ----------------------------------------------------------------------------------------------
    def _check_trading_days(self, start: dt.datetime, end: dt.datetime) -> None:
        cal = _calendar_module()
        if cal is None or not hasattr(cal, "calendar_days"):
            return
        try:
            days = cal.calendar_days(start.astimezone(ET).date(), (end - dt.timedelta(microseconds=1)).astimezone(ET).date())
        except Exception:  # noqa: BLE001 - out of calendar range: let the calendar-day ceiling decide
            return
        if sum(1 for d in days if d.status in ("open", "early_close")) > 5:
            raise ApiError("invalid_input", "At most 5 trading days of 1-minute bars per call.")

    def recording_max_gap_ms(self) -> int:
        return int((2 * self.s.recording_heartbeat_s + 10) * 1000)

    def recorded_bars(self, p: Any, instrument_id: str, start: dt.datetime, end: dt.datetime, sessions: list[str],
                      adjustment: str) -> dict[str, Any]:
        # Contract §14: bars our backend built from the provider's real trade stream. No trades -> no bar;
        # recording gaps are reported by /v1/coverage?kind=prices&id=... and never bridged.
        if adjustment != "raw":
            raise ApiError("invalid_input", "Recorded bars are raw trade prices; split adjustment is not available.")
        s_ms, e_ms = timeutil.to_ms(start), timeutil.to_ms(end)
        feed = self.price_feed(p, None)
        since = self.coverage.recorded_since(p.name, instrument_id, self.now_ms(), self.recording_max_gap_ms())
        since_s = timeutil.fmt(timeutil.from_ms(since), "second") if since is not None else None
        if callable(getattr(p, "coverage_note_since", None)):
            note = p.coverage_note_since(timeutil.from_ms(since) if since is not None else None)
        else:
            note = feed.get("coverage_note") or f"{p.name} trade stream, bars built by your MinuteLens server"
            if since_s:
                note = f"{note} since {since_s}"
        if since_s is None:
            note = f"{note} (this instrument is not being recorded right now)"
        feed["coverage_note"] = note
        bars = [{**b, "feed": feed} for b in self.market.get_bars(p.name, instrument_id, s_ms, e_ms)]
        part = self.partial_bars.get(instrument_id)
        if part is not None and s_ms <= timeutil.to_ms(timeutil.parse(part["start"])) < e_ms \
                and not any(b["start"] == part["start"] for b in bars):
            bars.append({**part, "feed": feed})
        return {"instrument_id": instrument_id, "adjustment": "raw", "sessions": sessions,
                "bars": [b for b in bars if b["session"] in sessions], "feed": feed, "recorded_since": since_s}

    async def get_bars(self, instrument_id: str, start: dt.datetime, end: dt.datetime, sessions: list[str],
                       adjustment: str, device_id: str | None) -> dict[str, Any]:
        self._check_trading_days(start, end)
        p = self.primary_price()
        if is_recorded(p):
            return self.recorded_bars(p, instrument_id, start, end, sessions, adjustment)
        key = ("bars", p.name, instrument_id, start, end, adjustment)
        hit = self.cache.get(key)
        if hit is None:
            bars, afeed = await self.call(p, lambda: p.bars(self.client, instrument_id, start, end, adjustment),
                                          device_id=device_id)
            feed = self.price_feed(p, afeed)
            out = [bar_json(b, feed) for b in bars if getattr(b, "instrument_id", None) == instrument_id
                   and start <= b.start < end]
            out.sort(key=lambda b: b["start"])
            _, out = self.market.put_bars(p.name, adjustment, out, self.now_ms())
            hit = (out, feed)
            settled = end <= self.now() - dt.timedelta(minutes=5)
            self.cache.set(key, hit, 600 if settled else 15)
        out, feed = hit
        return {"instrument_id": instrument_id, "adjustment": adjustment, "sessions": sessions,
                "bars": [b for b in out if b["session"] in sessions], "feed": feed}

    # ---- calendar ------------------------------------------------------------------------------------------
    def calendar(self, start: dt.date, end: dt.date) -> dict[str, Any]:
        cal = _calendar_module()
        if cal is None or not hasattr(cal, "calendar_days"):
            raise ApiError("provider_not_configured", "The exchange calendar is not available on this server.")
        key = ("calendar", start, end)
        hit = self.cache.get(key)
        if hit is not None:
            return hit
        try:
            days = cal.calendar_days(start, end)
        except ValueError as e:
            raise ApiError("invalid_input", "Date range outside the exchange calendar.") from e
        out = {"days": [d.to_dict() for d in days], "calendar": str(getattr(cal, "CALENDAR_CODE", "XNYS"))}
        self.cache.set(key, out, 12 * 3600)
        return out

    # ---- news ----------------------------------------------------------------------------------------------
    def ingest_raw(self, raws: list[Any], received_ms: int) -> list[dict[str, Any]]:
        new_stories = []
        for raw in raws:
            story, is_new = self.stories.ingest(raw, received_ms)
            if story is not None and is_new:
                new_stories.append(story)
                ids = {lk["instrument_id"] for lk in story["links"]}
                self.bus.publish("news", story, ids=ids)
        return new_stories

    async def _live_news(self, p: Any, q: str | None, tickers: list[str], start: dt.datetime, end: dt.datetime,
                         device_id: str | None, budget_s: float | None = None) -> None:
        key = ("news", p.name, q, tuple(tickers), start.replace(second=0, microsecond=0),
               end.replace(second=0, microsecond=0))
        if self.cache.get(key) is not None:
            return
        kw: dict[str, Any] = {}
        if budget_s is not None and _accepts(p.fetch, "budget_s"):
            kw["budget_s"] = budget_s          # the adapter fits its own timeouts and retries into this
        # On demand: one attempt, so the provider's share of the request budget is not spent on core retries.
        raws = await self.call(p, lambda: p.fetch(self.client, q=q, symbols=tickers, start=start, end=end, limit=100,
                                                  **kw), device_id=device_id, attempts=1)
        self.ingest_raw(list(raws), self.now_ms())      # first_received_at = when the response arrived
        self.cache.set(key, True, 60)

    async def _bounded_news(self, jobs: dict[Any, Callable[[float], Awaitable[None]]]) -> dict[str, str]:
        """Run on-demand provider fetches concurrently, each with its own timeout inside the request budget
        (QA-01). Returns {provider: reason} for providers that failed or did not answer in time; the others'
        results are already ingested. Never raises TimeoutError."""
        budget = max(0.5, float(self.s.news_search_budget_s))
        per = {p: max(0.2, min(budget, float(getattr(p, "search_timeout_s", None) or
                                             self.s.news_search_provider_timeout_s)))
               for p in jobs}
        tasks = {asyncio.ensure_future(asyncio.wait_for(job(per[p]), timeout=per[p])): p for p, job in jobs.items()}
        done, pending = await asyncio.wait(tasks, timeout=budget + 0.5)
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        failed: dict[str, str] = {}
        own_limit: ApiError | None = None
        for t, p in tasks.items():
            exc: BaseException | None
            if t.cancelled():
                exc = asyncio.TimeoutError()
            else:
                exc = t.exception()
            if exc is None:
                continue
            if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
                reason = f"timed out after {per[p]:g} s (on-demand search)"
                self.tracker.fail(p.name, self.now_ms(), reason)
                self.breaker(p.name).failure()
                log.warning("news provider %s timed out after %.1f s in on-demand search", p.name, per[p])
            elif isinstance(exc, ApiError):
                if exc.code == "rate_limited" and exc.status == 429:
                    own_limit = exc
                reason = exc.message
            else:
                log.warning("news provider %s failed in on-demand search: %s", p.name, type(exc).__name__)
                reason = "provider error"
                self.tracker.fail(p.name, self.now_ms(), reason)
            failed[p.name] = reason
        if own_limit is not None:
            raise own_limit
        return failed

    async def news_search(self, *, q: str | None, ids: list[str], kinds: list[str], sources: list[str],
                          start: dt.datetime, end: dt.datetime, min_relevance: float, limit: int, cursor: str | None,
                          time_basis: str, device_id: str | None) -> dict[str, Any]:
        providers = self.registry.configured_news()
        failed: dict[str, str] = {}
        if ids:
            # QA-03: ids asked for are part of the universe (SEC CIK/name), and stored stories are re-matched.
            try:
                await asyncio.wait_for(self.universe.ensure(ids), timeout=max(0.5, self.s.news_search_budget_s / 2))
            except (asyncio.TimeoutError, TimeoutError):
                log.warning("instrument universe update timed out during news search")
        if cursor is None and (q or ids):
            tickers = [i.split(":", 1)[1] for i in ids]
            jobs = {p: (lambda b, p=p: self._live_news(p, q, tickers, start, end, device_id, budget_s=b))
                    for p in providers
                    if (q and _search_mode(p) == "keyword") or (not q and ids and _search_mode(p) in ("keyword", "symbol"))}
            if jobs:
                failed = await self._bounded_news(jobs)
        stories, nxt = self.stories.search(q=q, ids=ids, kinds=kinds, sources=sources, start_ms=timeutil.to_ms(start),
                                           end_ms=timeutil.to_ms(end), min_relevance=min_relevance, limit=limit,
                                           cursor=cursor, now_ms=self.now_ms(), time_basis=time_basis)
        cov = self.coverage.report([(p.name, "news", True) for p in providers], timeutil.to_ms(start),
                                   timeutil.to_ms(end), self.now_ms())
        feeds = []
        for p in providers:
            f = self.news_feed(p)
            if p.name in failed:
                # §5 / §13.4: the outage is reported, never hidden; the other providers' stories are still returned.
                f["outage"] = f.get("outage") or {"since": timeutil.fmt_ms(self.now()), "message": failed[p.name],
                                                  "provider": p.name}
                if f["mode"] in ("realtime", "delayed"):
                    f["mode"] = "stale"
            feeds.append(f)
        return {"stories": stories, "next_cursor": nxt, "feeds": feeds, "coverage": cov}

    def story(self, story_id: str) -> dict[str, Any]:
        st = self.stories.get(story_id)
        if st is None:
            raise ApiError("not_found", "No such story.")
        return {"story": st, "cluster": [s for s in self.stories.cluster(st["cluster_id"])
                                         if s["story_id"] != story_id]}

    # ---- coverage / status ---------------------------------------------------------------------------------
    def coverage_report(self, start: dt.datetime, end: dt.datetime, provider: str | None, kind: str | None,
                        instrument_id: str | None = None) -> dict[str, Any]:
        entries: list[tuple[str, str, bool]] = []
        if kind in (None, "news") and instrument_id is None:
            entries += [(p.name, "news", self.registry.is_configured(p)) for p in self.registry.news]
        if kind in (None, "prices"):
            entries += [(p.name, "prices", self.registry.is_configured(p)) for p in self.registry.prices]
        if provider:
            entries = [e for e in entries if e[0] == provider]
            if not entries:
                raise ApiError("not_found", "Unknown provider.")
        return {"coverage": self.coverage.report(entries, timeutil.to_ms(start), timeutil.to_ms(end), self.now_ms(),
                                                 iid=instrument_id or "")}

    def status(self, device_id: str) -> dict[str, Any]:
        out = []
        primary = self.registry.configured_prices()[:1]
        for kind, plist in (("prices", self.registry.prices), ("news", self.registry.news)):
            for p in plist:
                conf = self.registry.is_configured(p)
                h = self.tracker.get(p.name)
                if conf:
                    feed = self.price_feed(p, None) if kind == "prices" else self.news_feed(p)
                    mode, as_of = feed["mode"], feed["as_of"]
                    fm = getattr(p, "freshness", None)
                    if kind == "prices" and fm is not None and callable(getattr(fm, "mode", None)):
                        try:                       # the adapter's own stream freshness (contract §5)
                            mode = fm.mode(self.now())
                            if getattr(fm, "last_data_time", None) is not None:
                                as_of = timeutil.fmt(fm.last_data_time)
                        except Exception:  # noqa: BLE001
                            pass
                    elif kind == "prices" and not self.mclock.regular_open(self.now()) and mode != "stale":
                        mode = "closed"
                else:
                    mode, as_of = None, None
                q = getattr(p, "quota_left", None)
                try:
                    quota = int(q()) if callable(q) else (int(q) if q is not None else None)
                except Exception:  # noqa: BLE001
                    quota = None
                out.append({"name": p.name, "kind": kind, "configured": conf,
                            "healthy": conf and h.outage_since_ms is None and self.breaker(p.name).state == "closed",
                            "primary": bool(primary) and p is primary[0], "mode": mode, "as_of": as_of,
                            "quota_left": quota, "circuit": self.breaker(p.name).state,
                            "searchable": getattr(p, "searchable", None) if kind == "news" else None,
                            "search_mode": _str_or_none(getattr(p, "search_mode", None)) if kind == "news" else None,
                            "last_dropped": _dropped(p),
                            "history": getattr(p, "history", None) if kind == "prices" else None,
                            **self._freshness(p),
                            "coverage_note": getattr(p, "coverage_note", None),
                            "outage": self.tracker.outage(p.name)})
        return {"server_time": timeutil.fmt_ms(self.now()), "providers": out,
                "egress_blocked": sum(blocked_counter.values()),
                "retention_days": {"stories": self.s.retention_stories_days, "coverage": self.s.retention_coverage_days,
                                   "bars": self.s.retention_bars_days, "quotes": self.s.retention_quotes_days},
                "device_id": device_id,
                "provider_budget": {"used_today": self.budget.used(device_id), "daily_limit": self.budget.limit},
                "watched_ids": len(self.watched_ids()), "watched_ids_dropped": self.watch_dropped,
                "instrument_universe": {
                    "instruments": len(self.stories.known_instrument_ids()),
                    "sec_tickers": len(self.universe.by_ticker),
                    "sec_directory_as_of": (timeutil.fmt(timeutil.from_ms(self.universe.loaded_ms), "second")
                                            if self.universe.loaded_ms else None),
                    "unlinked_unknown_exchange": self.universe.unlinked_unknown_exchange}}

    def watched_ids(self) -> list[str]:
        # Union of MINUTELENS_WATCH_IDS, every enrolled device's watchlist (sent on stream connect) and open streams,
        # capped at max_watch_ids (configured ids first, then most recently sent).
        ordered: list[str] = []
        for i in [*self.s.watch_ids,
                  *self.market.watched_union(self.now_ms(), self.s.retention_watch_days * 86_400_000),
                  *sorted(self.bus.subscribed_ids())]:
            if i not in ordered:
                ordered.append(i)
        dropped = max(0, len(ordered) - self.s.max_watch_ids)
        changed, self.watch_dropped = dropped != self.watch_dropped, dropped
        if dropped and changed:
            log.warning("watched ids capped at %d (%d not streamed)", self.s.max_watch_ids, self.watch_dropped)
        return ordered[: self.s.max_watch_ids]


    def _freshness(self, p: Any) -> dict[str, Any]:
        fm = getattr(p, "freshness", None)
        if fm is None:
            return {}
        lu = getattr(fm, "last_update", None)
        return {"stream_connected": bool(getattr(fm, "connected", False)),
                "last_update": timeutil.fmt(lu) if isinstance(lu, dt.datetime) else None}


class _OwnLimit(Exception):
    """Our own limit (device budget or per-host limiter) stopped a provider call. Not a provider failure."""
    code = "rate_limited"
    retryable = False
    breaker_neutral = True

    def __init__(self, kind: str, retry_after_s: float, provider: str):
        super().__init__(f"{kind} limit")
        self.kind, self.retry_after_s, self.provider = kind, retry_after_s, provider


def _accepts(fn: Any, name: str) -> bool:
    import inspect
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(p.kind is p.VAR_KEYWORD for p in params.values())


class _AlwaysOpen:
    """News providers are monitored around the clock: staleness applies at any hour."""

    def regular_open(self, t: dt.datetime) -> bool:  # noqa: D401
        return True


def _safe_msg(e: Exception) -> str:
    code = getattr(e, "code", None)
    if code:
        return {"provider_unavailable": "provider unavailable", "rate_limited": "provider quota exhausted",
                "provider_not_configured": "provider not configured"}.get(code, code)
    return f"{type(e).__name__}"


def is_recorded(p: Any) -> bool:
    # Contract §14: the adapter has no 1-minute history; bars come from our own recording of its trade stream.
    return getattr(p, "history", None) == "recorded"


def _search_mode(p: Any) -> str:
    m = getattr(p, "search_mode", None)
    if isinstance(m, (tuple, list)):
        return "keyword" if "keyword" in m else ("symbol" if "symbol" in m else "feed")
    if isinstance(m, str):
        return m
    return "keyword" if getattr(p, "searchable", False) else "symbol"


def _str_or_none(v: Any) -> str | None:
    if isinstance(v, (tuple, list)):
        return ",".join(str(x) for x in v)
    return str(v) if v is not None else None


def _dropped(p: Any) -> int | None:
    v = getattr(p, "last_dropped", None)
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    inv = getattr(p, "invalid", None)
    counts = getattr(inv, "counts", None)
    if isinstance(counts, dict):
        return int(sum(int(x) for x in counts.values()))
    return None
