"""Instrument universe for company matching, independent of any price key (QA-03).

Sources:
  * Watched ids: MINUTELENS_WATCH_IDS, each device's watchlist (ids sent on /v1/stream connect) and the ids the phone
    asks for in /v1/quotes, /v1/bars and /v1/news/search?ids=. The id carries the MIC the phone chose.
  * SEC's official ticker files, fetched through the shared egress client and cached for a day:
      https://www.sec.gov/files/company_tickers.json           ticker -> CIK -> name
      https://www.sec.gov/files/company_tickers_exchange.json  ticker -> exchange ("Nasdaq", "NYSE", "CBOE", "OTC", null)
    They give watched instruments a CIK and a name, so filings (CIK filer) and provider-tagged stories link without a
    price key. A price provider, when configured, can still enrich instruments through search.

Exchange / MIC honesty:
  * SEC's exchange field names an exchange *group*, not a venue: "NYSE" covers NYSE, NYSE Arca and NYSE American
    (SPY is listed as "NYSE" although its primary listing is NYSE Arca). Only "Nasdaq" maps to one MIC (XNAS).
  * A watched id keeps the MIC the phone sent. When SEC does not confirm it, the link reason says so
    ("listing venue XNYS from the watchlist id; SEC lists the NYSE group, venue not confirmed").
  * Stories tagged with a ticker or filer CIK of an instrument that is not watched are linked directly only when SEC
    names Nasdaq (XNAS). For any other or unknown exchange no MIC is guessed: no link is made (counted in
    `unlinked_unknown_exchange`), and the story is linked once that id is watched (stored stories are re-matched).
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Iterable

log = logging.getLogger("minutelens.universe")

TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
EXCHANGE_URL = "https://www.sec.gov/files/company_tickers_exchange.json"
SEC_HOST = "www.sec.gov"
DIRECTORY_TTL_MS = 24 * 3600 * 1000
META_KEY = "sec_directory_v1"
RELINK_MAX_STORIES = 5000
ID_RE = re.compile(r"^[A-Z]{4}:[A-Z0-9.\-]{1,12}$")

# SEC exchange label -> the MICs it can mean. Exactly one MIC = confirmed; several = group, venue not confirmed.
SEC_EXCHANGE_MICS: dict[str, tuple[str, ...]] = {
    "nasdaq": ("XNAS",),
    "nyse": ("XNYS", "ARCX", "XASE"),
    "cboe": ("BATS", "BATY", "EDGX", "EDGA"),
}
_MIC_NAMES = {"XNAS": "Nasdaq", "XNYS": "New York Stock Exchange", "ARCX": "NYSE Arca", "BATS": "Cboe BZX",
              "XASE": "NYSE American", "IEXG": "IEX"}
_UA_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def norm_symbol(s: str) -> str:
    return str(s or "").split(":")[-1].strip().upper().replace("-", ".").replace("/", ".")


def cik10(c: object) -> str | None:
    s = str(c).strip() if c is not None else ""
    return s.zfill(10) if s.isdigit() and 0 < len(s) <= 10 else None


def sec_aliases(name: str) -> tuple[str, ...]:
    """SEC titles are often upper case ("MICROSOFT CORP"); name matching is case-sensitive on purpose, so add the
    title-cased form ("Microsoft Corp") as an alias. Short all-caps names (IBM, AT&T) stay as they are."""
    letters = [c for c in name if c.isalpha()]
    if len(letters) < 5 or not all(c.isupper() for c in letters):
        return ()
    t = " ".join(w.capitalize() for w in name.split())
    return (t,) if t != name else ()


@dataclass(frozen=True)
class SecEntry:
    ticker: str            # SEC spelling, e.g. "BRK-B"
    cik: str               # 10 digits
    name: str
    exchange: str | None   # SEC label or None when SEC gives none / the exchange file was unavailable


def venue_check(mic: str, exchange: str | None) -> tuple[bool, str]:
    """(confirmed, note) for an instrument's MIC against SEC's exchange label."""
    if not exchange:
        return False, f"listing venue {mic} from the watchlist id; SEC lists no exchange, venue not confirmed"
    mics = SEC_EXCHANGE_MICS.get(exchange.strip().lower())
    if mics is None:
        return False, f"listing venue {mic} from the watchlist id; SEC lists '{exchange}', venue not confirmed"
    if mics == (mic,):
        return True, ""
    if mic in mics:
        return False, f"listing venue {mic} from the watchlist id; SEC lists the {exchange} group, venue not confirmed"
    return False, f"listing venue {mic} from the watchlist id; SEC lists '{exchange}', which does not match"


class SecDirectoryClient:
    """Pseudo-provider so the directory download goes through Core.call (breaker, retries, shared client)."""
    name = "sec_directory"
    hosts = (SEC_HOST,)


class Universe:
    def __init__(self, core: Any):
        self.core = core
        self.by_ticker: dict[str, SecEntry] = {}      # key: norm_symbol(ticker)
        self.by_cik: dict[str, list[SecEntry]] = {}
        self.loaded_ms: int | None = None
        self.unlinked_unknown_exchange = 0
        self.provider = SecDirectoryClient()
        self._lock = asyncio.Lock()
        self._tasks: set[asyncio.Task] = set()
        self._load_cached()

    # ---- SEC directory -----------------------------------------------------------------------------------------
    def user_agent(self) -> str | None:
        for p in getattr(self.core.registry, "news", []):
            ua = getattr(p, "user_agent", None)
            if p.name == "sec_edgar" and callable(ua):
                try:
                    v = ua()
                except Exception:  # noqa: BLE001
                    v = None
                if v:
                    return v
        v = (os.environ.get("MINUTELENS_SEC_USER_AGENT") or "").strip()
        return v if _UA_EMAIL.search(v) and len(v) <= 200 and v.isprintable() else None

    def _install(self, rows: Iterable[tuple[str, str, str, str | None]], fetched_ms: int) -> None:
        by_t: dict[str, SecEntry] = {}
        by_c: dict[str, list[SecEntry]] = {}
        for ticker, cik, name, exch in rows:
            e = SecEntry(ticker, cik, name, exch)
            key = norm_symbol(ticker)
            if key and key not in by_t:
                by_t[key] = e
                by_c.setdefault(cik, []).append(e)
        self.by_ticker, self.by_cik, self.loaded_ms = by_t, by_c, fetched_ms

    def _load_cached(self) -> None:
        try:
            r = self.core.db.one("SELECT v FROM meta WHERE k=?", (META_KEY,))
            if r is None:
                return
            d = json.loads(r["v"])
            self._install([tuple(x) for x in d["rows"]], int(d["fetched_ms"]))
        except Exception as e:  # noqa: BLE001
            log.warning("cached SEC directory unreadable: %s", type(e).__name__)

    def stale(self) -> bool:
        return self.loaded_ms is None or self.core.now_ms() - self.loaded_ms > DIRECTORY_TTL_MS

    async def refresh(self, force: bool = False) -> bool:
        """Download company_tickers.json (+ the exchange file) at most once a day. Returns True if loaded/fresh."""
        if not force and not self.stale():
            return True
        ua = self.user_agent()
        if ua is None:
            log.info("SEC ticker directory skipped: set MINUTELENS_SEC_USER_AGENT ('<app> <contact e-mail>')")
            return self.loaded_ms is not None
        async with self._lock:
            if not force and not self.stale():
                return True
            from .providers.news import _http
            headers = {"User-Agent": ua}
            core = self.core
            try:
                tickers = await core.call(self.provider, lambda: _http.get_json(
                    core.client, TICKERS_URL, provider=self.provider.name, allowed_hosts=self.provider.hosts,
                    headers=headers), record=False, attempts=2)
            except Exception as e:  # noqa: BLE001
                log.warning("SEC ticker directory download failed: %s", getattr(e, "code", type(e).__name__))
                return self.loaded_ms is not None
            exchanges: dict[str, str | None] = {}
            try:
                ex = await core.call(self.provider, lambda: _http.get_json(
                    core.client, EXCHANGE_URL, provider=self.provider.name, allowed_hosts=self.provider.hosts,
                    headers=headers), record=False, attempts=2)
                fields = ex.get("fields") if isinstance(ex, dict) else None
                if isinstance(fields, list) and {"ticker", "exchange"} <= set(fields):
                    ti, xi = fields.index("ticker"), fields.index("exchange")
                    for row in ex.get("data") or []:
                        if isinstance(row, list) and len(row) > max(ti, xi) and isinstance(row[ti], str):
                            x = row[xi]
                            exchanges[norm_symbol(row[ti])] = x.strip()[:32] if isinstance(x, str) and x.strip() \
                                else None
            except Exception as e:  # noqa: BLE001 - exchange unknown is reported as such, never guessed
                log.warning("SEC exchange file unavailable: %s", getattr(e, "code", type(e).__name__))
            rows = self.parse_tickers(tickers, exchanges)
            if not rows:
                log.warning("SEC ticker directory: no usable rows")
                return self.loaded_ms is not None
            now_ms = core.now_ms()
            self._install(rows, now_ms)
            core.db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)",
                            (META_KEY, json.dumps({"fetched_ms": now_ms, "rows": rows}, separators=(",", ":"))))
            log.info("SEC ticker directory loaded: %d tickers", len(rows))
            return True

    @staticmethod
    def parse_tickers(data: Any, exchanges: dict[str, str | None]) -> list[tuple[str, str, str, str | None]]:
        from .store import clean_headline
        rows: list[tuple[str, str, str, str | None]] = []
        if not isinstance(data, dict):
            return rows
        for v in data.values():
            if not isinstance(v, dict):
                continue
            t = str(v.get("ticker") or "").strip().upper()
            c = cik10(v.get("cik_str"))
            if not t or not c or not re.fullmatch(r"[A-Z0-9.\-]{1,12}", t):
                continue
            rows.append((t, c, clean_headline(v.get("title") or "")[:200], exchanges.get(norm_symbol(t))))
        return rows

    def entry(self, symbol: str) -> SecEntry | None:
        return self.by_ticker.get(norm_symbol(symbol))

    # ---- seeding -----------------------------------------------------------------------------------------------
    def instrument_for(self, iid: str) -> tuple[Any, dict[str, Any]]:
        from .providers.base import Instrument
        mic, sym = iid.split(":", 1)
        e = self.entry(sym)
        meta: dict[str, Any] = {"mic_source": "watchlist", "sec_exchange": e.exchange if e else None,
                                "sec_listed": e is not None}
        name = e.name if e else ""
        inst = Instrument(instrument_id=iid, symbol=sym, mic=mic, exchange_name=_MIC_NAMES.get(mic, mic),
                          name=name, asset_type="unknown", aliases=sec_aliases(name), cik=e.cik if e else None)
        return inst, meta

    async def ensure(self, ids: Iterable[str], *, relink: bool = True) -> int:
        """Make sure these ids are in the matching universe (with SEC CIK/name when known), then re-match stored
        stories against the new or newly enriched instruments. Returns how many instruments were added/enriched."""
        ids = [i for i in dict.fromkeys(ids) if isinstance(i, str) and ID_RE.match(i)]
        if not ids:
            return 0
        if self.stale():
            await self.refresh()
        st = self.core.stories
        existing = st.instruments_by_id(ids)
        new_insts, metas = [], {}
        for iid in ids:
            inst, meta = self.instrument_for(iid)
            cur = existing.get(iid)
            if cur is not None and (cur.get("cik") or not inst.cik) and "mic_source" in cur:
                continue                                  # already known and nothing new from SEC
            if cur is not None and cur.get("mic_source") not in (None, "watchlist"):
                meta["mic_source"] = cur["mic_source"]    # e.g. a price provider's search result
            if cur is not None and cur.get("name"):
                # keep the stored (e.g. price provider's) name; SEC's spelling becomes an extra alias
                aliases = tuple(dict.fromkeys([*(cur.get("aliases") or []), *inst.aliases,
                                               *([inst.name] if inst.name and inst.name != cur["name"] else [])]))
                inst = dataclasses.replace(inst, name=cur["name"], aliases=aliases,
                                           asset_type=cur.get("asset_type") or inst.asset_type,
                                           exchange_name=cur.get("exchange_name") or inst.exchange_name)
            new_insts.append(inst)
            metas[iid] = meta
        if not new_insts:
            return 0
        now_ms = self.core.now_ms()
        st.upsert_instruments(new_insts, now_ms, extra=metas)
        if relink:
            await self.relink([i.instrument_id for i in new_insts])
        return len(new_insts)

    def ensure_soon(self, ids: Iterable[str]) -> None:
        """Fire-and-forget ensure() for request handlers (quotes/bars/stream)."""
        ids = list(ids)
        known = self.core.stories.known_instrument_ids()
        if all(i in known for i in ids) and not self.stale():
            return
        try:
            t = asyncio.get_running_loop().create_task(self.ensure(ids))
        except RuntimeError:
            return
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    async def relink(self, iids: list[str]) -> int:
        st = self.core.stories
        insts = [i for i in st.instruments() if i.instrument_id in set(iids)]
        if not insts:
            return 0
        since = self.core.now_ms() - self.core.s.retention_stories_days * 86_400_000
        added = 0
        for n, (raw, sid) in enumerate(st.raw_stories_since(since, RELINK_MAX_STORIES)):
            added += st.add_links(sid, st.match_links(raw, insts))
            if n % 200 == 199:
                await asyncio.sleep(0)
        if added:
            log.info("re-matched stored stories: %d new links for %d instruments", added, len(insts))
        return added

    # ---- link post-processing (called from StoryStore._match) ---------------------------------------------------
    def augment_links(self, raw: Any, links: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = [dict(lk) for lk in links]
        metas = self.core.stories.instrument_meta([lk["instrument_id"] for lk in out])
        for lk in out:
            m = metas.get(lk["instrument_id"]) or {}
            if m.get("mic_source") == "watchlist":
                mic = lk["instrument_id"].split(":", 1)[0]
                ok, note = venue_check(mic, m.get("sec_exchange"))
                if not ok and m.get("sec_listed"):
                    lk["reason"] = f"{lk['reason']}; {note}"[:300]
                elif not ok:
                    lk["reason"] = f"{lk['reason']}; listing venue {mic} from the watchlist id, not in SEC's " \
                                   f"ticker list"[:300]
        have = {lk["instrument_id"] for lk in out}
        have_syms = {norm_symbol(i.split(":", 1)[1]) for i in have}
        cands: list[tuple[SecEntry, str, float]] = []
        prov = str(getattr(raw, "provider", "") or "")
        for s in getattr(raw, "provider_symbols", None) or []:
            e = self.entry(str(s))
            if e is not None:
                cands.append((e, f"ticker ${norm_symbol(e.ticker)} in provider symbols ({prov})", 0.9))
        c = cik10(getattr(raw, "cik", None))
        for e in self.by_cik.get(c or "", []):
            cands.append((e, f"CIK {c} filer", 0.97))
        seen: set[str] = set()
        for e, why, conf in cands:
            sym = norm_symbol(e.ticker)
            if sym in have_syms or sym in seen:
                continue
            seen.add(sym)
            mics = SEC_EXCHANGE_MICS.get((e.exchange or "").lower())
            if mics is None or len(mics) != 1:
                self.unlinked_unknown_exchange += 1        # no MIC guessed; linked once the id is watched
                continue
            iid = f"{mics[0]}:{sym}"
            if not ID_RE.match(iid):
                continue
            out.append({"instrument_id": iid, "match": "direct",
                        "reason": f"{why}; listing venue {mics[0]} from SEC exchange list ({e.exchange})"[:300],
                        "confidence": conf})
            have_syms.add(sym)
        return out
