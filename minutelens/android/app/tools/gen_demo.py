#!/usr/bin/env python3
"""Generates src/main/assets/demo/demo.json: SYNTHETIC demo data for MinuteLens Demo mode.

Everything here is invented (fictional companies and publishers, random-walk prices). Deterministic: same output on
every run. Bars are compact arrays [start_epoch_s, open, high, low, close, volume, session, status, revision].
The XNAS:TEST series reproduces the contract §9 acceptance example (closes 100 / 102 / 103.02 at 10:03/10:04/10:05 ET).
Run: python3 tools/gen_demo.py  (from android/app)
"""
import datetime as dt
import json
import os
import random

UTC = dt.timezone.utc
DAY = dt.date(2026, 3, 9)            # Monday, EDT (UTC-4)
NOW = dt.datetime(2026, 3, 9, 19, 45, 30, tzinfo=UTC)   # 15:45:30 ET -> the 15:45 bar is partial
PRE_START = dt.datetime(2026, 3, 9, 12, 0, tzinfo=UTC)  # 08:00 ET
REG_OPEN = dt.datetime(2026, 3, 9, 13, 30, tzinfo=UTC)
REG_CLOSE = dt.datetime(2026, 3, 9, 20, 0, tzinfo=UTC)

def z(t): return t.strftime("%Y-%m-%dT%H:%M:%SZ")
def zms(t): return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"
def et(h, m, s=0, ms=0): return dt.datetime(2026, 3, 9, h + 4, m, s, ms * 1000, tzinfo=UTC)

INSTRUMENTS = [
    dict(instrument_id="XNAS:TEST", symbol="TEST", mic="XNAS", exchange_name="Nasdaq (demo)", asset_type="stock",
         name="Test Example Corp", sector="Technology", industry="Software", aliases=["Test Example"], prev=98.40, start=98.9, vol=0.0012),
    dict(instrument_id="XNAS:NOVA", symbol="NOVA", mic="XNAS", exchange_name="Nasdaq (demo)", asset_type="stock",
         name="Novagen Therapeutics", sector="Health Care", industry="Biotechnology", aliases=["Novagen"], prev=42.10, start=42.3, vol=0.0016),
    dict(instrument_id="XNYS:ACME", symbol="ACME", mic="XNYS", exchange_name="NYSE (demo)", asset_type="stock",
         name="Acme Industrial Holdings", sector="Industrials", industry="Machinery", aliases=["Acme"], prev=187.25, start=186.9, vol=0.0008),
    dict(instrument_id="XNYS:BEST", symbol="BEST", mic="XNYS", exchange_name="NYSE (demo)", asset_type="stock",
         name="Best Foods Group", sector="Consumer Staples", industry="Packaged Foods", aliases=["Best Foods"], prev=23.80, start=23.9, vol=0.0009),
    dict(instrument_id="XNAS:VOLT", symbol="VOLT", mic="XNAS", exchange_name="Nasdaq (demo)", asset_type="stock",
         name="Voltaic Motors", sector="Consumer Discretionary", industry="Automobiles", aliases=["Voltaic"], prev=311.60, start=309.0, vol=0.0014),
    dict(instrument_id="XNAS:GRDN", symbol="GRDN", mic="XNAS", exchange_name="Nasdaq (demo)", asset_type="stock",
         name="Gardenia Retail", sector="Consumer Discretionary", industry="Specialty Retail", aliases=["Gardenia"], prev=0.8420, start=0.85, vol=0.003),
    dict(instrument_id="ARCX:DMKT", symbol="DMKT", mic="ARCX", exchange_name="NYSE Arca (demo)", asset_type="etf",
         name="Demo Broad Market ETF", sector=None, industry="Broad market ETF", aliases=["Demo market"], prev=512.30, start=512.8, vol=0.0003),
]

# Jumps applied after a given minute (ET) to make news reactions visible: (instrument, (h, m), pct)
JUMPS = {
    "XNAS:NOVA": [((9, 47), 1.8), ((11, 2), -1.1), ((12, 15), 0.9), ((13, 4), 2.6), ((14, 31), -0.8), ((15, 11), 1.2), ((10, 22), 0.6), ((15, 33), -0.7)],
    "XNYS:ACME": [((8, 31), -0.6), ((11, 46), -1.3)],
    "XNAS:VOLT": [((8, 31), -0.9), ((10, 41), 2.2), ((14, 21), -1.0)],
    "ARCX:DMKT": [((8, 31), -0.35)],
    "XNYS:BEST": [((12, 1), 0.2)],
    "XNAS:GRDN": [((11, 13), 4.5)],
}

def r2(x, nd=2): return round(x, nd)

def gen_bars(inst, rng):
    iid = inst["instrument_id"]
    nd = 4 if inst["start"] < 1 else 2
    jumps = {et(h, m): pct for (h, m), pct in JUMPS.get(iid, [])}
    bars = []
    price = inst["start"]
    t = PRE_START
    while t <= NOW - dt.timedelta(seconds=30):
        end = t + dt.timedelta(minutes=1)
        session = "pre" if t < REG_OPEN else "regular"
        # Pre-market is thin: many minutes have no trades -> absent bars (gaps, never filled).
        if session == "pre" and iid != "ARCX:DMKT" and rng.random() < 0.45:
            t = end; continue
        # GRDN trading halt 11:00-11:12 ET: no bars.
        if iid == "XNAS:GRDN" and et(11, 0) <= t < et(11, 12):
            t = end; continue
        o = price
        drift = rng.gauss(0, inst["vol"])
        if t in jumps: drift += jumps[t] / 100.0
        c = max(o * (1 + drift), 0.01)
        if iid == "XNAS:TEST":
            fixed = {et(10, 2): (99.85, 100.0), et(10, 3): (100.0, 102.0), et(10, 4): (102.0, 103.02), et(10, 5): (103.0, 103.3)}
            if t in fixed:
                o, c = fixed[t]
            elif et(9, 30) <= t < et(10, 2):
                # glide toward 100 so the 10:02 bar joins smoothly
                remaining = (et(10, 2) - t).total_seconds() / 60
                c = o + (99.85 - o) / max(remaining, 1) + rng.gauss(0, 0.03)
        hi = max(o, c) * (1 + abs(rng.gauss(0, inst["vol"] / 2)))
        lo = min(o, c) * (1 - abs(rng.gauss(0, inst["vol"] / 2)))
        base_vol = {"ARCX:DMKT": 60000, "XNAS:GRDN": 90000}.get(iid, 8000)
        v = int(base_vol * (0.25 if session == "pre" else 1) * (0.4 + rng.random()) * (3 if t in jumps else 1))
        if iid == "XNAS:TEST" and t in (et(10, 2), et(10, 3), et(10, 4), et(10, 5)):
            v = {et(10, 2): 1000, et(10, 3): 5000, et(10, 4): 4000, et(10, 5): 3000}[t]
            hi = {et(10, 2): 100.1, et(10, 3): 102.1, et(10, 4): 103.1, et(10, 5): 103.5}[t]
            lo = {et(10, 2): 99.7, et(10, 3): 99.9, et(10, 4): 101.9, et(10, 5): 102.9}[t]
        status = "partial" if end > NOW else "final"
        rev = 0
        # One late correction on ACME at 12:40 ET.
        if iid == "XNYS:ACME" and t == et(12, 40):
            status, rev = "corrected", 1
        bars.append([int(t.timestamp()), r2(o, nd), r2(hi, nd), r2(lo, nd), r2(c, nd), v, session, status, rev])
        price = c
        t = end
    return bars

def stamp(t, precision):
    if precision == "day":
        return {"utc": t.strftime("%Y-%m-%dT00:00:00Z"), "precision": "day"}
    if precision == "minute":
        return {"utc": t.replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ"), "precision": "minute"}
    if precision == "millisecond":
        return {"utc": zms(t), "precision": "millisecond"}
    return {"utc": z(t), "precision": "second"}

def link(iid, match, reason, conf):
    return {"instrument_id": iid, "match": match, "reason": reason, "confidence": conf}

def story(sid, headline, publisher, provider, pub, pub_prec, recv, kind, links, relevance, summary=None,
          cluster=None, syndicated=(), updated=()):
    slug = sid.replace("_", "-")
    return {
        "story_id": sid, "cluster_id": cluster or sid, "headline": headline, "summary": summary,
        "publisher": publisher, "provider": provider,
        "url": f"https://demo.invalid.example/{provider}/{slug}",
        "published_at": stamp(pub, pub_prec), "first_received_at": zms(recv),
        "updated_at": [zms(u) for u in updated], "kind": kind, "links": links,
        "syndicated": list(syndicated), "relevance": relevance,
    }

def s(sec): return dt.timedelta(seconds=sec)

STORIES = [
    # Contract §9 acceptance example (times in ET): published 10:03:25, first received 10:05:10.
    story("demo-test-1", "Test Example Corp says it will review a product line after customer complaints",
          "Demo Wire A", "demo-a", et(10, 3, 25), "second", et(10, 5, 10), "company_announcement",
          [link("XNAS:TEST", "direct", "ticker $TEST in provider symbols", 0.98)], 0.95,
          summary="SYNTHETIC DEMO STORY. Reproduces the acceptance example: published 10:03:25, received 10:05:10.",
          syndicated=[
              {"publisher": "Demo Times", "provider": "demo-b", "url": "https://demo.invalid.example/demo-b/test-review",
               "published_at": stamp(et(10, 6, 2), "second")},
              {"publisher": "Example Business Daily", "provider": "demo-b", "url": "https://demo.invalid.example/demo-b/test-review-2",
               "published_at": stamp(et(10, 9), "minute")},
          ]),
    story("demo-test-2", "Analysts at a demo brokerage note Test Example Corp's cloud revenue mix",
          "Demo Times", "demo-b", et(13, 20, 4), "second", et(13, 20, 41), "general",
          [link("XNAS:TEST", "direct", "name 'Test Example' in headline", 0.86)], 0.6),
    # NOVA: many stories so the correlation view has enough news-bearing minutes.
    story("demo-nova-1", "Novagen Therapeutics reports positive phase 2 data for lead candidate",
          "Demo Wire A", "demo-a", et(9, 46, 50), "second", et(9, 47, 3), "company_announcement",
          [link("XNAS:NOVA", "direct", "ticker $NOVA in provider symbols", 0.99)], 0.97,
          summary="SYNTHETIC DEMO STORY. Fictional company and trial.", updated=[et(10, 15, 0), et(11, 2, 30)]),
    story("demo-nova-2", "Novagen files 8-K describing manufacturing partner change",
          "Demo Filings", "demo-filings", et(10, 21, 30), "second", et(10, 22, 12), "filing",
          [link("XNAS:NOVA", "direct", "CIK 0000000042 filer", 1.0)], 0.9),
    story("demo-nova-3", "Novagen shares slip as a rival trial readout is scheduled",
          "Demo Times", "demo-b", et(11, 1, 40), "second", et(11, 2, 5), "general",
          [link("XNAS:NOVA", "direct", "name 'Novagen' in headline", 0.88)], 0.7),
    story("demo-nova-4", "Novagen to present at a demo healthcare conference",
          "Demo Wire A", "demo-a", et(12, 14, 10), "second", et(12, 15, 30), "company_announcement",
          [link("XNAS:NOVA", "direct", "ticker $NOVA in provider symbols", 0.95)], 0.5),
    story("demo-nova-5", "Novagen announces licensing agreement for Asian markets",
          "Demo Wire A", "demo-a", et(13, 3, 0), "minute", et(13, 4, 20), "company_announcement",
          [link("XNAS:NOVA", "direct", "ticker $NOVA in provider symbols", 0.97)], 0.92),
    story("demo-nova-6", "Novagen CFO comments on cash runway in an interview",
          "Example Business Daily", "demo-b", et(14, 30, 12), "second", et(14, 31, 5), "general",
          [link("XNAS:NOVA", "direct", "name 'Novagen' in headline", 0.84)], 0.55),
    story("demo-nova-7", "Novagen added to a demo biotech index",
          "Demo Wire A", "demo-a", et(15, 10, 45), "second", et(15, 11, 20), "general",
          [link("XNAS:NOVA", "direct", "ticker $NOVA in provider symbols", 0.9)], 0.6),
    story("demo-nova-8", "Novagen responds to short-seller report",
          "Demo Wire A", "demo-a", et(15, 32, 58, 412), "millisecond", et(15, 33, 0, 120), "company_announcement",
          [link("XNAS:NOVA", "direct", "ticker $NOVA in provider symbols", 0.96)], 0.88),
    # Economic release with context links to several stocks (start-from-headline flow).
    story("demo-econ-1", "Demo consumer price index rises 0.4% in February, above forecasts",
          "Demo Statistics Office", "demo-econ", et(8, 30, 0), "second", et(8, 30, 1, 250), "economic_release",
          [link("ARCX:DMKT", "context", "broad-market economic release", 0.7),
           link("XNYS:ACME", "context", "sector sensitive to inflation data", 0.5),
           link("XNAS:VOLT", "context", "sector sensitive to rate expectations", 0.5)], 0.85,
          summary="SYNTHETIC DEMO STORY. Fictional statistics office and figures."),
    story("demo-world-1", "Storm disrupts shipping lanes in a fictional strait",
          "Demo World News", "demo-b", et(11, 45, 10), "second", et(11, 46, 2), "world_event",
          [link("XNYS:ACME", "context", "industry 'Machinery' exposed to shipping delays", 0.45)], 0.5),
    # Ambiguous match: ticker that is also a common word.
    story("demo-amb-1", "The best ways to save on groceries this spring",
          "Demo Lifestyle", "demo-b", et(12, 0, 30), "second", et(12, 1, 15), "general",
          [link("XNYS:BEST", "ambiguous", "ticker 'BEST' is also a common English word", 0.2)], 0.15),
    # Date-only timestamp: time unknown, excluded from minute windows.
    story("demo-acme-annual", "Acme Industrial Holdings annual report available",
          "Demo Filings", "demo-filings", et(0, 0), "day", et(9, 0, 5), "filing",
          [link("XNYS:ACME", "direct", "CIK 0000000187 filer", 1.0)], 0.6),
    story("demo-volt-1", "Voltaic Motors raises delivery guidance",
          "Demo Wire A", "demo-a", et(10, 40, 3), "second", et(10, 40, 55), "earnings",
          [link("XNAS:VOLT", "direct", "ticker $VOLT in provider symbols", 0.99)], 0.95),
    story("demo-volt-2", "Voltaic Motors recalls a small batch of demo vehicles",
          "Demo Times", "demo-b", et(14, 20, 30), "second", et(14, 21, 10), "company_announcement",
          [link("XNAS:VOLT", "direct", "name 'Voltaic' in headline", 0.9)], 0.8),
    # Story received during the demo-b outage (13:10-13:40 ET) comes from demo-a only.
    story("demo-grdn-1", "Gardenia Retail trading resumes after news pending halt",
          "Demo Wire A", "demo-a", et(11, 12, 0), "second", et(11, 12, 40), "company_announcement",
          [link("XNAS:GRDN", "direct", "ticker $GRDN in provider symbols", 0.97)], 0.9),
    story("demo-grdn-2", "Gardenia Retail agrees to be acquired by a demo private equity firm",
          "Demo Wire A", "demo-a", et(11, 12, 5), "second", et(11, 12, 50), "company_announcement",
          [link("XNAS:GRDN", "direct", "ticker $GRDN in provider symbols", 0.98)], 0.95),
    story("demo-gen-1", "Demo markets mixed ahead of central bank meeting",
          "Demo Times", "demo-b", et(9, 15, 0), "second", et(9, 15, 44), "general", [], 0.3),
    story("demo-gen-2", "Demo earnings calendar: what to watch this week",
          "Example Business Daily", "demo-b", et(7, 0, 0), "minute", et(8, 2, 0), "earnings", [], 0.25),
    story("demo-acme-2", "Acme Industrial Holdings wins a fictional rail contract",
          "Demo Wire A", "demo-a", et(13, 25, 10), "second", et(13, 26, 0), "company_announcement",
          [link("XNYS:ACME", "direct", "ticker $ACME in provider symbols", 0.96)], 0.8,
          summary="SYNTHETIC DEMO STORY. Received while source demo-b was unavailable."),
]

def main():
    rng = random.Random(20260309)
    out_instruments, bars, prev = [], {}, {}
    for inst in INSTRUMENTS:
        meta = {k: v for k, v in inst.items() if k not in ("prev", "start", "vol")}
        meta.update(country="US", currency="USD", active=True)
        out_instruments.append(meta)
        bars[inst["instrument_id"]] = gen_bars(inst, rng)
        prev[inst["instrument_id"]] = inst["prev"]
    data = {
        "label": "DEMO — synthetic data",
        "notice": "All companies, publishers, stories and prices in this file are invented for the offline demo.",
        "now": z(NOW),
        "benchmark_id": "ARCX:DMKT",
        "instruments": out_instruments,
        "prev_regular_close": prev,
        "bars": bars,
        "calendar": [{
            "date": DAY.isoformat(), "status": "open",
            "pre_open_utc": z(dt.datetime(2026, 3, 9, 8, 0, tzinfo=UTC)),
            "regular_open_utc": z(REG_OPEN), "regular_close_utc": z(REG_CLOSE),
            "post_close_utc": z(dt.datetime(2026, 3, 10, 0, 0, tzinfo=UTC)),
        }],
        "stories": STORIES,
        "coverage": [
            {"provider": "demo-a", "kind": "news", "from": z(PRE_START), "to": z(NOW), "status": "covered", "gaps": []},
            {"provider": "demo-b", "kind": "news", "from": z(PRE_START), "to": z(NOW), "status": "partial",
             "gaps": [{"start": z(et(13, 10)), "end": z(et(13, 40)), "reason": "demo-b feed unavailable"}]},
            {"provider": "demo-filings", "kind": "news", "from": z(PRE_START), "to": z(NOW), "status": "covered", "gaps": []},
            {"provider": "demo-econ", "kind": "news", "from": z(PRE_START), "to": z(NOW), "status": "covered", "gaps": []},
        ],
        "outages": [
            {"since": z(et(13, 10)), "message": "Demo outage: source stopped responding (resolved 13:40 ET)", "provider": "demo-b"},
        ],
        "status": [
            {"name": "demo-prices", "kind": "prices", "configured": True, "healthy": True, "mode": "demo"},
            {"name": "demo-a", "kind": "news", "configured": True, "healthy": True, "mode": "demo"},
            {"name": "demo-b", "kind": "news", "configured": True, "healthy": True, "mode": "demo"},
        ],
    }
    path = os.path.join(os.path.dirname(__file__), "..", "src", "main", "assets", "demo", "demo.json")
    with open(path, "w") as f:
        json.dump(data, f, separators=(",", ":"), ensure_ascii=False)
    print("wrote", os.path.normpath(path), os.path.getsize(path), "bytes")

if __name__ == "__main__":
    main()
