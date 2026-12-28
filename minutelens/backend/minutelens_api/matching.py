"""Company matching: link a RawStory to instruments (contract §6 Link).

match = "direct"    provider-tagged ticker, SEC filer CIK, cashtag ($AAPL), exchange-qualified ticker
                    ("(NASDAQ: AAPL)"), or the company's name in the headline with company context.
match = "context"   sector/industry keywords, or macro news (economic releases, market-relevant world events) linked to
                    broad-market / sector ETFs.
match = "ambiguous" evidence that could be a different thing: a ticker that is also an English word or acronym in
                    prose ("IT", "ON", "ALL"), a bare uppercase ticker with no market context, or a name shared by
                    several unrelated companies. Ambiguous links are kept and flagged, never silently dropped.

Rules that prevent common wrong matches:
* Lower-case words never match a ticker ("on", "it", "all").
* One-letter tickers (A, F, T, ...) match only as a cashtag ($F), an exchange-qualified ticker (NYSE: F) or a provider tag.
* Company names that are ordinary words (Apple, Target, Oracle, Visa, Gap, Shell, ...) need company context words
  (shares, stock, Inc., CEO, earnings, iPhone, ...) or the legal name ("Apple Inc."); "apple harvest" never matches.
* In ALL-CAPS headlines bare-token ticker matching is disabled.
All text is treated as untrusted data; nothing in it is interpreted.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Iterable

from .providers.base import Instrument, Link, RawStory

# Tickers that are also common English words / acronyms when written in capitals in prose.
COMMON_WORD_TICKERS = frozenset("""
A AI ALL AM AN AND ANY APP ARE AS AT BE BIG BOX BY CAN CAR CASH CEO CFO DAY DO EARN EAT EOS EV EVER FAST FIVE FOR FUN GO
GOOD HAS HE HOLD HOME HOPE HUGE ICE IN IS IT JOB KEY LIFE LOVE LOW MAIN MAN ME MORE MOST NEW NEXT NICE NOW OF OLD ON ONE
OPEN OR OUT PAY PEAK PLAY POST REAL RUN SAFE SAVE SEE SHE SO TECH TEAM TELL TRUE TWO UP US USA WELL WEST WIN WORK YOU
ATO CPI GDP FED SEC IPO ETF USD EU UK UN IMF ECB OPEC FDA FTC DOJ NYSE CEO COO CTO ESG IRS TV PC AR VR
""".split())

# Single-word company names that are ordinary words; they need company context or the legal suffix.
COMMON_WORD_NAMES = frozenset("""
apple amazon target oracle visa gap shell block snap square ford general delta united alphabet meta match
progressive genuine ball crown corning carrier fox news southern dominion entergy hess coty chewy etsy zoom unity
""".split())

COMPANY_CONTEXT = re.compile(
    r"\b(shares?|stocks?|inc\.?|corp\.?|corporation|company|co\.|ltd|plc|ceo|cfo|chief executive|earnings|revenue|"
    r"profit|quarter(?:ly)?|guidance|analysts?|investors?|nasdaq|nyse|dividend|buyback|price target|downgrade[sd]?|"
    r"upgrade[sd]?|market cap|ipo|acquisition|acquires?|merger|lawsuit|sec filing|iphone|ipad|mac|aws|prime|"
    r"announces?|launch(?:es)?|layoffs?|supplier|antitrust|regulators?|valuation|sales)\b", re.I)
MARKET_CONTEXT = re.compile(r"\b(shares?|stocks?|ticker|nasdaq|nyse|traded|trading|premarket|after-hours|rall(?:y|ies)|"
                            r"slump(?:s|ed)?|jump(?:s|ed)?|surge[sd]?|falls?|fell|rises?|rose|soar(?:s|ed)?|"
                            r"plunge[sd]?|options|price target)\b", re.I)

BROAD_MARKET_ETFS = frozenset({"SPY", "VOO", "IVV", "VTI", "QQQ", "DIA", "IWM", "RSP"})
SECTOR_ETFS: dict[str, str] = {  # SPDR sector ETFs -> GICS sector
    "XLK": "Information Technology", "XLF": "Financials", "XLE": "Energy", "XLV": "Health Care",
    "XLI": "Industrials", "XLY": "Consumer Discretionary", "XLP": "Consumer Staples", "XLU": "Utilities",
    "XLB": "Materials", "XLRE": "Real Estate", "XLC": "Communication Services", "SMH": "Information Technology",
}
SECTOR_KEYWORDS: dict[str, re.Pattern[str]] = {
    "Information Technology": re.compile(r"\b(semiconductors?|chipmakers?|chips?|software|cloud computing|"
                                         r"data cent(?:er|re)s?)\b", re.I),
    "Energy": re.compile(r"\b(oil prices?|crude|brent|wti|natural gas|opec\+?|refiner(?:y|ies)|drilling)\b", re.I),
    "Financials": re.compile(r"\b(banks?|banking|lenders?|insurers?|credit card|bank stocks)\b", re.I),
    "Health Care": re.compile(r"\b(drugmakers?|pharma(?:ceutical)?s?|biotech|fda approv\w*|medicare|clinical trials?)\b",
                              re.I),
    "Industrials": re.compile(r"\b(airlines?|aerospace|defen[cs]e contractors?|railroads?|freight)\b", re.I),
    "Consumer Discretionary": re.compile(r"\b(retailers?|automakers?|electric vehicles?|holiday sales|e-?commerce)\b",
                                         re.I),
    "Consumer Staples": re.compile(r"\b(grocers?|consumer staples|packaged food|beverage makers?)\b", re.I),
    "Utilities": re.compile(r"\b(utilities|power grid|electric utilit\w+)\b", re.I),
    "Materials": re.compile(r"\b(steel|copper|aluminum|aluminium|miners?|chemicals? makers?)\b", re.I),
    "Real Estate": re.compile(r"\b(reits?|commercial real estate|office vacanc\w+|home prices?)\b", re.I),
    "Communication Services": re.compile(r"\b(telecoms?|wireless carriers?|streaming services?|social media|"
                                         r"advertising market)\b", re.I),
}
MACRO_RELEVANT = re.compile(r"\b(markets?|stocks?|wall street|economy|economic|inflation|interest rates?|"
                            r"federal reserve|fed|central bank|recession|tariffs?|trade war|sanctions?|oil|opec|"
                            r"treasur(?:y|ies)|bond yields?|jobs|unemployment|gdp|cpi|war|invasion|default|"
                            r"debt ceiling|shutdown)\b", re.I)

_LEGAL_SUFFIX = re.compile(
    r"[,.]?\s+(?:inc\.?|incorporated|corp\.?|corporation|co\.?|company|ltd\.?|limited|plc|n\.?v\.?|s\.?a\.?|ag|se|"
    r"holdings?|group|class [a-c]|common stock|ordinary shares|ads|the)$", re.I)
_CASHTAG = re.compile(r"(?<![\w$])\$([A-Z]{1,5}(?:\.[A-Z])?)(?![\w])")
_EXCH_TICKER = re.compile(r"\b(?:NASDAQ|Nasdaq|NYSE(?:\s?American|\s?Arca)?|NYSEArca|Cboe|CBOE|BATS|AMEX)\s*:\s*"
                          r"([A-Z]{1,5}(?:\.[A-Z])?)\b")

_RANK = {"direct": 3, "ambiguous": 2, "context": 1}


@dataclass(frozen=True)
class _Ev:
    match: str
    reason: str
    confidence: float


def _norm_symbol(s: str) -> str:
    return s.split(":")[-1].strip().upper().replace("-", ".").replace("/", ".")


def _norm_cik(c: object) -> str | None:
    s = str(c).strip() if c is not None else ""
    return s.zfill(10) if s.isdigit() and 0 < len(s) <= 10 else None


def core_name(name: str) -> str:
    n = unicodedata.normalize("NFKC", name).strip()
    for _ in range(4):
        new = _LEGAL_SUFFIX.sub("", n).strip(" ,.")
        if new == n:
            break
        n = new
    return n


def _name_regex(name: str) -> re.Pattern[str]:
    # Case-sensitive on the first letter of each word so "apple" (fruit, lower-case) never matches "Apple".
    words = [re.escape(w) for w in name.split()]
    return re.compile(r"(?<![\w&])" + r"\s+".join(words) + r"(?:'s|’s)?(?![\w&])")


def _is_all_caps(text: str) -> bool:
    letters = [c for c in text if c.isalpha()]
    return len(letters) >= 8 and sum(c.isupper() for c in letters) / len(letters) > 0.9


def _names_for(inst: Instrument) -> list[str]:
    seen: list[str] = []
    for n in (inst.name, *inst.aliases):
        c = core_name(n or "")
        if len(c) >= 2 and c not in seen:
            seen.append(c)
    return seen


def _company_key(inst: Instrument) -> str:
    return _norm_cik(inst.cik) or core_name(inst.name).lower()


def match(raw: RawStory, instruments: Iterable[Instrument]) -> list[Link]:
    insts = [i for i in instruments if i.active]
    headline = raw.headline or ""
    summary = raw.summary or ""
    both = f"{headline}\n{summary}"
    prov_syms = {_norm_symbol(s) for s in raw.provider_symbols if s}
    story_cik = _norm_cik(raw.cik)
    cashtags = set(_CASHTAG.findall(both))
    exch = set(_EXCH_TICKER.findall(both))
    caps_headline = _is_all_caps(headline)
    has_company_ctx = bool(COMPANY_CONTEXT.search(both))
    has_market_ctx = bool(MARKET_CONTEXT.search(both))

    # Which name matches which companies (to detect a name shared by several unrelated companies).
    name_hits: dict[str, set[str]] = {}
    for inst in insts:
        for n in _names_for(inst):
            if _name_regex(n).search(both):
                name_hits.setdefault(n.lower(), set()).add(_company_key(inst))

    evidence: dict[str, list[_Ev]] = {}

    def add(inst: Instrument, ev: _Ev) -> None:
        evidence.setdefault(inst.instrument_id, []).append(ev)

    for inst in insts:
        sym = _norm_symbol(inst.symbol)
        if sym in prov_syms:
            add(inst, _Ev("direct", f"ticker ${sym} in provider symbols ({raw.provider})", 0.95))
        if story_cik and _norm_cik(inst.cik) == story_cik:
            add(inst, _Ev("direct", f"CIK {story_cik} filer", 0.99))
        if sym in cashtags:
            add(inst, _Ev("direct", f"cashtag ${sym} in text", 0.85 if sym not in COMMON_WORD_TICKERS else 0.8))
        if sym in exch:
            add(inst, _Ev("direct", f"exchange-qualified ticker '{sym}' in text", 0.9))

        # Bare uppercase ticker in prose (never lower-case; never one letter; never in an all-caps headline).
        if len(sym) >= 2 and not caps_headline and sym not in cashtags and sym not in exch:
            bare = re.compile(r"(?<![\w$.])" + re.escape(sym) + r"(?![\w])")
            if bare.search(headline) or bare.search(summary):
                if sym in COMMON_WORD_TICKERS:
                    add(inst, _Ev("ambiguous", f"'{sym}' appears in text but is also a common word/acronym", 0.25))
                elif has_market_ctx and len(sym) >= 3:
                    add(inst, _Ev("direct", f"ticker '{sym}' in text with market context", 0.7))
                else:
                    add(inst, _Ev("ambiguous", f"'{sym}' appears in text without a cashtag or provider tag", 0.4))

        # Company name.
        for n in _names_for(inst):
            rx = _name_regex(n)
            in_headline, in_summary = bool(rx.search(headline)), bool(rx.search(summary))
            if not (in_headline or in_summary):
                continue
            legal = re.search(re.escape(n) + r",?\s+(?:Inc\.?|Corp\.?|Corporation|Incorporated|Co\.|Ltd\.?|plc|"
                              r"Holdings)\b", both) is not None
            common = n.lower() in COMMON_WORD_NAMES or (len(n.split()) == 1 and len(n) <= 4)
            where = "headline" if in_headline else "summary"
            if common and not legal and not has_company_ctx:
                continue                                   # "apple harvest": no company context -> no link
            shared = len(name_hits.get(n.lower(), set())) > 1
            if shared:
                add(inst, _Ev("ambiguous", f"name '{n}' in {where} is shared by several companies", 0.35))
                continue
            conf = 0.85 if in_headline else 0.55
            if common and not legal:
                conf -= 0.15
            add(inst, _Ev("direct", f"name '{n}' in {where}" + (" with company context" if common else ""), conf))
            break

    # Context links (only when nothing stronger exists for that instrument).
    macro = raw.kind == "economic_release" or (raw.kind == "world_event" and MACRO_RELEVANT.search(both) is not None)
    for inst in insts:
        if inst.instrument_id in evidence:
            continue
        sym = _norm_symbol(inst.symbol)
        if inst.asset_type == "etf" and sym in BROAD_MARKET_ETFS and macro:
            label = "economic release" if raw.kind == "economic_release" else "market-relevant world event"
            add(inst, _Ev("context", f"{label}; broad-market ETF", 0.4 if raw.kind == "economic_release" else 0.3))
            continue
        sector = SECTOR_ETFS.get(sym) if inst.asset_type == "etf" else inst.sector
        kw = SECTOR_KEYWORDS.get(sector or "")
        hit = kw.search(both) if kw else None
        if hit:
            add(inst, _Ev("context", f"sector '{sector}' keyword '{hit.group(0)}'", 0.3))
            continue
        if inst.industry and len(inst.industry) >= 5 and re.search(
                r"\b" + re.escape(inst.industry) + r"\b", both, re.I):
            add(inst, _Ev("context", f"industry '{inst.industry}' mentioned", 0.3))

    links: list[Link] = []
    for iid, evs in evidence.items():
        evs.sort(key=lambda e: (_RANK[e.match], e.confidence), reverse=True)
        best = evs[0]
        same = [e for e in evs if e.match == best.match]
        conf = min(0.99, best.confidence + 0.03 * (len(same) - 1))
        reason = "; ".join(dict.fromkeys(e.reason for e in same[:3]))[:300]
        links.append(Link(instrument_id=iid, match=best.match, reason=reason, confidence=round(conf, 2)))
    links.sort(key=lambda l: (_RANK[l.match], l.confidence), reverse=True)
    return links
