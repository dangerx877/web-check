"""News adapters (news-feed agent). See docs/providers-news.md for sources, quotas and terms.

`build_providers(env)` returns every adapter; the core checks `configured()` before polling and passes its shared,
egress-restricted httpx client to `fetch()` (contract §12 SR-06). `validate_url` is exported for the core (SR-13).
"""
from __future__ import annotations

import os

from .alpaca_news import AlpacaNews
from .economic import BlsReleaseCalendar, FedPressReleases
from .finnhub_news import FinnhubNews
from .gdelt import GdeltNews
from .sec_edgar import SecEdgarNews
from .text import clean_headline, clean_summary, clean_text, validate_url

__all__ = ["AlpacaNews", "BlsReleaseCalendar", "FedPressReleases", "FinnhubNews", "GdeltNews", "SecEdgarNews",
           "build_providers", "outbound_hosts", "validate_url", "clean_text", "clean_headline", "clean_summary"]


def build_providers(env=None) -> list:
    env = env if env is not None else os.environ
    gdelt_on = (env.get("MINUTELENS_GDELT_ENABLED", "true").strip().lower() not in ("0", "false", "no"))
    return [SecEdgarNews(env), AlpacaNews(env), FinnhubNews(env), GdeltNews(enabled=gdelt_on),
            BlsReleaseCalendar(env), FedPressReleases(env)]


def outbound_hosts() -> tuple[str, ...]:
    hosts: list[str] = []
    for p in build_providers({}):
        hosts.extend(h for h in p.hosts if h not in hosts)
    return tuple(hosts)
