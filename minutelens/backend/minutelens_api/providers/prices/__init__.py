"""Price adapters (owned by price-feed). See docs/providers-prices.md.

`build_price_providers(env)` returns the adapters in preference order. Finnhub is the primary (the user's choice).
Alpaca and Massive stay in the code but are only built when their keys are present, so their hosts never enter
the egress allow-list otherwise. A provider that is not configured is never replaced by sample data.
"""
from __future__ import annotations

import logging
import os
from typing import Any, Mapping

from .alpaca import AlpacaPriceProvider
from .finnhub import FinnhubPriceProvider
from .massive import MassivePriceProvider

__all__ = ["AlpacaPriceProvider", "FinnhubPriceProvider", "MassivePriceProvider", "build_price_providers"]
log = logging.getLogger("minutelens.prices")


def build_price_providers(env: Mapping[str, str] | None = None) -> list[Any]:
    """Construction reads env vars only (no network, no HTTP client). A bad setting disables only that adapter
    and is logged without values."""
    e = dict(os.environ if env is None else env)
    candidates: list[type] = [FinnhubPriceProvider]
    if e.get("ALPACA_API_KEY_ID") and e.get("ALPACA_API_SECRET_KEY"):
        candidates.append(AlpacaPriceProvider)
    if e.get("MASSIVE_API_KEY"):
        candidates.append(MassivePriceProvider)
    out: list[Any] = []
    for cls in candidates:
        try:
            out.append(cls(env=e))
        except ValueError as err:
            log.error("price adapter %s disabled: %s", cls.__name__, err)
    return out
