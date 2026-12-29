"""Price adapters (owned by price-feed). See docs/providers-prices.md.

`build_price_providers(env)` returns the adapters in preference order. Alpaca is the primary (the user's choice,
2026-12-29). `MINUTELENS_PRICE_PROVIDER=finnhub` selects the Finnhub trade-stream adapter instead (contract §14);
the Finnhub key is used for Finnhub *news* either way. Massive is built only when its key is present. A provider that is not configured is never replaced by sample data.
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
    choice = (e.get("MINUTELENS_PRICE_PROVIDER") or "alpaca").strip().lower()
    if choice not in ("alpaca", "finnhub"):
        log.error("MINUTELENS_PRICE_PROVIDER must be alpaca or finnhub; using alpaca")
        choice = "alpaca"
    candidates: list[type] = [FinnhubPriceProvider] if choice == "finnhub" else [AlpacaPriceProvider]
    if e.get("MASSIVE_API_KEY"):
        candidates.append(MassivePriceProvider)
    out: list[Any] = []
    for cls in candidates:
        try:
            out.append(cls(env=e))
        except ValueError as err:
            log.error("price adapter %s disabled: %s", cls.__name__, err)
    return out
