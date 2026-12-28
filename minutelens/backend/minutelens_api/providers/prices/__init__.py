"""Price adapters (owned by price-feed). See docs/providers-prices.md.

`build_price_providers(env)` returns the adapters in preference order (Alpaca primary, Massive alternate). The core
calls `configured()` on each. A provider that is not configured is never replaced by sample data.
"""
from __future__ import annotations

import logging
from typing import Any, Mapping

from .alpaca import AlpacaPriceProvider
from .massive import MassivePriceProvider

__all__ = ["AlpacaPriceProvider", "MassivePriceProvider", "build_price_providers"]
log = logging.getLogger("minutelens.prices")


def build_price_providers(env: Mapping[str, str] | None = None) -> list[Any]:
    """Construction reads env vars only (no network, no HTTP client). A bad setting (e.g. an unknown
    ALPACA_DATA_FEED) disables only that adapter and is logged without values."""
    out: list[Any] = []
    for cls in (AlpacaPriceProvider, MassivePriceProvider):
        try:
            out.append(cls(env=None if env is None else dict(env)))
        except ValueError as e:
            log.error("price adapter %s disabled: %s", cls.__name__, e)
    return out
