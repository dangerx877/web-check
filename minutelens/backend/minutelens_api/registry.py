"""Provider registry: discovers the price and news adapters written by the feed agents.

Discovery order for each package (minutelens_api.providers.prices / .news):
  1. a factory function `build_price_providers(env)` / `build_providers(env)` (what the feed agents export),
  2. a module attribute PROVIDERS (classes or instances),
  3. otherwise, classes in the package's modules that structurally conform to the protocol (no-arg constructible).
Adapters receive an env mapping (os.environ + Docker secrets) and are never handed sample data. Anything whose name
contains "demo"/"fake"/"sample" is refused: the backend never serves demo data (contract §5).
A missing package or a broken adapter is logged and skipped; the API then reports provider_not_configured."""
from __future__ import annotations

import importlib
import inspect
import logging
import pkgutil
from dataclasses import dataclass, field
from typing import Any, Mapping

log = logging.getLogger("minutelens.registry")

PRICE_METHODS = ("configured", "quotes", "bars", "search")
NEWS_METHODS = ("configured", "fetch")
_FORBIDDEN = ("demo", "fake", "sample", "mock")
# Public sources that need no key: their hosts are allow-listed even before they are configured (SR-35).
KEYLESS_PROVIDERS = frozenset({"sec_edgar", "bls_calendar", "fed_press", "gdelt"})
ALWAYS_ALLOWED = ("www.sec.gov",)        # SEC company_tickers.json for the instrument universe (QA-03)


def _conforms(obj: Any, methods: tuple[str, ...]) -> bool:
    return (isinstance(getattr(obj, "name", None), str) and isinstance(getattr(obj, "hosts", None), (tuple, list))
            and all(callable(getattr(obj, m, None)) for m in methods))


def _allowed(obj: Any) -> bool:
    n = (getattr(obj, "name", "") or "").lower() + type(obj).__name__.lower()
    if any(f in n for f in _FORBIDDEN) or getattr(obj, "demo", False):
        log.error("refusing demo/sample provider %s", getattr(obj, "name", type(obj).__name__))
        return False
    return True


def _call_factory(fn: Any, env: Mapping[str, str]) -> list[Any]:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    return list(fn(env) if params else fn())


def discover(kind: str, env: Mapping[str, str]) -> list[Any]:
    methods = PRICE_METHODS if kind == "prices" else NEWS_METHODS
    try:
        pkg = importlib.import_module(f"minutelens_api.providers.{kind}")
    except Exception as e:  # noqa: BLE001
        log.warning("no %s adapters available (%s)", kind, type(e).__name__)
        return []
    found: list[Any] = []
    try:
        factory = None
        for fname in (("build_price_providers", "build_providers") if kind == "prices"
                      else ("build_providers", "build_news_providers")):
            factory = getattr(pkg, fname, None)
            if callable(factory):
                break
        if callable(factory):
            found = _call_factory(factory, env)
        elif hasattr(pkg, "PROVIDERS"):
            found = [p() if inspect.isclass(p) else p for p in pkg.PROVIDERS]
        else:
            for m in pkgutil.iter_modules(pkg.__path__):
                if m.name.startswith("_"):
                    continue
                mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
                for _, cls in inspect.getmembers(mod, inspect.isclass):
                    if cls.__module__ != mod.__name__ or cls.__name__.startswith("_"):
                        continue
                    if _conforms(cls, methods) and not getattr(cls, "_is_protocol", False):
                        try:
                            found.append(cls())
                        except Exception as e:  # noqa: BLE001
                            log.warning("cannot construct %s: %s", cls.__name__, type(e).__name__)
    except Exception as e:  # noqa: BLE001
        log.error("loading %s adapters failed: %s", kind, type(e).__name__)
        return []
    return [p for p in found if _conforms(p, methods) and _allowed(p)]


@dataclass
class Registry:
    prices: list[Any] = field(default_factory=list)     # priority order
    news: list[Any] = field(default_factory=list)

    @classmethod
    def load(cls, env: Mapping[str, str], price_order: list[str] | None = None,
             news_enabled: list[str] | None = None) -> "Registry":
        prices = discover("prices", env)
        news = discover("news", env)
        if price_order:
            by = {p.name: p for p in prices}
            prices = [by[n] for n in price_order if n in by]
        # Otherwise factory order: providers.prices builds Alpaca first (user decision 2026-12-29), or Finnhub when
        # MINUTELENS_PRICE_PROVIDER=finnhub; Massive follows when its key is present.
        if news_enabled:
            news = [p for p in news if p.name in news_enabled]
        return cls(prices=prices, news=news)

    def allowed_hosts(self) -> set[str]:
        """Egress allow-list (SR-06, SR-35): the hosts of *configured* adapters, plus the keyless public sources
        (SEC, BLS, Federal Reserve, GDELT) unless they were switched off. SEC's hosts are always included because
        the instrument universe reads SEC's ticker files (www.sec.gov) even when the sec_edgar feed is off."""
        hosts: set[str] = set(ALWAYS_ALLOWED)
        for p in [*self.prices, *self.news]:
            keyless_on = p.name in KEYLESS_PROVIDERS and getattr(p, "enabled", True) is not False
            if keyless_on or self.is_configured(p):
                hosts.update(str(h).lower() for h in p.hosts)
        return hosts

    @staticmethod
    def is_configured(p: Any) -> bool:
        try:
            return bool(p.configured())
        except Exception:  # noqa: BLE001
            return False

    def configured_prices(self) -> list[Any]:
        return [p for p in self.prices if self.is_configured(p)]

    def configured_news(self) -> list[Any]:
        return [p for p in self.news if self.is_configured(p)]
