"""Runtime configuration. Non-secret settings come from MINUTELENS_* environment variables (see deploy/.env.example);
secrets come from secretstore.get_secret. Nothing here is a secret."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _int(name: str, default: int) -> int:
    v = os.environ.get(name)
    return int(v) if v not in (None, "") else default


def _float(name: str, default: float) -> float:
    v = os.environ.get(name)
    return float(v) if v not in (None, "") else default


def _list(name: str) -> list[str]:
    return [x.strip() for x in (os.environ.get(name) or "").split(",") if x.strip()]


@dataclass
class Settings:
    db_path: str = "./data/minutelens.db"
    # auth
    access_ttl_s: int = 15 * 60
    refresh_ttl_s: int = 30 * 24 * 3600
    enroll_ttl_s: int = 10 * 60
    # retention (days)
    retention_stories_days: int = 90
    retention_coverage_days: int = 90
    retention_bars_days: int = 30
    retention_quotes_days: int = 7
    retention_watch_days: int = 30           # watched ids a device has not re-sent for this long are dropped
    retention_revoked_devices_days: int = 90  # revoked device records are deleted this long after revocation
    purge_interval_s: int = 6 * 3600
    # limits
    max_body_bytes: int = 16 * 1024
    max_ids: int = 50
    max_query_len: int = 200
    max_news_limit: int = 200
    max_search_limit: int = 50
    max_news_range_days: int = 31
    max_calendar_range_days: int = 366
    max_coverage_range_days: int = 31
    max_bar_calendar_days: int = 9          # hard ceiling; also <= 5 trading days when a calendar is present
    max_streams_per_device: int = 2
    # rate limits (token bucket: capacity, refill per second)
    rl_device_capacity: float = 120          # 120 requests/min per device (contract §12)
    rl_device_rate: float = 2.0
    rl_ip_capacity: float = 240
    rl_ip_rate: float = 4.0
    rl_enroll_ip_capacity: float = 5         # 5/min per IP
    rl_enroll_ip_rate: float = 5 / 60
    rl_enroll_global_capacity: float = 30    # 30/hour globally
    rl_enroll_global_rate: float = 30 / 3600
    rl_refresh_capacity: float = 10          # 10/hour per IP for /auth/refresh
    rl_refresh_rate: float = 10 / 3600
    trusted_proxies: list[str] = field(default_factory=list)
    # monitoring
    monitor_enabled: bool = True
    news_poll_s: float = 60.0
    quote_poll_s: float = 60.0
    news_lookback_s: int = 3 * 24 * 3600     # first poll after start backfills this far (QA-04), capped per adapter
    news_search_budget_s: float = 12.0       # whole on-demand provider phase of /v1/news/search (QA-01)
    news_search_provider_timeout_s: float = 10.0   # each provider's own share of that budget
    watch_ids: list[str] = field(default_factory=list)
    max_watch_ids: int = 50                  # cap on the union streamed (Finnhub free websocket symbol limit)
    recording_heartbeat_s: float = 10.0      # how often stream liveness is written to price coverage
    price_providers: list[str] = field(default_factory=list)   # order = priority; empty = all discovered
    news_providers: list[str] = field(default_factory=list)
    # sse
    sse_buffer: int = 2000
    sse_heartbeat_s: float = 15.0
    sse_max_seconds: float = 3600.0
    # outbound
    http_timeout_s: float = 10.0
    http_connect_timeout_s: float = 5.0
    egress_proxy: str | None = None          # optional forward proxy; the allow-list still applies
    breaker_failures: int = 5
    breaker_reset_s: float = 60.0
    retry_attempts: int = 3
    retry_base_s: float = 0.5
    # http
    public_url: str | None = None            # e.g. https://minutelens.tailnet-name.ts.net (enrollment string)
    allowed_hosts: list[str] = field(default_factory=lambda: ["localhost", "127.0.0.1"])
    provider_daily_budget: int = 5000        # provider calls per device per UTC day (SR-10)
    max_response_bytes: int = 10 * 1024 * 1024
    # process-wide upstream call limits per host, "host=calls/seconds" (SR-33; Finnhub free allows 60/min)
    host_rate_limits: str = "finnhub.io=50/60"
    # logs (SR-39): when log_dir is set, logs go to a file rotated at UTC midnight; files older than
    # log_retention_days are deleted
    log_dir: str | None = None
    log_retention_days: int = 14
    expose_docs: bool = False
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> "Settings":
        s = cls()
        s.db_path = os.environ.get("MINUTELENS_DB_PATH", s.db_path)
        s.retention_stories_days = _int("MINUTELENS_RETENTION_STORIES_DAYS", s.retention_stories_days)
        s.retention_coverage_days = _int("MINUTELENS_RETENTION_COVERAGE_DAYS", s.retention_coverage_days)
        s.retention_bars_days = _int("MINUTELENS_RETENTION_BARS_DAYS", s.retention_bars_days)
        s.retention_quotes_days = _int("MINUTELENS_RETENTION_QUOTES_DAYS", s.retention_quotes_days)
        s.retention_watch_days = _int("MINUTELENS_RETENTION_WATCH_DAYS", s.retention_watch_days)
        s.max_watch_ids = _int("MINUTELENS_MAX_WATCH_IDS", s.max_watch_ids)
        s.rl_device_capacity = _float("MINUTELENS_RL_DEVICE_CAPACITY", s.rl_device_capacity)
        s.rl_device_rate = _float("MINUTELENS_RL_DEVICE_RATE", s.rl_device_rate)
        s.rl_ip_capacity = _float("MINUTELENS_RL_IP_CAPACITY", s.rl_ip_capacity)
        s.rl_ip_rate = _float("MINUTELENS_RL_IP_RATE", s.rl_ip_rate)
        s.trusted_proxies = _list("MINUTELENS_TRUSTED_PROXIES")
        s.monitor_enabled = os.environ.get("MINUTELENS_MONITOR", "1") not in ("0", "false", "no")
        s.news_poll_s = _float("MINUTELENS_NEWS_POLL_S", s.news_poll_s)
        s.quote_poll_s = _float("MINUTELENS_QUOTE_POLL_S", s.quote_poll_s)
        s.news_lookback_s = _int("MINUTELENS_NEWS_LOOKBACK_S", s.news_lookback_s)
        s.news_search_budget_s = _float("MINUTELENS_NEWS_SEARCH_BUDGET_S", s.news_search_budget_s)
        s.news_search_provider_timeout_s = _float("MINUTELENS_NEWS_SEARCH_PROVIDER_TIMEOUT_S",
                                                  s.news_search_provider_timeout_s)
        s.retention_revoked_devices_days = _int("MINUTELENS_RETENTION_REVOKED_DEVICES_DAYS",
                                                s.retention_revoked_devices_days)
        s.watch_ids = _list("MINUTELENS_WATCH_IDS")
        s.price_providers = _list("MINUTELENS_PRICE_PROVIDERS")
        s.news_providers = _list("MINUTELENS_NEWS_PROVIDERS")
        s.sse_max_seconds = _float("MINUTELENS_SSE_MAX_SECONDS", s.sse_max_seconds)
        s.egress_proxy = os.environ.get("MINUTELENS_EGRESS_PROXY") or None
        s.public_url = os.environ.get("MINUTELENS_PUBLIC_URL") or None
        if os.environ.get("MINUTELENS_ALLOWED_HOSTS"):
            # localhost stays allowed so the container healthcheck works; the proxy forwards the public name.
            s.allowed_hosts = _list("MINUTELENS_ALLOWED_HOSTS") + ["localhost", "127.0.0.1"]
        s.provider_daily_budget = _int("MINUTELENS_PROVIDER_DAILY_BUDGET", s.provider_daily_budget)
        s.max_response_bytes = _int("MINUTELENS_MAX_RESPONSE_BYTES", s.max_response_bytes)
        s.expose_docs = os.environ.get("MINUTELENS_EXPOSE_DOCS", "0") in ("1", "true", "yes")
        s.log_level = os.environ.get("MINUTELENS_LOG_LEVEL", s.log_level)
        if "MINUTELENS_HOST_RATE_LIMITS" in os.environ:
            s.host_rate_limits = os.environ["MINUTELENS_HOST_RATE_LIMITS"]
        s.log_dir = os.environ.get("MINUTELENS_LOG_DIR") or None
        s.log_retention_days = max(1, min(14, _int("MINUTELENS_LOG_RETENTION_DAYS", s.log_retention_days)))
        return s
