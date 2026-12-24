"""Crawl configuration (validated, JSON round-trippable)."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any

from .urls import (MAX_REGEX_COUNT, CrawlScope, InvalidUrl, UnsafeRegex, canonicalize, compile_safe_regex,
                   normalize_host)

#: hard caps that no configuration can exceed
LIMITS = {
    "max_depth": 50, "max_pages": 200_000, "concurrency": 32, "rate": 100.0, "timeout": 120.0,
    "max_body_bytes": 50_000_000, "max_external_checks": 20_000, "max_sitemap_urls": 200_000,
    "max_sitemaps": 500, "max_text_chars": 2_000_000, "max_links_per_page": 5000, "max_crawl_delay": 600.0,
    "seeds": 100, "max_path_segments": 1000, "max_segment_repeats": 100, "max_query_params": 500,
    "max_urls_per_template": 200_000,
}


class CrawlConfigError(ValueError):
    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("; ".join(problems))


@dataclass
class CrawlConfig:
    """Everything that controls one crawl. Authentication / login automation is deliberately not
    supported: the crawler only sees what an anonymous visitor sees."""

    seeds: list[str] = field(default_factory=list)
    max_depth: int = 3
    max_pages: int = 500
    allowed_domains: list[str] = field(default_factory=list)   # extra hosts in scope (seed hosts always are)
    include_subdomains: bool = False
    same_site: bool = True                                     # treat www.<apex> and <apex> as one site
    include_patterns: list[str] = field(default_factory=list)  # regex; URL must match one (if any given)
    exclude_patterns: list[str] = field(default_factory=list)  # regex; URL must match none
    concurrency: int = 4
    rate: float = 1.0                       # max requests / second / host
    honor_crawl_delay: bool = True
    max_crawl_delay: float = 30.0           # Crawl-delay above this is clamped (and reported)
    timeout: float = 20.0                   # per request
    max_body_bytes: int = 5_000_000
    user_agent: str = ""                    # "" = platform user agent
    respect_robots: bool = True
    authorized_owner: bool = False          # required to disable robots.txt (recorded in the audit log)
    allow_private_seeds: bool = False       # crawl seeds on private/loopback/link-local addresses (needs
                                            # authorized_owner; audited). Off: the SSRF guard refuses them
    follow_nofollow: bool = False
    strip_tracking_params: bool = True
    extra_tracking_params: list[str] = field(default_factory=list)
    sort_query: bool = True
    drop_query: bool = False
    check_links: bool = True                # check every discovered link once (HEAD, GET fallback)
    check_external: bool = False            # also check links to other hosts (rate-limited)
    check_resources: bool = True            # images / scripts / stylesheets / iframes
    max_external_checks: int = 500
    external_rate: float = 0.5
    use_sitemaps: bool = True               # discover + analyse sitemaps
    crawl_sitemap_urls: bool = True         # fetch in-scope sitemap URLs (needed for orphan detection)
    max_sitemap_urls: int = 50_000
    max_sitemaps: int = 50
    index_text: bool = True                 # put page text into the full-text index (namespace "crawl")
    store_snapshots: bool = True            # keep compressed page text for change detection
    near_dup_threshold: int = 3             # simhash Hamming distance for near duplicates
    max_text_chars: int = 200_000
    max_links_per_page: int = 1000
    auto_throttle: bool = True              # slow down for slow servers (AutoThrottle) and on 429/503
    max_path_segments: int = 20             # crawl-trap guards for discovered links (0 = off)
    max_segment_repeats: int = 2
    max_query_params: int = 25
    max_urls_per_template: int = 1000       # URLs per shape (digits folded, query values ignored)
    name: str = ""

    # ------------------------------------------------------------ helpers --
    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "CrawlConfig":
        data = dict(data or {})
        names = {f.name for f in dataclasses.fields(cls)}
        unknown = sorted(set(data) - names)
        if unknown:
            raise CrawlConfigError([f"unknown crawl option(s): {', '.join(unknown)}"])
        if isinstance(data.get("seeds"), str):
            data["seeds"] = [data["seeds"]]
        cfg = cls(**data)
        return cfg

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_settings(cls, settings: Any, **kw: Any) -> "CrawlConfig":
        """Defaults from ``platform.config.crawler`` overridden by ``kw``."""
        base: dict[str, Any] = {}
        if settings is not None:
            base = {"max_depth": settings.max_depth, "max_pages": settings.max_pages,
                    "concurrency": settings.concurrency, "rate": settings.per_host_rate,
                    "respect_robots": settings.respect_robots, "max_body_bytes": settings.max_page_bytes,
                    "timeout": settings.request_timeout}
        base.update({k: v for k, v in kw.items() if v is not None})
        return cls.from_dict(base)

    def validate(self) -> "CrawlConfig":
        """Normalise and check; raises :class:`CrawlConfigError` listing every problem."""
        p: list[str] = []
        seeds: list[str] = []
        if not self.seeds:
            p.append("at least one seed URL is required")
        if len(self.seeds) > LIMITS["seeds"]:
            p.append(f"at most {LIMITS['seeds']} seed URLs")
        for s in self.seeds[:LIMITS["seeds"]]:
            s = (s or "").strip()
            if s and "://" not in s:
                s = "https://" + s
            try:
                seeds.append(canonicalize(s, strip_tracking=self.strip_tracking_params, sort_query=self.sort_query))
            except InvalidUrl as e:
                p.append(f"invalid seed URL {s!r}: {e}")
        self.seeds = list(dict.fromkeys(seeds))
        doms = []
        for d in self.allowed_domains:
            try:
                doms.append(normalize_host(str(d).strip().lstrip("*.")))
            except InvalidUrl as e:
                p.append(f"invalid allowed domain {d!r}: {e}")
        self.allowed_domains = doms
        for attr in ("include_patterns", "exclude_patterns"):
            pats = getattr(self, attr)
            if len(pats) > MAX_REGEX_COUNT:
                p.append(f"{attr}: at most {MAX_REGEX_COUNT} patterns")
            for pat in pats:
                try:
                    compile_safe_regex(pat)
                except UnsafeRegex as e:
                    p.append(f"{attr}: {e}")

        def rng(name: str, lo: float, hi: float) -> None:
            v = getattr(self, name)
            if not isinstance(v, (int, float)) or isinstance(v, bool) or not lo <= v <= hi:
                p.append(f"{name} must be between {lo} and {hi} (got {v!r})")

        rng("max_depth", 0, LIMITS["max_depth"])
        rng("max_pages", 1, LIMITS["max_pages"])
        rng("concurrency", 1, LIMITS["concurrency"])
        rng("rate", 0.01, LIMITS["rate"])
        rng("external_rate", 0.01, LIMITS["rate"])
        rng("timeout", 1, LIMITS["timeout"])
        rng("max_body_bytes", 10_000, LIMITS["max_body_bytes"])
        rng("max_external_checks", 0, LIMITS["max_external_checks"])
        rng("max_sitemap_urls", 0, LIMITS["max_sitemap_urls"])
        rng("max_sitemaps", 0, LIMITS["max_sitemaps"])
        rng("near_dup_threshold", 0, 16)
        rng("max_text_chars", 1000, LIMITS["max_text_chars"])
        rng("max_links_per_page", 10, LIMITS["max_links_per_page"])
        rng("max_crawl_delay", 0, LIMITS["max_crawl_delay"])
        for name in ("max_path_segments", "max_segment_repeats", "max_query_params", "max_urls_per_template"):
            rng(name, 0, LIMITS[name])
        if not self.respect_robots and not self.authorized_owner:
            p.append("respect_robots=False requires authorized_owner=True (you must own or be authorised "
                     "to audit the site); the override is recorded in the audit log")
        if self.allow_private_seeds and not self.authorized_owner:
            p.append("allow_private_seeds=True requires authorized_owner=True (internal hosts may only be crawled "
                     "by their owner); the override is recorded in the audit log")
        if len(self.user_agent) > 300 or any(c in self.user_agent for c in "\r\n"):
            p.append("user_agent must be a single line of at most 300 characters")
        self.name = (self.name or "")[:200]
        if p:
            raise CrawlConfigError(p)
        return self

    def scope(self) -> CrawlScope:
        return CrawlScope.build(self.seeds, self.allowed_domains, include_subdomains=self.include_subdomains,
                                same_site=self.same_site, include_patterns=self.include_patterns,
                                exclude_patterns=self.exclude_patterns)

    def canon(self, url: str, base: str | None = None) -> str:
        return canonicalize(url, base, strip_tracking=self.strip_tracking_params, sort_query=self.sort_query,
                            drop_query=self.drop_query, extra_tracking=self.extra_tracking_params)
