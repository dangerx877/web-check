"""The crawl engine: bounded frontier, worker threads for fetch+parse, a single coordinating thread
for all database writes, sitemap discovery, link checking, indexing. Resumable and cancellable."""

from __future__ import annotations

import heapq
import ipaddress
import logging
import re
import threading
import time
import zlib
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from sqlalchemy import case, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from webcheck_pro.platform.db import utcnow
from webcheck_pro.platform.http import ScopeError
from webcheck_pro.platform.search import Document

from .config import CrawlConfig
from .dedupe import content_hash, simhash, to_signed64
from .extract import extract_page
from .fetcher import Fetcher, FetchResult, HostPacer, RobotsCache
from .models import Crawl, CrawlFrontier, CrawlLink, CrawlLinkCheck, CrawlPage, CrawlSite, CrawlSitemapEntry
from .robots import parse_robots_directives, product_token
from .sitemaps import parse_sitemap
from .urls import host_of, trap_reason, url_hash, url_template

log = logging.getLogger(__name__)

SEARCH_NS = "crawl"
HTML_TYPES = {"text/html", "application/xhtml+xml"}
BINARY_EXT = re.compile(r"\.(pdf|zip|gz|tgz|tar|rar|7z|bz2|xz|exe|dmg|msi|iso|apk|bin|jpe?g|png|gif|webp|svg|ico|"
                        r"bmp|tiff?|avif|mp3|mp4|m4a|avi|mov|wmv|webm|ogg|wav|flac|woff2?|ttf|eot|otf|docx?|xlsx?|"
                        r"pptx?|odt|ods|csv)$", re.I)
BROKEN = {"http_4xx", "http_5xx", "timeout", "dns_error", "connection_error", "tls_error", "redirect_loop",
          "too_many_redirects", "invalid_redirect", "error"}
#: not counted as broken: the target exists but the server throttled us (HTTP 429)
NOT_VERIFIED = {"rate_limited"}
RESOURCE_KINDS = {"img", "script", "css", "iframe", "media"}


class CrawlCancelled(Exception):
    pass


class NullContext:
    """Stand-in for a JobContext when a crawl runs synchronously (CLI --wait, tests)."""

    def __init__(self, on_progress: Callable[[float, str, dict], None] | None = None,
                 cancel: threading.Event | None = None):
        self.cancel = cancel or threading.Event()
        self.on_progress = on_progress
        self.job_id = None

    def progress(self, fraction: float, message: str | None = None, *, force: bool = False) -> None:
        pass

    def log(self, message: str, level: str = "info", **data: Any) -> None:
        if self.on_progress and data.get("phase"):
            self.on_progress(data.get("fraction", 0.0), message, data)

    def is_cancelled(self) -> bool:
        return self.cancel.is_set()

    def check_cancelled(self) -> None:
        if self.cancel.is_set():
            raise CrawlCancelled()


#: WHATWG Encoding Standard label aliases whose Python codec differs (browsers decode these labels
#: with the superset encoding; decoding e.g. "iso-8859-1" pages as Latin-1 garbles curly quotes).
_ENCODING_ALIASES = {
    "iso-8859-1": "cp1252", "iso8859-1": "cp1252", "latin1": "cp1252", "latin-1": "cp1252", "l1": "cp1252",
    "us-ascii": "cp1252", "ascii": "cp1252", "ansi_x3.4-1968": "cp1252", "iso-8859-9": "cp1254",
    "latin5": "cp1254", "iso-8859-11": "cp874", "tis-620": "cp874", "gb2312": "gbk", "gb_2312-80": "gbk",
    "x-gbk": "gbk", "euc-kr": "cp949", "ks_c_5601-1987": "cp949", "shift_jis": "cp932", "sjis": "cp932",
    "x-sjis": "cp932", "ms_kanji": "cp932", "windows-31j": "cp932", "big5": "big5hkscs",
    "utf-7": "utf-8", "unicode-1-1-utf-7": "utf-8", "utf8": "utf-8", "unicode": "utf-16le",
    "x-user-defined": "cp1252",
}
_HEADER_CHARSET = re.compile(r"charset\s*=\s*[\"']?([\w.:-]{1,40})", re.I)
_META_CHARSET = re.compile(rb"<meta[^>]{0,200}?charset\s*=\s*[\"']?\s*([\w.:-]{1,40})", re.I)
_XML_DECL = re.compile(rb"^<\?xml[^>]{0,200}?encoding\s*=\s*[\"']([\w.:-]{1,40})", re.I)
_BOMS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16le"), (b"\xfe\xff", "utf-16be"))


def _codec(label: str) -> str | None:
    import codecs
    lab = (label or "").strip().lower()
    if not lab:
        return None
    lab = _ENCODING_ALIASES.get(lab, lab)
    try:
        return codecs.lookup(lab).name
    except LookupError:
        return None


def detect_encoding(content: bytes, headers: dict[str, str]) -> tuple[str, str]:
    """Encoding of an HTML body as browsers determine it (WHATWG "encoding sniffing", simplified):
    BOM > HTTP ``charset`` > ``<meta charset>`` / ``http-equiv`` prescan of the first 1024 bytes >
    XML declaration > UTF-8 if the bytes are valid UTF-8 > windows-1252. Returns (codec, source)."""
    for bom, enc in _BOMS:
        if content.startswith(bom):
            return enc, "bom"
    m = _HEADER_CHARSET.search(headers.get("content-type", "")[:500])
    if m and (c := _codec(m.group(1))):
        return c, "http"
    head = content[:1024]
    m2 = _META_CHARSET.search(head)
    if m2 and (c := _codec(m2.group(1).decode("ascii", "ignore"))):
        # a meta tag claiming UTF-16 in an ASCII-compatible document means UTF-8 (WHATWG)
        return ("utf-8" if c.startswith("utf-16") else c), "meta"
    m3 = _XML_DECL.search(head)
    if m3 and (c := _codec(m3.group(1).decode("ascii", "ignore"))):
        return ("utf-8" if c.startswith("utf-16") else c), "xml"
    try:
        content[:200_000].decode("utf-8")
        return "utf-8", "default"
    except UnicodeDecodeError as e:
        if e.start >= 199_996:          # a multi-byte sequence cut by the sample window
            return "utf-8", "default"
        return "cp1252", "fallback"


def decode_body(content: bytes, headers: dict[str, str]) -> str:
    enc, src = detect_encoding(content, headers)
    if src == "bom":
        content = content[len(next(b for b, e in _BOMS if e == enc)):]
    try:
        return content.decode(enc, errors="replace")
    except LookupError:  # pragma: no cover - _codec() only returns known codecs
        return content.decode("utf-8", errors="replace")


_SNIFF_HTML = re.compile(rb"^\s*<(?:!doctype\s+html|html|head|script|iframe|h1|div|font|table|a|style|title|b|"
                         rb"body|br|p|!--)[\s>]", re.I)
UNKNOWN_TYPES = {"", "unknown/unknown", "application/unknown", "*/*"}


def sniff_html(content: bytes) -> bool:
    """WHATWG MIME sniffing for a response without a usable Content-Type: does it start like HTML?"""
    head = content[:512]
    for bom, _ in _BOMS:
        if head.startswith(bom):
            head = head[len(bom):]
            break
    return bool(_SNIFF_HTML.match(head))


def meta_refresh_target(content: str) -> str:
    """``<meta http-equiv=refresh content="5; url=/next">`` -> ``"/next"`` ("" if none). Parsed like
    the WHATWG "shared declarative refresh steps" (no regular expression)."""
    s = (content or "")[:500].strip()
    i = 0
    while i < len(s) and (s[i].isdigit() or s[i] == "."):
        i += 1
    if i == 0:
        return ""
    s = s[i:].lstrip()
    if s[:1] in (";", ","):
        s = s[1:].lstrip()
    if s[:3].lower() == "url":
        rest = s[3:].lstrip()
        if rest[:1] == "=":
            s = rest[1:].lstrip()
    if s[:1] in ("'", '"'):
        s = s[1:].split(s[0], 1)[0]
    return s.strip()


def upsert_ignore(db: Any, model: Any, rows: list[dict], index_elements: list[str], session: Any) -> None:
    if not rows:
        return
    ins = sqlite_insert if db.is_sqlite else pg_insert
    stmt = ins(model.__table__).values(rows).on_conflict_do_nothing(index_elements=index_elements)
    session.execute(stmt)


# ======================================================================= frontier
@dataclass(order=True)
class _Entry:
    depth: int
    seq: int
    url: str = field(compare=False)
    hash: str = field(compare=False)
    via: str = field(compare=False)


class Frontier:
    """Priority (depth) queue with a persisted copy and a memory-capped seen set (DB is the truth)."""

    def __init__(self, db: Any, crawl_id: int, *, seen_cap: int = 200_000, heap_cap: int = 20_000):
        self.db, self.crawl_id = db, crawl_id
        self.seen: set[str] = set()
        self.seen_cap, self.heap_cap = seen_cap, heap_cap
        self.overflow = False
        self.heap: list[_Entry] = []
        self.db_queued = 0
        self._seq = 0

    def load(self) -> None:
        """Resume: pending -> queued, rebuild seen cache."""
        with self.db.session_scope() as s:
            s.execute(update(CrawlFrontier).where(CrawlFrontier.crawl_id == self.crawl_id,
                                                  CrawlFrontier.state == "pending").values(state="queued"))
        with self.db.session_scope(readonly=True) as s:
            n = s.execute(select(func.count()).select_from(CrawlFrontier)
                          .where(CrawlFrontier.crawl_id == self.crawl_id)).scalar_one()
            for (h,) in s.execute(select(CrawlFrontier.url_hash).where(CrawlFrontier.crawl_id == self.crawl_id)
                                  .limit(self.seen_cap)):
                self.seen.add(h)
            self.db_queued = s.execute(select(func.count()).select_from(CrawlFrontier).where(
                CrawlFrontier.crawl_id == self.crawl_id, CrawlFrontier.state == "queued")).scalar_one()
        self.overflow = n > len(self.seen)

    def __len__(self) -> int:
        return len(self.heap) + self.db_queued

    def _unseen(self, items: list[tuple[str, str, int, str]], session: Any) -> list[tuple[str, str, int, str]]:
        out, uniq = [], {}
        for it in items:
            if it[1] not in self.seen and it[1] not in uniq:
                uniq[it[1]] = it
        cand = list(uniq.values())
        if self.overflow and cand:
            known: set[str] = set()
            hashes = [c[1] for c in cand]
            for i in range(0, len(hashes), 500):
                known.update(h for (h,) in session.execute(select(CrawlFrontier.url_hash).where(
                    CrawlFrontier.crawl_id == self.crawl_id, CrawlFrontier.url_hash.in_(hashes[i:i + 500]))))
            cand = [c for c in cand if c[1] not in known]
        for c in cand:
            out.append(c)
            if len(self.seen) < self.seen_cap:
                self.seen.add(c[1])
            else:
                self.overflow = True
        return out

    def add(self, items: Iterable[tuple[str, str, int, str]], session: Any, state: str | None = None) -> int:
        """items: (url, hash, depth, via). ``state='done'`` marks them seen without queueing."""
        new = self._unseen(list(items), session)
        rows = []
        for url, h, depth, via in new:
            st = state
            if st is None:
                if len(self.heap) < self.heap_cap:
                    self._seq += 1
                    heapq.heappush(self.heap, _Entry(depth, self._seq, url, h, via))
                    st = "pending"
                else:
                    st = "queued"
                    self.db_queued += 1
            rows.append({"crawl_id": self.crawl_id, "url": url, "url_hash": h, "depth": depth, "via": via,
                         "state": st})
        for i in range(0, len(rows), 500):
            upsert_ignore(self.db, CrawlFrontier, rows[i:i + 500], ["crawl_id", "url_hash"], session)
        return len(new)

    def pop(self) -> _Entry | None:
        if not self.heap and self.db_queued:
            self._refill()
        return heapq.heappop(self.heap) if self.heap else None

    def _refill(self) -> None:
        with self.db.session_scope() as s:
            rows = s.execute(select(CrawlFrontier.id, CrawlFrontier.url, CrawlFrontier.url_hash, CrawlFrontier.depth,
                                    CrawlFrontier.via).where(CrawlFrontier.crawl_id == self.crawl_id,
                                                             CrawlFrontier.state == "queued")
                             .order_by(CrawlFrontier.depth, CrawlFrontier.id).limit(min(self.heap_cap, 2000))).all()
            if rows:
                s.execute(update(CrawlFrontier).where(CrawlFrontier.id.in_([r.id for r in rows]))
                          .values(state="pending"))
        self.db_queued = max(0, self.db_queued - len(rows)) if rows else 0
        for r in rows:
            self._seq += 1
            heapq.heappush(self.heap, _Entry(r.depth, self._seq, r.url, r.url_hash, r.via))

    def mark(self, session: Any, hashes: list[str], state: str) -> None:
        for i in range(0, len(hashes), 500):
            session.execute(update(CrawlFrontier).where(CrawlFrontier.crawl_id == self.crawl_id,
                                                        CrawlFrontier.url_hash.in_(hashes[i:i + 500]))
                            .values(state=state))


# ========================================================================= engine
@dataclass
class PageResult:
    entry: _Entry
    fetch: FetchResult
    extract: Any = None
    main_text: str = ""
    directives: dict[str, bool] = field(default_factory=dict)
    x_robots: str = ""


class CrawlEngine:
    def __init__(self, platform: Any, crawl_id: int, ctx: Any = None):
        self.platform = platform
        self.db = platform.db
        self.crawl_id = crawl_id
        self.ctx = ctx or NullContext()
        with self.db.session_scope(readonly=True) as s:
            crawl = s.get(Crawl, crawl_id)
            if crawl is None:
                raise KeyError(f"crawl {crawl_id} not found")
            self.site_id = crawl.site_id
            self.site_host = s.get(CrawlSite, crawl.site_id).host
            self.cfg = CrawlConfig.from_dict(crawl.config).validate()
            self.stats: dict[str, Any] = dict(crawl.stats or {})
            self.robots_info: dict[str, Any] = dict(crawl.robots or {})
            self.sitemaps_info: dict[str, Any] = dict(crawl.sitemaps or {})
        self.scope = self.cfg.scope()
        self.ua = self.cfg.user_agent or platform.http.user_agent
        self.token = product_token(self.ua)
        self.cancel = threading.Event()
        # SSRF: seeds on non-public addresses are only allow-listed (exact host, never redirect targets)
        # with the audited allow_private_seeds + authorized_owner opt-in; otherwise the platform HTTP
        # client's scope guard refuses them like any other private address (every redirect hop too).
        allow = self._private_seed_hosts() if self.cfg.allow_private_seeds and self.cfg.authorized_owner else []
        self.client = platform.http.client(f"crawler-{crawl_id}", rate=min(self.cfg.rate * 2, 1000.0), burst=2,
                                           allow_hosts=allow, max_bytes=self.cfg.max_body_bytes)
        self.pacer = HostPacer(1.0 / self.cfg.rate, self.cancel, auto_throttle=self.cfg.auto_throttle,
                               max_delay=max(self.cfg.max_crawl_delay, 1.0 / self.cfg.rate))
        self.fetcher = Fetcher(self.client, self.pacer, user_agent=self.ua, timeout=self.cfg.timeout,
                               max_bytes=self.cfg.max_body_bytes)
        self.robots = RobotsCache(self.fetcher, self.ua, enabled=self.cfg.respect_robots)
        self.frontier = Frontier(self.db, crawl_id)
        self.fetched: set[str] = set()
        self.inflight: set[str] = set()
        self.dispatched = 0
        self.errors = 0
        self.robots_blocked: list[str] = []
        self.pending_docs: list[Document] = []
        self._last_progress = 0.0
        self.bytes = 0
        self.template_counts: dict[str, int] = {}
        self.trap_skipped = 0
        self.trap_samples: list[dict[str, str]] = []

    # ---------------------------------------------------------------- utils --
    def _private_seed_hosts(self) -> list[str]:
        from webcheck_pro.core.context import ip_is_non_public
        out = []
        factory = self.platform.http
        for seed in self.cfg.seeds:
            h = host_of(seed)
            try:
                ipaddress.ip_address(h)
                ips = [h]
            except ValueError:
                ips = factory.resolver(h) if factory.transport is None else []
            if any(ip_is_non_public(ip) for ip in ips):
                out.append(h)
        return out

    def _cancelled(self) -> bool:
        if self.ctx.is_cancelled():
            self.cancel.set()
        return self.cancel.is_set()

    def _robots_ok(self, url: str) -> bool:
        return self.robots.allowed(url)

    def _configure_host(self, url: str) -> None:
        rules = self.robots.rules(url)
        origin = RobotsCache.origin(url)
        host = host_of(url)
        interval = 1.0 / self.cfg.rate
        delay = rules.crawl_delay(self.ua)
        info = rules.to_dict(self.ua)
        if delay is not None and self.cfg.honor_crawl_delay:
            if delay > self.cfg.max_crawl_delay:
                info["crawl_delay_clamped_to"] = self.cfg.max_crawl_delay
                delay = self.cfg.max_crawl_delay
            interval = max(interval, delay)
        info["interval"] = interval
        self.pacer.set_interval(host, interval)
        self.robots_info[origin] = info

    def _progress(self, phase: str, force: bool = False, current: str = "") -> None:
        now = time.monotonic()
        if not force and now - self._last_progress < 1.0:
            return
        self._last_progress = now
        queued = len(self.frontier)
        total = max(1, min(self.cfg.max_pages, self.dispatched + queued))
        frac = min(0.95, 0.9 * self.dispatched / total) if phase == "crawl" else 0.95
        msg = f"{phase}: fetched {self.dispatched} · queued {queued} · errors {self.errors}"
        self.ctx.progress(frac, msg, force=force)
        self.ctx.log(msg, phase=phase, fetched=self.dispatched, queued=queued, errors=self.errors,
                     current=current[:300], fraction=round(frac, 3))

    def _save_crawl(self, **kw: Any) -> None:
        with self.db.session_scope() as s:
            c = s.get(Crawl, self.crawl_id)
            for k, v in kw.items():
                setattr(c, k, v)

    # ------------------------------------------------------------------ run --
    def run(self, resume: bool = False) -> dict[str, Any]:
        t0 = time.monotonic()
        self._save_crawl(status="running", started_at=utcnow(), error="")
        try:
            if resume:
                self.frontier.load()
                with self.db.session_scope(readonly=True) as s:
                    self.fetched = {h for (h,) in s.execute(select(CrawlPage.url_hash).where(
                        CrawlPage.crawl_id == self.crawl_id))}
                    self.dispatched = s.execute(select(func.count()).select_from(CrawlFrontier).where(
                        CrawlFrontier.crawl_id == self.crawl_id, CrawlFrontier.state.in_(["done", "skipped"]),
                        CrawlFrontier.via != "redirect")).scalar_one()
            for seed in self.cfg.seeds:
                self._configure_host(seed)
            with self.db.session_scope() as s:
                self.frontier.add([(u, url_hash(u), 0, "seed") for u in self.cfg.seeds], s)
            if not resume or not self.sitemaps_info.get("done"):
                if self.cfg.use_sitemaps:
                    self._discover_sitemaps()
            with self.db.session_scope() as s:
                self._save_robots(s)
            self._crawl_loop()
            self._flush_docs()
            if self.cfg.check_links and not self._cancelled():
                LinkChecker(self).run()
        except CrawlCancelled:
            self.cancel.set()
        finally:
            self._flush_docs()
            self.client.close()
        elapsed = round(time.monotonic() - t0, 3)
        prev = float(self.stats.get("elapsed_s", 0.0)) if resume else 0.0
        self.stats.update({
            "pages_fetched": self.dispatched, "errors": self.errors, "elapsed_s": round(prev + elapsed, 3),
            "pages_per_sec": round(self.dispatched / elapsed, 2) if elapsed else 0.0,
            "robots_blocked": len(self.robots_blocked), "robots_blocked_sample": self.robots_blocked[:100],
            "requests_per_host": dict(self.pacer.requests), "bytes": self.bytes, "queued_left": len(self.frontier),
            "trap_skipped": self.trap_skipped, "trap_samples": self.trap_samples[:50],
            "backoffs_per_host": dict(self.pacer.backoffs),
            "throttle_per_host": {h: round(v, 3) for h, v in self.pacer.throttle.items() if v > 0},
        })
        status = "cancelled" if self.cancel.is_set() else "completed"
        with self.db.session_scope() as s:
            c = s.get(Crawl, self.crawl_id)
            c.status, c.finished_at, c.stats = status, utcnow(), dict(self.stats)
            self._save_robots(s)
            site = s.get(CrawlSite, self.site_id)
            site.last_crawl_at = utcnow()
        self._progress("done", force=True)
        return {"crawl_id": self.crawl_id, "status": status, **self.stats}

    def _save_robots(self, s: Any) -> None:
        c = s.get(Crawl, self.crawl_id)
        c.robots = dict(self.robots_info)
        c.sitemaps = dict(self.sitemaps_info)

    # ------------------------------------------------------------- sitemaps --
    def _discover_sitemaps(self) -> None:
        cands: list[tuple[str, str]] = []
        for seed in self.cfg.seeds:
            origin = RobotsCache.origin(seed)
            for sm in self.robots.rules(seed).sitemaps:
                cands.append((sm, "robots"))
            cands += [(origin + "/sitemap.xml", "guess"), (origin + "/sitemap_index.xml", "guess")]
        queue: list[tuple[str, str, int]] = []
        seen: set[str] = set()
        for u, src in cands:
            cu = self.cfg.canon(u) if u.startswith(("http://", "https://")) else None
            if cu and cu not in seen:
                seen.add(cu)
                queue.append((cu, src, 0))
        report: list[dict[str, Any]] = []
        urls: list[tuple[str, str]] = []
        entries_rows: list[dict] = []
        total = 0
        while queue and len(report) < self.cfg.max_sitemaps and not self._cancelled():
            sm_url, src, depth = queue.pop(0)
            item: dict[str, Any] = {"url": sm_url, "source": src, "depth": depth}
            report.append(item)
            if not self.scope.host_allowed(host_of(sm_url)):
                item.update(status=None, kind="skipped", problems=["sitemap host outside crawl scope"])
                continue
            if not self._robots_ok(sm_url):
                item.update(status=None, kind="skipped", problems=["disallowed by robots.txt"])
                continue
            r = self.fetcher.fetch(sm_url, max_bytes=min(self.cfg.max_body_bytes * 4, 50_000_000),
                                   hop_allowed=lambda n: None if self.scope.host_allowed(host_of(n)) else "out_of_scope")
            item["status"] = r.status
            if not r.ok:
                item.update(kind="missing" if src == "guess" else "error",
                            problems=[] if src == "guess" else [r.error or f"HTTP {r.status}"])
                continue
            sm = parse_sitemap(r.content, sm_url)
            item.update(kind=sm.kind, problems=sm.problems[:20], compressed=sm.compressed,
                        entries=len(sm.entries), children=len(sm.sitemaps),
                        hreflang_alternates=sum(len(e.alternates) for e in sm.entries),
                        warnings=[w for e in sm.entries for w in e.warnings][:20])
            if sm.kind == "invalid" and src == "guess":
                item["kind"] = "missing"
                item["problems"] = []
            for child in sm.sitemaps:
                cu = self.cfg.canon(child.loc) if child.valid else None
                if cu and cu not in seen and depth < 3:
                    seen.add(cu)
                    queue.append((cu, "index", depth + 1))
            for e in sm.entries:
                if total >= self.cfg.max_sitemap_urls:
                    item.setdefault("problems", []).append("max_sitemap_urls reached")
                    break
                total += 1
                cu = self.cfg.canon(e.loc) if e.valid else None
                problems = list(e.problems)
                if cu and host_of(cu) != host_of(sm_url) and not self.scope.host_allowed(host_of(cu)):
                    problems.append("URL on a different host than the sitemap")
                entries_rows.append({"crawl_id": self.crawl_id, "sitemap_url": sm_url, "loc": (cu or e.loc)[:2048],
                                     "url_hash": url_hash(cu) if cu else "", "lastmod": e.lastmod[:64],
                                     "changefreq": e.changefreq[:16], "priority": e.priority, "problems": problems})
                if cu and not problems and self.scope.allows(cu):
                    urls.append((cu, url_hash(cu)))
        with self.db.session_scope() as s:
            for i in range(0, len(entries_rows), 1000):
                s.execute(CrawlSitemapEntry.__table__.insert(), entries_rows[i:i + 1000])
            if self.cfg.crawl_sitemap_urls and self.cfg.max_depth >= 1:
                self.frontier.add([(u, h, 1, "sitemap") for u, h in urls], s)
        found = [r for r in report if r.get("kind") not in ("missing", "skipped")]
        self.sitemaps_info = {"done": True, "sitemaps": report, "found": len(found), "urls": total,
                              "in_scope_urls": len(urls)}

    # ---------------------------------------------------------------- crawl --
    def _fetch_page(self, entry: _Entry) -> PageResult:
        method = "HEAD" if BINARY_EXT.search(entry.url.split("?", 1)[0]) else "GET"

        def hop_ok(nxt: str) -> str | None:
            if not self.scope.allows(nxt):
                return "out_of_scope"
            try:
                h = url_hash(self.cfg.canon(nxt))
            except ValueError:
                h = ""
            if h and h != entry.hash and (h in self.fetched or h in self.inflight):
                return "already_fetched"
            if not self._robots_ok(nxt):
                return "robots_disallowed"
            return None

        r = self.fetcher.fetch(entry.url, method=method, hop_allowed=hop_ok)
        if method == "HEAD" and r.status in (405, 501):
            r = self.fetcher.fetch(entry.url, hop_allowed=hop_ok)
        pr = PageResult(entry, r)
        is_html = r.content_type in HTML_TYPES or (r.content_type in UNKNOWN_TYPES and sniff_html(r.content))
        if r.ok and is_html and r.method == "GET" and r.content:
            html = decode_body(r.content, r.headers)
            ex = extract_page(html, self.token)
            pr.extract = ex
            pr.main_text = ex.main_text[:self.cfg.max_text_chars]
            pr.x_robots = r.headers.get("x-robots-tag", "")[:500]
            vals = [ex.meta_robots] + ([pr.x_robots] if pr.x_robots else [])
            pr.directives = parse_robots_directives(vals, self.ua)
        return pr

    def _crawl_loop(self) -> None:
        inflight: dict[Future, _Entry] = {}
        with ThreadPoolExecutor(max_workers=self.cfg.concurrency, thread_name_prefix="wcp-crawl") as pool:
            while True:
                if self._cancelled():
                    break
                while len(inflight) < self.cfg.concurrency and self.dispatched < self.cfg.max_pages:
                    entry = self.frontier.pop()
                    if entry is None:
                        break
                    if entry.hash in self.fetched:
                        with self.db.session_scope() as s:
                            self.frontier.mark(s, [entry.hash], "done")
                        continue
                    try:
                        self.client.check_scope(entry.url)
                    except ScopeError as ex:
                        self.dispatched += 1
                        self.errors += 1
                        r = FetchResult(url=entry.url, category="scope_blocked", error=str(ex)[:500],
                                        final_url=entry.url)
                        self.fetched.add(entry.hash)
                        self._write([self._page_row(entry.url, entry.depth, entry.via, r)], [], [], [entry.hash])
                        continue
                    if RobotsCache.origin(entry.url) not in self.robots_info:
                        self._configure_host(entry.url)
                    if not self._robots_ok(entry.url):
                        if len(self.robots_blocked) < 10_000:
                            self.robots_blocked.append(entry.url)
                        with self.db.session_scope() as s:
                            self.frontier.mark(s, [entry.hash], "skipped")
                        continue
                    self.dispatched += 1
                    self.inflight.add(entry.hash)
                    inflight[pool.submit(self._fetch_page, entry)] = entry
                if not inflight:
                    break
                done, _ = wait(list(inflight), timeout=0.5, return_when=FIRST_COMPLETED)
                for f in done:
                    entry = inflight.pop(f)
                    self.inflight.discard(entry.hash)
                    try:
                        self._store(f.result())
                    except Exception:  # noqa: BLE001 - one bad page must not kill the crawl
                        log.exception("crawler: failed to process %s", entry.url)
                        self.errors += 1
                self._progress("crawl", current=entry.url if done else "")
            # cancelled: finish in-flight fetches so their results are kept (resume won't refetch)
            for f, entry in list(inflight.items()):
                try:
                    res = f.result()
                    if res.fetch.category != "cancelled":
                        self._store(res)
                    else:
                        self.dispatched -= 1
                except Exception:  # noqa: BLE001
                    log.exception("crawler: failed to process %s", entry.url)
        self._progress("crawl", force=True)

    def _page_row(self, url: str, depth: int, via: str, r: FetchResult) -> dict[str, Any]:
        return {"crawl_id": self.crawl_id, "site_id": self.site_id, "url": url, "url_hash": url_hash(url),
                "depth": depth, "via": via, "status": r.status, "error_category": r.category, "error": r.error,
                "final_url": r.final_url or url, "redirect_chain": r.chain, "response_ms": r.elapsed_ms,
                "content_type": r.content_type[:200],
                "content_length": _int(r.headers.get("content-length")) if r.method == "HEAD" or not r.content
                else len(r.content), "fetched_at": utcnow()}

    def _store(self, pr: PageResult) -> None:
        r, entry = pr.fetch, pr.entry
        if r.category == "cancelled":
            self.dispatched -= 1
            with self.db.session_scope() as s:
                self.frontier.mark(s, [entry.hash], "queued")
            return
        self.bytes += len(r.content)
        if r.category in BROKEN or r.category in ("too_large", "scope_blocked", "robots_disallowed", "rate_limited"):
            self.errors += 1
        rows: list[dict] = []
        link_rows: list[dict] = []
        new_urls: list[tuple[str, str, int, str]] = []
        done_hashes = [entry.hash]
        content_url = entry.url
        if r.chain:
            first = self._page_row(entry.url, entry.depth, entry.via, r)
            first["status"] = r.chain[0]["status"]
            first["error_category"] = r.category if r.category in BROKEN else ""
            first["content_type"], first["content_length"] = "", None
            rows.append(first)
            self.fetched.add(entry.hash)
            final = self.cfg.canon(r.final_url) if r.final_url else None
            if final and r.status is not None and not r.stopped_at_scope and r.category not in BROKEN:
                fh = url_hash(final)
                if fh in self.fetched:
                    final = None
                else:
                    content_url = final
                    done_hashes.append(fh)
                    new_urls.append((final, fh, entry.depth, "redirect"))
            else:
                final = None
            if final is None:
                self._write(rows, link_rows, new_urls, done_hashes)
                return
        row = self._page_row(content_url, entry.depth, entry.via if content_url == entry.url else "redirect", r)
        row["redirect_chain"] = [] if content_url != entry.url else r.chain
        self.fetched.add(url_hash(content_url))
        ex = pr.extract
        if ex is not None:
            self._page_content(row, pr, content_url, link_rows, new_urls)
        rows.append(row)
        self._write(rows, link_rows, new_urls, done_hashes)

    def _page_content(self, row: dict, pr: PageResult, page_url: str, link_rows: list, new_urls: list) -> None:
        ex, r, entry = pr.extract, pr.fetch, pr.entry
        text = pr.main_text
        d = pr.directives
        row.update(title=ex.title[:1000], meta_description=ex.meta_description, lang=(ex.lang or r.headers.get(
            "content-language", ""))[:35], word_count=ex.word_count, content_hash=content_hash(text),
            simhash=to_signed64(simhash(text)), indexable=not d.get("noindex"),
            followed=self.cfg.follow_nofollow or not d.get("nofollow"))
        base = page_url
        if ex.base_href:
            base = self.cfg.canon(ex.base_href, page_url) if _safe_canon(self.cfg, ex.base_href, page_url) else page_url
        canonical = _safe_canon(self.cfg, ex.canonical, base) if ex.canonical else None
        row["canonical"] = canonical or ""
        if self.cfg.store_snapshots:
            row["text_z"] = zlib.compress(text.encode("utf-8"), 6)
        https = page_url.startswith("https://")
        mixed, insecure = [], []
        n_int = n_ext = 0
        seen_targets: set[tuple[str, str]] = set()
        src_hash = url_hash(page_url)
        links = list(ex.links[:self.cfg.max_links_per_page])
        refresh = meta_refresh_target(ex.meta_refresh)
        if refresh:                      # crawlers treat a meta refresh like a redirect: follow it
            from .extract import Link
            links.append(Link(refresh[:4096], "a", "", "refresh"))
        for lk in links:
            href = lk.url.strip()
            if not href or href.startswith("#") or re.match(r"^(mailto|tel|javascript|data|sms|ftp|about|blob):",
                                                             href, re.I):
                continue
            tgt = _safe_canon(self.cfg, href, base)
            if not tgt or (tgt, lk.kind) in seen_targets:
                continue
            seen_targets.add((tgt, lk.kind))
            internal = self.scope.host_allowed(host_of(tgt))
            n_int += internal
            n_ext += not internal
            if https and tgt.startswith("http://"):
                (mixed if lk.kind in RESOURCE_KINDS else insecure).append(tgt)
            link_rows.append({"crawl_id": self.crawl_id, "source_url": page_url, "source_hash": src_hash,
                              "target_url": tgt, "target_hash": url_hash(tgt), "kind": lk.kind,
                              "anchor": lk.text[:300], "rel": lk.rel[:100], "internal": internal,
                              "nofollow": lk.nofollow})
            if (lk.kind == "a" and row["followed"] and (self.cfg.follow_nofollow or not lk.nofollow)
                    and entry.depth + 1 <= self.cfg.max_depth and internal and self.scope.filters_allow(tgt)):
                th = url_hash(tgt)
                if th not in self.fetched and th not in self.frontier.seen and not self._trap_ok(tgt, page_url):
                    continue
                new_urls.append((tgt, th, entry.depth + 1, "link"))
        missing_alt = [i["src"] for i in ex.images if not i["has_alt"]]
        jsonld = ex.jsonld if len(repr(ex.jsonld)) < 100_000 else []
        row["data"] = {
            "headings": ex.headings[:100], "h1_count": sum(1 for h in ex.headings if h["level"] == 1),
            "hreflang": ex.hreflang[:100], "opengraph": ex.opengraph, "twitter": ex.twitter, "jsonld": jsonld,
            "jsonld_errors": ex.jsonld_errors[:10], "microdata": ex.microdata[:50], "rdfa": ex.rdfa[:50],
            "structured_types": ex.structured_types(), "images": len(ex.images),
            "images_missing_alt": missing_alt[:50], "images_missing_alt_count": len(missing_alt),
            "scripts": ex.scripts[:50], "styles": ex.styles[:50], "inline_scripts": ex.inline_scripts,
            "inline_styles": ex.inline_styles, "iframes": ex.iframes[:20], "meta_robots": ex.meta_robots,
            "x_robots_tag": pr.x_robots, "directives": pr.directives, "viewport": ex.viewport,
            "charset": ex.charset, "meta_refresh": ex.meta_refresh, "meta_keywords": ex.meta_keywords,
            "internal_links": n_int, "external_links": n_ext, "mixed_content": mixed[:50],
            "insecure_links": insecure[:50], "canonical_raw": ex.canonical[:2048]}
        if self.cfg.index_text and row["indexable"] and r.status == 200:
            self.pending_docs.append(Document(
                SEARCH_NS, f"{self.crawl_id}:{row['url_hash']}", ex.title, text,
                {"site": self.site_host, "url": page_url, "title": ex.title[:300], "crawl_id": str(self.crawl_id),
                 "lang": row["lang"], "status": str(r.status)}, (row["lang"] or "")[:2]))

    def _trap_ok(self, url: str, source: str) -> bool:
        """Crawl-trap guard for newly discovered links: structural heuristics plus a budget of URLs per
        URL template (bounds endless calendars and parameter permutations)."""
        cfg = self.cfg
        why = trap_reason(url, max_path_segments=cfg.max_path_segments, max_segment_repeats=cfg.max_segment_repeats,
                          max_query_params=cfg.max_query_params)
        if not why and cfg.max_urls_per_template:
            tpl = url_template(url)
            n = self.template_counts.get(tpl, 0)
            if n >= cfg.max_urls_per_template:
                why = f"more than {cfg.max_urls_per_template} URLs with the pattern {tpl[:120]}"
            elif n or len(self.template_counts) < 200_000:
                self.template_counts[tpl] = n + 1
        if why:
            self.trap_skipped += 1
            if len(self.trap_samples) < 200:
                self.trap_samples.append({"url": url[:500], "reason": why, "source": source[:500]})
            return False
        return True

    def _write(self, rows: list, link_rows: list, new_urls: list, done_hashes: list) -> None:
        with self.db.session_scope() as s:
            upsert_ignore(self.db, CrawlPage, rows, ["crawl_id", "url_hash"], s)
            for i in range(0, len(link_rows), 1000):
                s.execute(CrawlLink.__table__.insert(), link_rows[i:i + 1000])
            redirects = [u for u in new_urls if u[3] == "redirect"]
            links = [u for u in new_urls if u[3] != "redirect"]
            if redirects:
                self.frontier.add(redirects, s, state="done")
            if links:
                self.frontier.add(links, s)
            self.frontier.mark(s, done_hashes, "done")
        if len(self.pending_docs) >= 50:
            self._flush_docs()

    def _flush_docs(self) -> None:
        if self.pending_docs:
            docs, self.pending_docs = self.pending_docs, []
            try:
                self.platform.search.index_many(docs)
            except Exception:  # noqa: BLE001
                log.exception("crawler: indexing failed")


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _safe_canon(cfg: CrawlConfig, url: str, base: str) -> str | None:
    try:
        return cfg.canon(url, base)
    except ValueError:
        return None


# ===================================================================== link check
class LinkChecker:
    """Checks every distinct link target of a crawl once (HEAD, GET fallback)."""

    def __init__(self, engine: CrawlEngine, check_external: bool | None = None):
        self.e = engine
        self.check_external = engine.cfg.check_external if check_external is None else check_external

    def run(self) -> dict[str, int]:
        e = self.e
        db, cid = e.db, e.crawl_id
        with db.session_scope(readonly=True) as s:
            targets = s.execute(select(CrawlLink.target_url, CrawlLink.target_hash, func.max(case((CrawlLink.internal, 1), else_=0)),
                                       func.min(CrawlLink.kind)).where(CrawlLink.crawl_id == cid)
                                .group_by(CrawlLink.target_url, CrawlLink.target_hash)).all()
            pages = {p.url_hash: p for p in s.execute(select(
                CrawlPage.url_hash, CrawlPage.url, CrawlPage.status, CrawlPage.error_category, CrawlPage.error,
                CrawlPage.final_url, CrawlPage.redirect_chain, CrawlPage.response_ms)
                .where(CrawlPage.crawl_id == cid)).all()}
            done = {h for (h,) in s.execute(select(CrawlLinkCheck.url_hash).where(CrawlLinkCheck.crawl_id == cid))}
        rows: list[dict] = []
        todo: list[tuple[str, str, bool]] = []
        externals = 0
        for url, h, internal, kind in targets:
            internal = bool(internal)
            if h in done:
                continue
            if h in pages:
                p = pages[h]
                rows.append(self._row(url, h, internal, "GET", p.status, p.error_category, p.error,
                                      p.final_url, p.redirect_chain, p.response_ms))
                continue
            if not internal and not self.check_external:
                continue
            if kind in RESOURCE_KINDS and not e.cfg.check_resources:
                continue
            if not internal:
                if externals >= e.cfg.max_external_checks:
                    continue
                externals += 1
            todo.append((url, h, internal))
        self._save(rows)
        checked = len(rows)
        batch: list[dict] = []
        ext_interval = 1.0 / e.cfg.external_rate
        with ThreadPoolExecutor(max_workers=e.cfg.concurrency, thread_name_prefix="wcp-linkcheck") as pool:
            futs: dict[Future, tuple] = {}
            it = iter(todo)
            while True:
                if e._cancelled():
                    break
                while len(futs) < e.cfg.concurrency * 2:
                    nxt = next(it, None)
                    if nxt is None:
                        break
                    if not nxt[2]:
                        host = host_of(nxt[0])
                        if host not in e.pacer.intervals:
                            e.pacer.set_interval(host, ext_interval)
                    futs[pool.submit(self._check, *nxt)] = nxt
                if not futs:
                    break
                fin, _ = wait(list(futs), timeout=0.5, return_when=FIRST_COMPLETED)
                for f in fin:
                    futs.pop(f)
                    row = f.result()
                    if row is not None:
                        batch.append(row)
                        checked += 1
                if len(batch) >= 50:
                    self._save(batch)
                    batch = []
                e._progress("check_links")
            for f in list(futs):
                row = f.result()
                if row is not None:
                    batch.append(row)
        self._save(batch)
        return {"checked": checked}

    def _row(self, url: str, h: str, internal: bool, method: str, status: int | None, category: str, error: str,
             final: str, chain: list, ms: float | None) -> dict:
        return {"crawl_id": self.e.crawl_id, "url": url, "url_hash": h, "internal": internal, "method": method,
                "status": status, "category": category or "", "error": (error or "")[:2000],
                "final_url": final or url, "redirect_chain": chain or [], "response_ms": ms, "checked_at": utcnow()}

    def _check(self, url: str, h: str, internal: bool) -> dict | None:
        e = self.e
        if e.cancel.is_set():
            return None
        try:
            e.client.check_scope(url)
        except ScopeError as ex:
            return self._row(url, h, internal, "", None, "scope_blocked", str(ex)[:500], url, [], None)
        if e.cfg.respect_robots:
            if not e.robots.allowed(url):
                return self._row(url, h, internal, "", None, "robots_disallowed", "disallowed by robots.txt", url,
                                 [], None)
        r = e.fetcher.fetch(url, method="HEAD")
        method = "HEAD"
        if r.category == "cancelled":
            return None
        if (r.status in (400, 403, 404, 405, 429, 500, 501, 502, 503) or (r.status is None and r.category in (
                "connection_error", "error"))) and r.category not in ("scope_blocked",):
            r2 = e.fetcher.fetch(url, method="GET")
            if r2.category != "cancelled":
                r, method = r2, "GET"
        return self._row(url, h, internal, method, r.status, r.category, r.error, r.final_url, r.chain, r.elapsed_ms)

    def _save(self, rows: list[dict]) -> None:
        if rows:
            with self.e.db.session_scope() as s:
                upsert_ignore(self.e.db, CrawlLinkCheck, rows, ["crawl_id", "url_hash"], s)
