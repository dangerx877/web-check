"""Crawl reports, crawl-to-crawl diffs and export rows (computed from stored data)."""

from __future__ import annotations

import difflib
import zlib
from collections import Counter, defaultdict
from typing import Any

from sqlalchemy import select

from .dedupe import MIN_WORDS_FOR_SIMHASH, from_signed64, group_pairs, hamming, near_duplicate_pairs
from .engine import BROKEN
from .models import Crawl, CrawlLink, CrawlLinkCheck, CrawlPage, CrawlSite, CrawlSitemapEntry

PAGE_COLS = (CrawlPage.id, CrawlPage.url, CrawlPage.url_hash, CrawlPage.depth, CrawlPage.via, CrawlPage.status,
             CrawlPage.error_category, CrawlPage.error, CrawlPage.final_url, CrawlPage.redirect_chain,
             CrawlPage.response_ms, CrawlPage.content_type, CrawlPage.content_length, CrawlPage.title,
             CrawlPage.meta_description, CrawlPage.lang, CrawlPage.word_count, CrawlPage.content_hash,
             CrawlPage.simhash, CrawlPage.indexable, CrawlPage.followed, CrawlPage.canonical, CrawlPage.data,
             CrawlPage.fetched_at)


def _iso(v: Any) -> str | None:
    return v.isoformat() if v is not None else None


def crawl_summary(c: Crawl, host: str) -> dict[str, Any]:
    dur = (c.finished_at - c.started_at).total_seconds() if c.finished_at and c.started_at else None
    return {"id": c.id, "site": host, "site_id": c.site_id, "profile_id": c.profile_id, "job_id": c.job_id,
            "status": c.status, "name": (c.config or {}).get("name", ""), "seeds": (c.config or {}).get("seeds", []),
            "started_by": c.started_by, "created_at": _iso(c.created_at), "started_at": _iso(c.started_at),
            "finished_at": _iso(c.finished_at), "duration_s": dur, "stats": c.stats or {}, "error": c.error,
            "robots_override": c.robots_override, "config": c.config or {}}


def load_pages(db: Any, crawl_id: int) -> list[Any]:
    with db.session_scope(readonly=True) as s:
        return s.execute(select(*PAGE_COLS).where(CrawlPage.crawl_id == crawl_id).order_by(CrawlPage.id)).all()


def _content_pages(pages: list[Any]) -> list[Any]:
    return [p for p in pages if p.status == 200 and p.content_hash]


def duplicates(pages: list[Any], threshold: int = 3, limit: int = 1000) -> dict[str, list]:
    cp = _content_pages(pages)
    by_hash: dict[str, list[str]] = defaultdict(list)
    for p in cp:
        if p.word_count > 0:
            by_hash[p.content_hash].append(p.url)
    exact = [{"content_hash": h, "urls": sorted(u)} for h, u in by_hash.items() if len(u) > 1]
    exact.sort(key=lambda g: (-len(g["urls"]), g["urls"][0]))
    rep = {}
    for p in cp:
        if p.word_count >= MIN_WORDS_FOR_SIMHASH and p.content_hash not in rep:
            rep[p.content_hash] = p
    items = [(p.url, from_signed64(p.simhash)) for p in rep.values()]
    pairs = near_duplicate_pairs(items, threshold)
    groups = group_pairs(pairs)
    member = {u: i for i, g in enumerate(groups) for u in g}
    max_d = [0] * len(groups)
    for a, b, d in pairs:                 # one pass (was: every pair checked against every group)
        gi = member.get(a)
        if gi is not None and member.get(b) == gi:
            max_d[gi] = max(max_d[gi], d)
    near = [{"urls": g, "max_distance": max_d[i]} for i, g in enumerate(groups)]

    def grouped(attr: str) -> list[dict]:
        m: dict[str, list[str]] = defaultdict(list)
        for p in cp:
            v = (getattr(p, attr) or "").strip()
            if v:
                m[v].append(p.url)
        out = [{attr if attr != "meta_description" else "description": k, "urls": sorted(v)}
               for k, v in m.items() if len(v) > 1]
        return sorted(out, key=lambda g: -len(g["urls"]))[:limit]

    return {"exact": exact[:limit], "near": near[:limit], "titles": grouped("title"),
            "descriptions": grouped("meta_description"), "pairs": [
                {"a": a, "b": b, "distance": d} for a, b, d in pairs[:limit]]}


def seo_issues(pages: list[Any], dup: dict[str, list], limit: int = 5000) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    dup_titles = {u for g in dup["titles"] for u in g["urls"]}
    dup_desc = {u for g in dup["descriptions"] for u in g["urls"]}

    def add(url: str, issue: str, severity: str, detail: str = "") -> None:
        if len(out) < limit:
            out.append({"url": url, "issue": issue, "severity": severity, "detail": detail})

    for p in pages:
        if p.status == 429 or p.error_category == "rate_limited":
            add(p.url, "rate_limited", "info", "HTTP 429: the server throttled the crawler; lower the rate")
        elif p.status is not None and p.status >= 400:
            add(p.url, "http_error", "high", f"HTTP {p.status}")
        elif p.error_category and p.status is None:
            add(p.url, "fetch_error", "high", f"{p.error_category}: {p.error[:200]}")
        if p.status != 200 or not p.content_hash:
            continue
        d = p.data or {}
        if not p.title:
            add(p.url, "missing_title", "medium")
        elif len(p.title) > 60:
            add(p.url, "title_too_long", "low", f"{len(p.title)} characters")
        elif len(p.title) < 10:
            add(p.url, "title_too_short", "low", f"{len(p.title)} characters")
        if p.url in dup_titles:
            add(p.url, "duplicate_title", "low", p.title[:200])
        if not p.meta_description:
            add(p.url, "missing_meta_description", "low")
        elif len(p.meta_description) > 160:
            add(p.url, "meta_description_too_long", "low", f"{len(p.meta_description)} characters")
        if p.url in dup_desc:
            add(p.url, "duplicate_meta_description", "low")
        h1 = d.get("h1_count", 0)
        if h1 == 0:
            add(p.url, "missing_h1", "low")
        elif h1 > 1:
            add(p.url, "multiple_h1", "info", f"{h1} h1 elements")
        if d.get("images_missing_alt_count"):
            add(p.url, "images_missing_alt", "medium", f"{d['images_missing_alt_count']} image(s): " +
                ", ".join(d.get("images_missing_alt", [])[:5]))
        if not p.lang:
            add(p.url, "missing_lang", "low")
        if not d.get("viewport"):
            add(p.url, "missing_viewport", "info")
        if not p.indexable:
            add(p.url, "noindex", "info", d.get("meta_robots") or d.get("x_robots_tag", ""))
        if p.canonical and p.canonical != p.url:
            add(p.url, "canonical_elsewhere", "info", p.canonical)
        if p.word_count < 100:
            add(p.url, "thin_content", "info", f"{p.word_count} words")
        if d.get("jsonld_errors"):
            add(p.url, "invalid_structured_data", "medium", "; ".join(d["jsonld_errors"][:3]))
        if d.get("mixed_content"):
            add(p.url, "mixed_content", "high", ", ".join(d["mixed_content"][:5]))
        if d.get("insecure_links"):
            add(p.url, "insecure_links", "low", f"{len(d['insecure_links'])} http:// link(s)")
    return out


def build_report(db: Any, crawl_id: int, limit: int = 1000) -> dict[str, Any]:
    with db.session_scope(readonly=True) as s:
        c = s.get(Crawl, crawl_id)
        if c is None:
            raise KeyError(f"crawl {crawl_id} not found")
        host = s.get(CrawlSite, c.site_id).host
        checks = s.execute(select(CrawlLinkCheck).where(CrawlLinkCheck.crawl_id == crawl_id)).scalars().all()
        link_count = s.execute(select(CrawlLink.internal, CrawlLink.kind).where(CrawlLink.crawl_id == crawl_id)).all()
        sm_entries = s.execute(select(CrawlSitemapEntry.loc, CrawlSitemapEntry.url_hash, CrawlSitemapEntry.problems,
                                      CrawlSitemapEntry.sitemap_url)
                               .where(CrawlSitemapEntry.crawl_id == crawl_id)).all()
        broken_checks = [k for k in checks if k.category in BROKEN]
        sources: dict[str, list[dict]] = defaultdict(list)
        if broken_checks:
            hashes = [k.url_hash for k in broken_checks]
            for i in range(0, len(hashes), 500):
                for r in s.execute(select(CrawlLink.target_hash, CrawlLink.source_url, CrawlLink.anchor,
                                          CrawlLink.kind).where(CrawlLink.crawl_id == crawl_id,
                                                                CrawlLink.target_hash.in_(hashes[i:i + 500]))):
                    if len(sources[r.target_hash]) < 50:
                        sources[r.target_hash].append({"url": r.source_url, "anchor": r.anchor, "kind": r.kind})
        linked = {h for (h,) in s.execute(select(CrawlLink.target_hash).where(
            CrawlLink.crawl_id == crawl_id, CrawlLink.kind == "a").distinct())}
        cfg = c.config or {}
        summary_crawl = crawl_summary(c, host)
    pages = load_pages(db, crawl_id)
    dup = duplicates(pages, int(cfg.get("near_dup_threshold", 3)), limit)
    issues = seo_issues(pages, dup)
    broken = [{"url": k.url, "status": k.status, "category": k.category, "error": k.error, "internal": k.internal,
               "method": k.method, "final_url": k.final_url, "sources": sources.get(k.url_hash, []),
               "source_count": len(sources.get(k.url_hash, []))} for k in broken_checks]
    broken.sort(key=lambda b: (not b["internal"], b["url"]))
    redirects = []
    seen_r = set()
    for p in pages:
        if p.redirect_chain:
            seen_r.add(p.url)
            redirects.append({"url": p.url, "final_url": p.final_url, "hops": len(p.redirect_chain),
                              "chain": p.redirect_chain, "category": p.error_category,
                              "loop": p.error_category == "redirect_loop", "source": "page"})
    for k in checks:
        if k.redirect_chain and k.url not in seen_r:
            redirects.append({"url": k.url, "final_url": k.final_url, "hops": len(k.redirect_chain),
                              "chain": k.redirect_chain, "category": k.category,
                              "loop": k.category == "redirect_loop", "source": "link_check"})
    by_hash = {p.url_hash: p for p in pages}
    sm_hashes = {e.url_hash for e in sm_entries if e.url_hash}
    orphans, non200, noindex_sm = [], [], []
    for e in sm_entries:
        if not e.url_hash or e.problems:
            continue
        p = by_hash.get(e.url_hash)
        if e.url_hash not in linked:
            orphans.append(e.loc)
        if p is not None and p.status is not None and p.status != 200:
            non200.append({"url": e.loc, "status": p.status})
        if p is not None and not p.indexable:
            noindex_sm.append(e.loc)
    missing = [p.url for p in pages if p.status == 200 and p.content_hash and p.indexable and p.via != "sitemap"
               and p.url_hash not in sm_hashes] if sm_entries else []
    disallowed = set((c_stats := summary_crawl["stats"]).get("robots_blocked_sample", []))
    types: Counter = Counter()
    sd_pages = []
    for p in pages:
        d = p.data or {}
        t = d.get("structured_types") or []
        types.update(t)
        if t or d.get("opengraph") or d.get("twitter") or d.get("jsonld_errors"):
            sd_pages.append({"url": p.url, "types": t, "jsonld": len(d.get("jsonld") or []),
                             "microdata": len(d.get("microdata") or []), "rdfa": len(d.get("rdfa") or []),
                             "opengraph": d.get("opengraph") or {}, "twitter": d.get("twitter") or {},
                             "errors": d.get("jsonld_errors") or []})
    status_counts = Counter(str(p.status) if p.status is not None else (p.error_category or "error") for p in pages)
    content = _content_pages(pages)
    rts = [p.response_ms for p in pages if p.response_ms is not None]
    summary = {
        "pages": len(pages), "html_pages": len(content), "indexable": sum(1 for p in content if p.indexable),
        "status_counts": dict(status_counts), "errors": sum(1 for p in pages if p.error_category in BROKEN),
        "avg_response_ms": round(sum(rts) / len(rts), 1) if rts else None,
        "links": len(link_count), "internal_links": sum(1 for x in link_count if x.internal),
        "external_links": sum(1 for x in link_count if not x.internal), "links_checked": len(checks),
        "broken_links": len(broken), "redirects": len(redirects),
        "exact_duplicate_groups": len(dup["exact"]), "near_duplicate_groups": len(dup["near"]),
        "sitemap_urls": len(sm_entries), "sitemap_orphans": len(orphans), "issues": len(issues),
        "words": sum(p.word_count for p in content), "robots_blocked": c_stats.get("robots_blocked", 0),
    }
    return {
        "crawl": summary_crawl, "summary": summary, "robots": _robots(db, crawl_id),
        "broken_links": broken[:limit], "redirects": redirects[:limit], "duplicates": dup,
        "sitemaps": {**(_sitemaps(db, crawl_id)), "orphans": orphans[:limit], "missing_from_sitemap": missing[:limit],
                     "invalid_entries": [{"loc": e.loc, "sitemap": e.sitemap_url, "problems": e.problems}
                                         for e in sm_entries if e.problems][:limit],
                     "non_200": non200[:limit], "noindex": noindex_sm[:limit],
                     "disallowed": sorted(e.loc for e in sm_entries if e.loc in disallowed)[:limit]},
        "structured_data": {"types": dict(types.most_common()), "pages": sd_pages[:limit]},
        "seo_issues": issues[:limit * 5],
        "insecure": {"mixed_content": [{"url": p.url, "resources": (p.data or {}).get("mixed_content")}
                                       for p in pages if (p.data or {}).get("mixed_content")][:limit],
                     "http_links": [{"url": p.url, "links": (p.data or {}).get("insecure_links")}
                                    for p in pages if (p.data or {}).get("insecure_links")][:limit]},
    }


def _robots(db: Any, crawl_id: int) -> dict:
    with db.session_scope(readonly=True) as s:
        return dict(s.get(Crawl, crawl_id).robots or {})


def _sitemaps(db: Any, crawl_id: int) -> dict:
    with db.session_scope(readonly=True) as s:
        d = dict(s.get(Crawl, crawl_id).sitemaps or {})
    d.pop("done", None)
    return d


def page_text(db: Any, crawl_id: int, url_h: str) -> str | None:
    with db.session_scope(readonly=True) as s:
        z = s.execute(select(CrawlPage.text_z).where(CrawlPage.crawl_id == crawl_id, CrawlPage.url_hash == url_h)
                      ).scalar_one_or_none()
    return zlib.decompress(z).decode("utf-8", "replace") if z else None


def diff_crawls(db: Any, a: int, b: int, max_diffs: int = 200, max_lines: int = 400) -> dict[str, Any]:
    """Compare crawl ``a`` (older) with ``b`` (newer)."""
    pa = {p.url_hash: p for p in load_pages(db, a)}
    pb = {p.url_hash: p for p in load_pages(db, b)}
    added = sorted(pb[h].url for h in pb.keys() - pa.keys())
    removed = sorted(pa[h].url for h in pa.keys() - pb.keys())
    changed = []
    for h in sorted(pa.keys() & pb.keys(), key=lambda k: pb[k].url):
        x, y = pa[h], pb[h]
        fields = []
        if x.status != y.status:
            fields.append("status")
        if (x.title or "") != (y.title or ""):
            fields.append("title")
        if (x.meta_description or "") != (y.meta_description or ""):
            fields.append("meta_description")
        if x.content_hash and y.content_hash and x.content_hash != y.content_hash:
            fields.append("content")
        if (x.final_url or "") != (y.final_url or ""):
            fields.append("redirect")
        if not fields:
            continue
        ch: dict[str, Any] = {"url": y.url, "changed": fields, "status_a": x.status, "status_b": y.status,
                              "title_a": x.title, "title_b": y.title, "words_a": x.word_count,
                              "words_b": y.word_count, "diff": ""}
        if "content" in fields and x.simhash is not None and y.simhash is not None:
            # SimHash distance (0-64): small values are cosmetic edits (dates, counters), large are rewrites
            dist = hamming(from_signed64(x.simhash), from_signed64(y.simhash))
            ch["content_distance"] = dist
            ch["minor"] = dist <= 3 and min(x.word_count or 0, y.word_count or 0) >= MIN_WORDS_FOR_SIMHASH
        if "content" in fields and len(changed) < max_diffs:
            ta, tb = page_text(db, a, h) or "", page_text(db, b, h) or ""
            lines = list(difflib.unified_diff(ta.splitlines(), tb.splitlines(), fromfile=f"crawl {a}",
                                              tofile=f"crawl {b}", lineterm="", n=2))
            if len(lines) > max_lines:
                lines = lines[:max_lines] + [f"… ({len(lines) - max_lines} more lines)"]
            ch["diff"] = "\n".join(lines)[:50_000]
        changed.append(ch)
    return {"a": a, "b": b, "added": added, "removed": removed, "changed": changed,
            "summary": {"added": len(added), "removed": len(removed), "changed": len(changed),
                        "minor_changes": sum(1 for c in changed if c.get("minor")),
                        "unchanged": len(pa.keys() & pb.keys()) - len(changed)}}


EXPORT_KINDS = ("pages", "links", "broken_links", "redirects", "duplicates", "issues", "sitemap",
                "structured_data", "link_checks")


def export_rows(db: Any, crawl_id: int, kind: str) -> list[dict[str, Any]]:
    """Flat rows (scalar values only) for CSV/Excel/JSON exporters."""
    if kind not in EXPORT_KINDS:
        raise ValueError(f"unknown export kind {kind!r}; choose from {', '.join(EXPORT_KINDS)}")
    if kind == "pages":
        return [{"url": p.url, "status": p.status, "error": p.error_category, "depth": p.depth, "via": p.via,
                 "final_url": p.final_url, "content_type": p.content_type, "content_length": p.content_length,
                 "response_ms": p.response_ms, "title": p.title, "meta_description": p.meta_description,
                 "lang": p.lang, "word_count": p.word_count, "indexable": p.indexable, "canonical": p.canonical,
                 "h1_count": (p.data or {}).get("h1_count"),
                 "images_missing_alt": (p.data or {}).get("images_missing_alt_count"),
                 "structured_types": " | ".join((p.data or {}).get("structured_types") or []),
                 "content_hash": p.content_hash, "fetched_at": _iso(p.fetched_at)} for p in load_pages(db, crawl_id)]
    if kind in ("links", "link_checks"):
        with db.session_scope(readonly=True) as s:
            if kind == "links":
                return [{"source": r.source_url, "target": r.target_url, "kind": r.kind, "anchor": r.anchor,
                         "rel": r.rel, "internal": r.internal, "nofollow": r.nofollow}
                        for r in s.execute(select(CrawlLink).where(CrawlLink.crawl_id == crawl_id)).scalars()]
            return [{"url": r.url, "internal": r.internal, "method": r.method, "status": r.status,
                     "category": r.category, "error": r.error, "final_url": r.final_url,
                     "hops": len(r.redirect_chain or []), "response_ms": r.response_ms}
                    for r in s.execute(select(CrawlLinkCheck).where(CrawlLinkCheck.crawl_id == crawl_id)).scalars()]
    if kind == "sitemap":
        with db.session_scope(readonly=True) as s:
            return [{"sitemap": r.sitemap_url, "loc": r.loc, "lastmod": r.lastmod, "changefreq": r.changefreq,
                     "priority": r.priority, "problems": " | ".join(r.problems or [])}
                    for r in s.execute(select(CrawlSitemapEntry).where(CrawlSitemapEntry.crawl_id == crawl_id))
                    .scalars()]
    rep = build_report(db, crawl_id, limit=100_000)
    if kind == "broken_links":
        return [{"url": b["url"], "status": b["status"], "category": b["category"], "error": b["error"],
                 "internal": b["internal"], "source_count": b["source_count"],
                 "sources": " | ".join(s["url"] for s in b["sources"])} for b in rep["broken_links"]]
    if kind == "redirects":
        return [{"url": r["url"], "final_url": r["final_url"], "hops": r["hops"], "loop": r["loop"],
                 "category": r["category"], "chain": " -> ".join(f"{h['status']} {h['url']}" for h in r["chain"])}
                for r in rep["redirects"]]
    if kind == "duplicates":
        d = rep["duplicates"]
        out = [{"type": "exact", "group": i, "urls": " | ".join(g["urls"]), "count": len(g["urls"]), "detail": ""}
               for i, g in enumerate(d["exact"], 1)]
        out += [{"type": "near", "group": i, "urls": " | ".join(g["urls"]), "count": len(g["urls"]),
                 "detail": f"max distance {g['max_distance']}"} for i, g in enumerate(d["near"], 1)]
        out += [{"type": "title", "group": i, "urls": " | ".join(g["urls"]), "count": len(g["urls"]),
                 "detail": g["title"]} for i, g in enumerate(d["titles"], 1)]
        return out
    if kind == "issues":
        return rep["seo_issues"]
    return [{"url": p["url"], "types": " | ".join(p["types"]), "jsonld": p["jsonld"], "microdata": p["microdata"],
             "rdfa": p["rdfa"], "opengraph": bool(p["opengraph"]), "twitter": bool(p["twitter"]),
             "errors": " | ".join(p["errors"])} for p in rep["structured_data"]["pages"]]
