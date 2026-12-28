"""Story clustering: group syndicated copies and near-duplicates under one cluster_id (contract §6).

`assign(story, recent_stories) -> cluster_id` is what the core calls. `decide()` returns the full decision (relation
"new" | "update" | "duplicate" | "syndicated", the matched story and the cluster's primary) for callers that need it.

A story joins an existing cluster when any of these holds:
1. Same provider and provider_story_id                         -> "update" (a revision: record updated_at, not a copy)
2. Same canonical URL (tracking params, www., fragment, trailing slash removed):
   same provider -> "update"; different provider -> "duplicate"
3. Normalised headline similarity with time proximity          -> "syndicated"
     exact normalised headline         within 72 h
     similarity >= 0.85                within 48 h
     similarity >= 0.72                within 6 h
   and never when the headlines carry different numbers ("CPI rose 0.3%" vs "0.4%"), never between two filings,
   never between two different items of one provider+publisher (a publisher does not syndicate to itself;
   aggregators such as GDELT carry many publishers),
   never for very short headlines (< 4 tokens) unless identical.
Time proximity uses published_at; a date-only (precision "day") stamp spans its whole UTC day.
Late duplicates (received hours/days later) still join because proximity is measured on published_at.
The primary of a cluster is the copy with the earliest first_received_at (ties: earliest published_at, then id).

Stories may be dataclasses, objects or dicts with the contract §6 field names; RawStory also works.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_TRACKING = re.compile(r"^(utm_.*|fbclid|gclid|dclid|msclkid|mc_[ce]id|cmpid|cmp|ref|ref_src|src|source|"
                       r"ocid|guccounter|ito|yptr|taid|ncid|soc_src|soc_trk|feedtype|rss|partner)$", re.I)
_PUBLISHER_TAIL = re.compile(r"\s+[-|–—:]\s+[^-|–—:]{2,40}$")
_STOP = frozenset("a an the of to in on for and or as at by with from is are was were be its it this that".split())
_NUM = re.compile(r"\d+(?:[.,]\d+)?%?")

EXACT_WINDOW = dt.timedelta(hours=72)
HIGH_WINDOW = dt.timedelta(hours=48)
LOW_WINDOW = dt.timedelta(hours=6)
HIGH_SIM = 0.85
LOW_SIM = 0.72


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _as_dt(v: Any) -> dt.datetime | None:
    if isinstance(v, dt.datetime):
        return v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)
    if isinstance(v, str):
        try:
            d = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            return None
    return None


def _stamp(story: Any) -> tuple[dt.datetime | None, str]:
    p = _get(story, "published_at")
    if p is None:
        return None, "second"
    utc = _as_dt(_get(p, "utc"))
    return utc, str(_get(p, "precision", "second") or "second")


def _interval(story: Any) -> tuple[dt.datetime, dt.datetime] | None:
    utc, precision = _stamp(story)
    if utc is None:
        utc = _as_dt(_get(story, "first_received_at"))
        precision = "millisecond"
        if utc is None:
            return None
    if precision == "day":
        start = utc.replace(hour=0, minute=0, second=0, microsecond=0)
        return start, start + dt.timedelta(days=1)
    return utc, utc


def _gap(a: Any, b: Any) -> dt.timedelta | None:
    ia, ib = _interval(a), _interval(b)
    if ia is None or ib is None:
        return None
    if ia[1] < ib[0]:
        return ib[0] - ia[1]
    if ib[1] < ia[0]:
        return ia[0] - ib[1]
    return dt.timedelta(0)


def canonical_url(url: str | None) -> str | None:
    if not url:
        return None
    try:
        p = urlsplit(url.strip())
    except ValueError:
        return None
    host = (p.hostname or "").lower().rstrip(".")
    if host.startswith(("www.", "m.", "amp.")):
        host = host.split(".", 1)[1]
    path = re.sub(r"/(amp|index\.html?)/?$", "/", p.path or "/")
    path = path.rstrip("/") or "/"
    query = urlencode(sorted((k, v) for k, v in parse_qsl(p.query, keep_blank_values=False) if not _TRACKING.match(k)))
    return urlunsplit(("https", host, path, query, ""))


def normalize_headline(h: str | None) -> str:
    s = unicodedata.normalize("NFKC", h or "")
    s = _PUBLISHER_TAIL.sub("", s)          # "... - Reuters", "... | Benzinga"
    s = s.lower().replace("’", "'")
    s = re.sub(r"^(update\s*\d*|exclusive|breaking|wrapup\s*\d*|corrected|refile)\s*[-:]\s*", "", s)
    s = re.sub(r"[^\w%.\s]", " ", s)
    s = re.sub(r"(?<!\d)\.|\.(?!\d)", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def _tokens(norm: str) -> list[str]:
    return [t for t in norm.split() if t not in _STOP]


def similarity(a: str | None, b: str | None) -> float:
    na, nb = normalize_headline(a), normalize_headline(b)
    if not na or not nb:
        return 0.0
    if na == nb:
        return 1.0
    ta, tb = set(_tokens(na)), set(_tokens(nb))
    jac = len(ta & tb) / len(ta | tb) if ta | tb else 0.0
    seq = SequenceMatcher(None, " ".join(_tokens(na)), " ".join(_tokens(nb)), autojunk=False).ratio()
    return max(jac, seq)


def _numbers(h: str | None) -> set[str]:
    return set(_NUM.findall(normalize_headline(h)))


@dataclass(frozen=True)
class ClusterDecision:
    cluster_id: str
    relation: str                 # new | update | duplicate | syndicated
    matched_story_id: str | None
    primary_story_id: str | None
    score: float


def new_cluster_id(story: Any) -> str:
    sid = _get(story, "story_id")
    if sid:
        return str(sid)
    basis = f"{_get(story, 'provider')}|{_get(story, 'provider_story_id')}|{canonical_url(_get(story, 'url'))}"
    return "c_" + hashlib.sha256(basis.encode()).hexdigest()[:24]


def _syndication_score(story: Any, other: Any) -> float:
    if _get(story, "kind") == "filing" and _get(other, "kind") == "filing":
        return 0.0
    if (_get(story, "provider") == _get(other, "provider")
            and _get(story, "publisher") == _get(other, "publisher")
            and _get(story, "provider_story_id") != _get(other, "provider_story_id")):
        return 0.0
    ha, hb = _get(story, "headline"), _get(other, "headline")
    if _numbers(ha) != _numbers(hb):
        return 0.0
    gap = _gap(story, other)
    if gap is None:
        return 0.0
    na, nb = normalize_headline(ha), normalize_headline(hb)
    if na and na == nb:
        return 1.0 if gap <= EXACT_WINDOW else 0.0
    if min(len(_tokens(na)), len(_tokens(nb))) < 4:
        return 0.0
    sim = similarity(ha, hb)
    if (sim >= HIGH_SIM and gap <= HIGH_WINDOW) or (sim >= LOW_SIM and gap <= LOW_WINDOW):
        return sim
    return 0.0


def primary_of(stories: Iterable[Any]) -> Any | None:
    far = dt.datetime.max.replace(tzinfo=dt.timezone.utc)

    def key(s: Any):
        fr = _as_dt(_get(s, "first_received_at")) or far
        pub = _stamp(s)[0] or far
        return fr, pub, str(_get(s, "story_id") or "")
    lst = list(stories)
    return min(lst, key=key) if lst else None


def decide(story: Any, recent_stories: Iterable[Any]) -> ClusterDecision:
    recent = [r for r in recent_stories if r is not story and _get(r, "cluster_id")]
    prov, pid = _get(story, "provider"), _get(story, "provider_story_id")
    curl = canonical_url(_get(story, "url"))

    def finish(match: Any, relation: str, score: float) -> ClusterDecision:
        cid = str(_get(match, "cluster_id"))
        members = [r for r in recent if str(_get(r, "cluster_id")) == cid] + [story]
        prim = primary_of(members)
        return ClusterDecision(cid, relation, _get(match, "story_id"), _get(prim, "story_id"), score)

    for r in recent:
        if prov and pid and _get(r, "provider") == prov and _get(r, "provider_story_id") == pid:
            return finish(r, "update", 1.0)
    if curl:
        for r in recent:
            if canonical_url(_get(r, "url")) == curl:
                return finish(r, "update" if _get(r, "provider") == prov else "duplicate", 1.0)
    best, best_score = None, 0.0
    for r in recent:
        sc = _syndication_score(story, r)
        if sc > best_score:
            best, best_score = r, sc
    if best is not None:
        return finish(best, "syndicated", best_score)
    return ClusterDecision(new_cluster_id(story), "new", None, _get(story, "story_id"), 0.0)


def assign(story: Any, recent_stories: Iterable[Any]) -> str:
    """Return the cluster_id for `story` given recently stored stories (each carrying cluster_id)."""
    return decide(story, recent_stories).cluster_id


def is_revision(story: Any, existing: Any) -> bool:
    """True when `story` is a new version of `existing` (same provider item or same provider+URL): the core should
    append the revision time to existing.updated_at instead of storing another copy."""
    if _get(story, "provider") != _get(existing, "provider"):
        return False
    if _get(story, "provider_story_id") and _get(story, "provider_story_id") == _get(existing, "provider_story_id"):
        return True
    cu = canonical_url(_get(story, "url"))
    return cu is not None and cu == canonical_url(_get(existing, "url"))
