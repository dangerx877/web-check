"""Data access for stories, coverage, instruments and the bar/quote caches. Parameterized SQL only."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import sqlite3
import unicodedata
from dataclasses import asdict, dataclass, field, is_dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

from . import timeutil
from .db import Database
from .errors import invalid
from .secretstore import get_secret

log = logging.getLogger("minutelens.store")

HEADLINE_MAX, SUMMARY_MAX, URL_MAX = 500, 4000, 2048
CLUSTER_WINDOW_MS = 72 * 3600 * 1000


# ---- untrusted text / URL hygiene (prefer the news-feed helpers when present) --------------------------------
def _fallback_clean(raw: object, limit: int) -> str:
    import html
    import re
    s = html.unescape(re.sub(r"<[^>]{0,500}>", " ", str(raw or "")[: limit * 20]))
    s = "".join(ch for ch in s if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Co", "Cn"))
    return unicodedata.normalize("NFC", " ".join(s.split()))[:limit]


def _fallback_url(raw: object) -> str | None:
    if not isinstance(raw, str) or len(raw) > URL_MAX or any(c.isspace() or ord(c) < 32 for c in raw):
        return None
    try:
        u = urlsplit(raw)
        port = u.port
    except ValueError:
        return None
    if u.scheme != "https" or not u.hostname or u.username or u.password or port not in (None, 443):
        return None
    try:
        ipaddress.ip_address(u.hostname.strip("[]"))
        return None
    except ValueError:
        pass
    return raw


try:  # news-feed's implementations (HTML parser based, SR-13/SR-14)
    from .providers.news.text import clean_headline as _clean_headline  # type: ignore
    from .providers.news.text import clean_summary as _clean_summary  # type: ignore
    from .providers.news.text import validate_url as _validate_url  # type: ignore
except Exception:  # noqa: BLE001
    def _clean_headline(raw: object) -> str:
        return _fallback_clean(raw, HEADLINE_MAX)

    def _clean_summary(raw: object) -> str | None:
        return _fallback_clean(raw, SUMMARY_MAX) or None

    _validate_url = _fallback_url


def clean_headline(raw: object) -> str:
    return _clean_headline(raw)[:HEADLINE_MAX]


def clean_summary(raw: object) -> str | None:
    s = _clean_summary(raw)
    return s[:SUMMARY_MAX] if s else None


def validate_url(raw: object) -> str | None:
    try:
        return _validate_url(raw)
    except Exception:  # noqa: BLE001
        return None


# ---- optional matching / clustering (news-feed) ----------------------------------------------------------------
def _matching():
    try:
        from . import matching
        return matching
    except Exception:  # noqa: BLE001
        return None


def _clustering():
    try:
        from . import clustering
        return clustering
    except Exception:  # noqa: BLE001
        return None


def _obj_to_dict(o: Any) -> dict[str, Any]:
    if isinstance(o, dict):
        return o
    if is_dataclass(o):
        return asdict(o)
    return dict(vars(o))


def story_id_for(provider: str, provider_story_id: str) -> str:
    return "st_" + hashlib.sha256(f"{provider}\x1f{provider_story_id}".encode()).hexdigest()[:24]


# ---- stories --------------------------------------------------------------------------------------------------
class StoryStore:
    def __init__(self, db: Database):
        self.db = db
        key = get_secret("MINUTELENS_CURSOR_KEY")
        self._cursor_key = key.encode() if key else secrets.token_bytes(32)
        self.dropped_invalid = 0
        # Called with (raw, links) after matching; the universe uses it to add SEC-directory links and venue notes.
        self.link_hook: Any = None

    # instruments (universe for matching)
    def upsert_instruments(self, instruments: Iterable[Any], now_ms: int,
                           extra: dict[str, dict[str, Any]] | None = None) -> None:
        """Insert or update instruments. Fields the new record lacks (cik, aliases, name, sector, industry, figi) and
        the universe's metadata (mic_source, sec_exchange, sec_listed) are kept from the stored record (QA-03)."""
        items = []
        for inst in instruments:
            d = _obj_to_dict(inst)
            d["aliases"] = list(d.get("aliases") or [])
            items.append(d)
        if not items:
            return
        old = self.instruments_by_id([d["instrument_id"] for d in items])
        rows = []
        for d in items:
            prev = old.get(d["instrument_id"]) or {}
            for k in ("cik", "name", "sector", "industry", "figi"):
                if not d.get(k) and prev.get(k):
                    d[k] = prev[k]
            if not d["aliases"] and prev.get("aliases"):
                d["aliases"] = list(prev["aliases"])
            for k in ("sec_exchange", "sec_listed"):
                if k in prev:
                    d.setdefault(k, prev[k])
            if extra and d["instrument_id"] in extra:
                d.update(extra[d["instrument_id"]])
            else:
                d["mic_source"] = "price_provider"     # the price provider's listing data names the venue
            rows.append((d["instrument_id"], json.dumps(d, default=str), now_ms))
        with self.db.tx() as c:
            c.executemany("INSERT INTO instruments(instrument_id, json, updated_ms) VALUES (?,?,?) "
                          "ON CONFLICT(instrument_id) DO UPDATE SET json=excluded.json, updated_ms=excluded.updated_ms",
                          rows)

    def instruments_by_id(self, ids: list[str]) -> dict[str, dict[str, Any]]:
        if not ids:
            return {}
        out: dict[str, dict[str, Any]] = {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            ph = ",".join("?" * len(chunk))
            for r in self.db.all(f"SELECT instrument_id, json FROM instruments WHERE instrument_id IN ({ph})",  # noqa: S608
                                 tuple(chunk)):
                out[r["instrument_id"]] = json.loads(r["json"])
        return out

    def instrument_meta(self, ids: list[str]) -> dict[str, dict[str, Any]]:
        return {k: {m: v.get(m) for m in ("mic_source", "sec_exchange", "sec_listed")}
                for k, v in self.instruments_by_id(list(dict.fromkeys(ids))).items()}

    def instruments(self) -> list[Any]:
        from .providers.base import Instrument
        out = []
        for r in self.db.all("SELECT json FROM instruments"):
            d = json.loads(r["json"])
            d["aliases"] = tuple(d.get("aliases") or ())
            try:
                out.append(Instrument(**{k: v for k, v in d.items() if k in Instrument.__dataclass_fields__}))
            except TypeError:
                continue
        return out

    def known_instrument_ids(self) -> set[str]:
        return {r["instrument_id"] for r in self.db.all("SELECT instrument_id FROM instruments")}

    # ingestion
    def ingest(self, raw: Any, now_ms: int) -> tuple[dict[str, Any] | None, bool]:
        """Store a RawStory. Returns (story json, is_new). first_received_at is stamped only the first time the
        backend sees (provider, provider_story_id) and is never changed afterwards."""
        provider = str(getattr(raw, "provider", "") or "")[:64]
        psid = str(getattr(raw, "provider_story_id", "") or "")[:256]
        headline = clean_headline(getattr(raw, "headline", ""))
        pub = getattr(raw, "published_at", None)
        if not provider or not psid or not headline or pub is None or getattr(pub, "utc", None) is None:
            self.dropped_invalid += 1
            return None, False
        kind = getattr(raw, "kind", "general")
        if kind not in ("company_announcement", "filing", "earnings", "economic_release", "world_event", "general"):
            kind = "general"
        precision = getattr(pub, "precision", "second")
        if precision not in ("millisecond", "second", "minute", "day"):
            precision = "second"
        summary = clean_summary(getattr(raw, "summary", None))
        url = validate_url(getattr(raw, "url", None))
        publisher = clean_headline(getattr(raw, "publisher", "") or provider)[:200] or provider
        updated = sorted({timeutil.to_ms(u) for u in (getattr(raw, "updated_at", None) or [])
                          if isinstance(u, dt.datetime) and u.tzinfo is not None})
        symbols = [str(s)[:16] for s in (getattr(raw, "provider_symbols", None) or [])][:100]
        sid = story_id_for(provider, psid)
        pub_ms = timeutil.to_ms(pub.utc)
        time_basis = getattr(raw, "time_basis", "published")
        if time_basis not in ("published", "observed", "scheduled"):
            time_basis = "published"

        existing = self.db.one("SELECT story_id, updated_json, headline, summary FROM stories WHERE provider=? "
                               "AND provider_story_id=?", (provider, psid))
        if existing is not None:
            merged = sorted(set(json.loads(existing["updated_json"])) | set(updated))
            with self.db.tx() as c:
                c.execute("UPDATE stories SET updated_json=?, headline=?, summary=?, row_updated_ms=? WHERE story_id=?",
                          (json.dumps(merged), headline, summary, now_ms, existing["story_id"]))
            return self.get(existing["story_id"]), False

        links = self._match(raw)
        rel = getattr(raw, "relevance", None)
        relevance = float(rel) if isinstance(rel, (int, float)) and 0 <= rel <= 1 else \
            max((lk["confidence"] for lk in links), default=0.0)
        draft = {"story_id": sid, "cluster_id": sid, "provider": provider, "provider_story_id": psid,
                 "headline": headline, "publisher": publisher, "url": url,
                 "published_at": {"utc": pub.utc, "precision": precision},
                 "first_received_at": timeutil.from_ms(now_ms), "kind": kind}
        decision = self._cluster(draft, pub_ms)
        if decision is not None and decision[1] == "update" and decision[2]:
            # A revision of a story we already hold (same provider, same canonical URL): record the update time on
            # the existing story instead of storing a copy.
            target = self.db.one("SELECT story_id, updated_json, published_ms FROM stories WHERE story_id=?",
                                 (decision[2],))
            if target is not None:
                extra = set(updated)
                if pub_ms != target["published_ms"]:
                    extra.add(pub_ms)
                merged = sorted(set(json.loads(target["updated_json"])) | extra)
                with self.db.tx() as c:
                    c.execute("UPDATE stories SET updated_json=?, row_updated_ms=? WHERE story_id=?",
                              (json.dumps(merged), now_ms, target["story_id"]))
                return self.get(target["story_id"]), False
        cluster_id = (decision[0] if decision else None) or sid
        try:
          with self.db.tx() as c:
            c.execute(
                "INSERT INTO stories(story_id, provider, provider_story_id, cluster_id, headline, summary, "
                "publisher, url, published_ms, published_precision, first_received_ms, kind, time_basis, relevance, "
                "provider_symbols, cik, updated_json, row_updated_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (sid, provider, psid, cluster_id, headline, summary, publisher, url, pub_ms, precision, now_ms, kind,
                 time_basis, relevance, json.dumps(symbols), (str(getattr(raw, "cik", "") or "")[:16] or None),
                 json.dumps(updated), now_ms))
            c.executemany("INSERT OR REPLACE INTO story_links(story_id, instrument_id, match, reason, confidence) "
                          "VALUES (?,?,?,?,?)",
                          [(sid, lk["instrument_id"], lk["match"], lk["reason"], lk["confidence"]) for lk in links])
        except sqlite3.IntegrityError:          # concurrent insert of the same (provider, provider_story_id)
            return self.get(sid), False
        return self.get(sid), True

    def _match(self, raw: Any) -> list[dict[str, Any]]:
        links = self.match_links(raw, self.instruments())
        if self.link_hook is not None:
            try:
                links = self.link_hook(raw, links)
            except Exception as e:  # noqa: BLE001
                log.warning("link post-processing failed: %s", type(e).__name__)
        return links

    def match_links(self, raw: Any, instruments: list[Any]) -> list[dict[str, Any]]:
        m = _matching()
        if m is None or not hasattr(m, "match"):
            return []
        try:
            res = m.match(raw, instruments)
        except Exception as e:  # noqa: BLE001
            log.warning("matching failed: %s", type(e).__name__)
            return []
        out = []
        for lk in res or []:
            d = _obj_to_dict(lk)
            if d.get("match") not in ("direct", "context", "ambiguous"):
                continue
            try:
                conf = min(1.0, max(0.0, float(d.get("confidence", 0))))
            except (TypeError, ValueError):
                continue
            iid = str(d.get("instrument_id", ""))
            if not iid:
                continue
            out.append({"instrument_id": iid, "match": d["match"], "reason": clean_headline(d.get("reason", ""))[:300],
                        "confidence": conf})
        return out

    def raw_stories_since(self, since_ms: int, limit: int) -> list[tuple[Any, str]]:
        """Stored stories rebuilt as RawStory (for re-matching against newly added instruments)."""
        from .providers.base import RawStory, Stamp
        out = []
        for r in self.db.all("SELECT story_id, provider, provider_story_id, headline, summary, publisher, url, "
                             "published_ms, published_precision, kind, provider_symbols, cik, time_basis FROM stories "
                             "WHERE first_received_ms >= ? ORDER BY first_received_ms DESC LIMIT ?", (since_ms, limit)):
            try:
                syms = [str(x) for x in json.loads(r["provider_symbols"] or "[]")]
            except ValueError:
                syms = []
            raw = RawStory(provider=r["provider"], provider_story_id=r["provider_story_id"], headline=r["headline"],
                           publisher=r["publisher"], url=r["url"] or "",
                           published_at=Stamp(timeutil.from_ms(r["published_ms"]), r["published_precision"]),
                           kind=r["kind"], summary=r["summary"], provider_symbols=syms, cik=r["cik"],
                           time_basis=r["time_basis"])
            out.append((raw, r["story_id"]))
        return out

    def add_links(self, story_id: str, links: list[dict[str, Any]]) -> int:
        """Add links a story does not have yet (existing links are never changed). Returns how many were added."""
        if not links:
            return 0
        if self.link_hook is not None:
            try:
                links = [lk for lk in self.link_hook(None, links)]
            except Exception:  # noqa: BLE001
                pass
        with self.db.tx() as c:
            n = 0
            for lk in links:
                n += c.execute("INSERT OR IGNORE INTO story_links(story_id, instrument_id, match, reason, confidence) "
                               "VALUES (?,?,?,?,?)", (story_id, lk["instrument_id"], lk["match"], lk["reason"],
                                                      lk["confidence"])).rowcount
        return n

    def _cluster(self, draft: dict[str, Any], pub_ms: int) -> tuple[str, str, str | None] | None:
        """Returns (cluster_id, relation, matched_story_id) from clustering.decide (or assign), or None."""
        cl = _clustering()
        if cl is None or not (hasattr(cl, "decide") or hasattr(cl, "assign")):
            return None
        rows = self.db.all("SELECT story_id, cluster_id, provider, provider_story_id, headline, publisher, url, "
                           "published_ms, published_precision, first_received_ms, kind FROM stories "
                           "WHERE published_ms BETWEEN ? AND ? ORDER BY published_ms DESC LIMIT 3000",
                           (pub_ms - CLUSTER_WINDOW_MS, pub_ms + CLUSTER_WINDOW_MS))
        recent = [{"story_id": r["story_id"], "cluster_id": r["cluster_id"], "provider": r["provider"],
                   "provider_story_id": r["provider_story_id"], "headline": r["headline"], "publisher": r["publisher"],
                   "url": r["url"], "kind": r["kind"],
                   "published_at": {"utc": timeutil.from_ms(r["published_ms"]), "precision": r["published_precision"]},
                   "first_received_at": timeutil.from_ms(r["first_received_ms"])} for r in rows]
        try:
            if hasattr(cl, "decide"):
                d = cl.decide(draft, recent)
                cid, rel, matched = d.cluster_id, d.relation, d.matched_story_id
            else:
                cid, rel, matched = cl.assign(draft, recent), "new", None
        except Exception as e:  # noqa: BLE001
            log.warning("clustering failed: %s", type(e).__name__)
            return None
        if not cid:
            return None
        return str(cid)[:64], str(rel), (str(matched) if matched else None)

    # reads
    def _row_to_story(self, r: Any, links: list[dict[str, Any]], syndicated: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "story_id": r["story_id"], "cluster_id": r["cluster_id"], "headline": r["headline"],
            "summary": r["summary"], "publisher": r["publisher"], "provider": r["provider"], "url": r["url"],
            "published_at": {"utc": timeutil.fmt(timeutil.from_ms(r["published_ms"]), r["published_precision"]),
                             "precision": r["published_precision"]},
            "first_received_at": timeutil.fmt_ms(timeutil.from_ms(r["first_received_ms"])),
            "updated_at": [timeutil.fmt(timeutil.from_ms(u)) for u in json.loads(r["updated_json"])],
            "kind": r["kind"], "time_basis": r["time_basis"], "links": links, "syndicated": syndicated, "relevance": r["relevance"],
        }

    def _hydrate(self, rows: list[Any]) -> list[dict[str, Any]]:
        if not rows:
            return []
        ids = [r["story_id"] for r in rows]
        clusters = sorted({r["cluster_id"] for r in rows})
        ph = ",".join("?" * len(ids))
        links: dict[str, list[dict[str, Any]]] = {}
        for lk in self.db.all(f"SELECT story_id, instrument_id, match, reason, confidence FROM story_links "  # noqa: S608
                              f"WHERE story_id IN ({ph}) ORDER BY confidence DESC", tuple(ids)):
            links.setdefault(lk["story_id"], []).append({"instrument_id": lk["instrument_id"], "match": lk["match"],
                                                        "reason": lk["reason"], "confidence": lk["confidence"]})
        cph = ",".join("?" * len(clusters))
        members: dict[str, list[Any]] = {}
        for m in self.db.all(f"SELECT story_id, cluster_id, publisher, provider, url, published_ms, published_precision, "  # noqa: S608
                             f"first_received_ms FROM stories WHERE cluster_id IN ({cph}) ORDER BY first_received_ms, "
                             f"published_ms, story_id", tuple(clusters)):
            members.setdefault(m["cluster_id"], []).append(m)
        out = []
        for r in rows:
            synd = [{"publisher": m["publisher"], "provider": m["provider"], "url": m["url"],
                     "published_at": {"utc": timeutil.fmt(timeutil.from_ms(m["published_ms"]), m["published_precision"]),
                                      "precision": m["published_precision"]}}
                    for m in members.get(r["cluster_id"], []) if m["story_id"] != r["story_id"]]
            out.append(self._row_to_story(r, links.get(r["story_id"], []), synd))
        return out

    def get(self, story_id: str) -> dict[str, Any] | None:
        r = self.db.one("SELECT * FROM stories WHERE story_id=?", (story_id,))
        return self._hydrate([r])[0] if r else None

    def cluster(self, cluster_id: str) -> list[dict[str, Any]]:
        rows = self.db.all("SELECT * FROM stories WHERE cluster_id=? ORDER BY first_received_ms, published_ms, story_id "
                           "LIMIT 200", (cluster_id,))
        return self._hydrate(rows)

    # cursor: HMAC-signed, bound to the filter set
    def _sign(self, payload: bytes) -> str:
        return base64.urlsafe_b64encode(hmac.new(self._cursor_key, payload, hashlib.sha256).digest()[:16]).decode().rstrip("=")

    def make_cursor(self, sort_ms: int, story_id: str, filt: str) -> str:
        body = base64.urlsafe_b64encode(json.dumps([sort_ms, story_id, filt]).encode()).decode().rstrip("=")
        return f"{body}.{self._sign(body.encode())}"

    def read_cursor(self, cursor: str, filt: str) -> tuple[int, str]:
        try:
            if len(cursor) > 256:
                raise ValueError
            body, sig = cursor.split(".", 1)
            if not hmac.compare_digest(sig, self._sign(body.encode())):
                raise ValueError
            sort_ms, sid, f = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            if f != filt or not isinstance(sort_ms, int) or not isinstance(sid, str):
                raise ValueError
            return sort_ms, sid
        except (ValueError, TypeError, json.JSONDecodeError):
            raise invalid("Invalid or expired cursor.") from None

    def search(self, *, q: str | None, ids: list[str], kinds: list[str], sources: list[str], start_ms: int,
               end_ms: int, min_relevance: float, limit: int, cursor: str | None, now_ms: int,
               time_basis: str = "published") -> tuple[list[dict[str, Any]], str | None]:
        col = "published_ms" if time_basis == "published" else "first_received_ms"
        filt = hashlib.sha256(json.dumps([q, ids, kinds, sources, start_ms, end_ms, min_relevance, time_basis])
                              .encode()).hexdigest()[:16]
        where = [f"s.{col} >= ?", f"s.{col} < ?", "s.first_received_ms <= ?", "s.relevance >= ?"]
        params: list[Any] = [start_ms, end_ms, now_ms, min_relevance]
        if kinds:
            where.append(f"s.kind IN ({','.join('?' * len(kinds))})")
            params += kinds
        if sources:
            ph = ",".join("?" * len(sources))
            where.append(f"(s.publisher IN ({ph}) OR s.provider IN ({ph}))")
            params += sources + sources
        if ids:
            where.append(f"s.story_id IN (SELECT story_id FROM story_links WHERE instrument_id IN "
                         f"({','.join('?' * len(ids))}))")
            params += ids
        if q:
            for term in q.split()[:10]:
                esc = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                where.append("(s.headline LIKE ? ESCAPE '\\' OR COALESCE(s.summary,'') LIKE ? ESCAPE '\\')")
                params += [f"%{esc}%", f"%{esc}%"]
        if cursor:
            c_ms, c_sid = self.read_cursor(cursor, filt)
            where.append(f"(s.{col} < ? OR (s.{col} = ? AND s.story_id < ?))")
            params += [c_ms, c_ms, c_sid]
        sql = (f"SELECT s.* FROM stories s WHERE {' AND '.join(where)} "  # noqa: S608 - only placeholders interpolated
               f"ORDER BY s.{col} DESC, s.story_id DESC LIMIT ?")
        params.append(limit + 1)
        rows = self.db.all(sql, tuple(params))
        nxt = None
        if len(rows) > limit:
            rows = rows[:limit]
            nxt = self.make_cursor(rows[-1][col], rows[-1]["story_id"], filt)
        return self._hydrate(rows), nxt

    def count_received_by_minute(self, instrument_id: str, start_ms: int, end_ms: int, min_relevance: float = 0.0
                                 ) -> dict[int, int]:
        """Unique clusters first received in each minute (contract §10 n_m), keyed by minute start ms."""
        rows = self.db.all("SELECT s.cluster_id, MIN(s.first_received_ms) AS t FROM stories s JOIN story_links l "
                           "ON l.story_id = s.story_id WHERE l.instrument_id=? AND s.relevance >= ? "
                           "GROUP BY s.cluster_id HAVING t >= ? AND t < ?",
                           (instrument_id, min_relevance, start_ms, end_ms))
        out: dict[int, int] = {}
        for r in rows:
            m = r["t"] - r["t"] % 60_000
            out[m] = out.get(m, 0) + 1
        return out


# ---- coverage -------------------------------------------------------------------------------------------------
@dataclass
class _CovState:
    last_ok_ms: int | None = None
    covered_row: int | None = None
    outage_row: int | None = None
    fail_reason: str | None = None
    max_gap_ms: int = 130_000


class CoverageStore:
    """Records, per provider, intervals during which it was polled/streamed successfully ('covered') and outage
    intervals. Consecutive successes extend one covered row when they are at most max_gap apart
    (2 × the poll interval + 10 s); a longer gap or a failure in between starts a new row and the hole is a gap."""

    def __init__(self, db: Database):
        self.db = db
        self.state: dict[tuple[str, str], _CovState] = {}

    def success(self, provider: str, kind: str, now_ms: int, interval_s: float, iid: str = "") -> None:
        st = self.state.setdefault((provider, kind, iid), _CovState())
        st.max_gap_ms = int((2 * interval_s + 10) * 1000)
        with self.db.tx() as c:
            if st.outage_row is not None:
                c.execute("UPDATE coverage SET end_ms=? WHERE id=?", (now_ms, st.outage_row))
                st.outage_row, st.fail_reason, st.covered_row = None, None, None
            if st.covered_row is not None and st.last_ok_ms is not None and now_ms - st.last_ok_ms <= st.max_gap_ms:
                c.execute("UPDATE coverage SET end_ms=? WHERE id=?", (now_ms, st.covered_row))
            else:
                if st.last_ok_ms is not None and st.covered_row is not None:
                    c.execute("INSERT INTO coverage(provider, kind, start_ms, end_ms, status, reason, instrument_id) "
                              "VALUES (?,?,?,?, 'outage', ?, ?)",
                              (provider, kind, st.last_ok_ms, now_ms,
                               f"no successful poll for {(now_ms - st.last_ok_ms) // 1000} s", iid))
                st.covered_row = c.execute("INSERT INTO coverage(provider, kind, start_ms, end_ms, status, instrument_id) "
                                           "VALUES (?,?,?,?, 'covered', ?)",
                                           (provider, kind, now_ms, now_ms, iid)).lastrowid
        st.last_ok_ms = now_ms

    def failure(self, provider: str, kind: str, now_ms: int, reason: str, iid: str = "") -> None:
        st = self.state.setdefault((provider, kind, iid), _CovState())
        reason = reason[:200]
        with self.db.tx() as c:
            if st.outage_row is None:
                start = st.last_ok_ms if st.last_ok_ms is not None else now_ms
                st.outage_row = c.execute("INSERT INTO coverage(provider, kind, start_ms, end_ms, status, reason, "
                                          "instrument_id) VALUES (?,?,?,?, 'outage', ?, ?)",
                                          (provider, kind, start, now_ms, reason, iid)).lastrowid
            else:
                c.execute("UPDATE coverage SET end_ms=?, reason=? WHERE id=?", (now_ms, reason, st.outage_row))
        st.fail_reason = reason

    def stop(self, provider: str, kind: str, iid: str = "") -> None:
        """Forget the open interval: the next success starts a new one, so the time in between is a gap."""
        self.state.pop((provider, kind, iid), None)

    def recorded_since(self, provider: str, iid: str, now_ms: int, max_gap_ms: int) -> int | None:
        """Start of the continuous recording interval that is still open for (provider, iid), else None."""
        r = self.db.one("SELECT start_ms, end_ms FROM coverage WHERE provider=? AND kind='prices' AND instrument_id=? "
                        "AND status='covered' ORDER BY end_ms DESC LIMIT 1", (provider, iid))
        if r is None or now_ms - r["end_ms"] > max_gap_ms:
            return None
        return r["start_ms"]

    def report(self, providers: list[tuple[str, str, bool]], start_ms: int, end_ms: int, now_ms: int,
               iid: str = "") -> list[dict[str, Any]]:
        """providers: (name, kind, configured). Returns contract §6 coverage entries. With iid, the per-instrument
        price-recording intervals are reported instead of the provider-level ones."""
        out = []
        horizon = min(end_ms, now_ms)
        for name, kind, configured in providers:
            rows = self.db.all("SELECT start_ms, end_ms, status, reason FROM coverage WHERE provider=? AND kind=? "
                               "AND instrument_id=? AND end_ms >= ? AND start_ms <= ? ORDER BY start_ms",
                               (name, kind, iid if kind == "prices" else "", start_ms, end_ms))
            covered: list[list[int]] = []
            for r in rows:
                if r["status"] != "covered":
                    continue
                s, e = max(r["start_ms"], start_ms), min(r["end_ms"], horizon)
                if e <= s:
                    continue
                if covered and s <= covered[-1][1]:
                    covered[-1][1] = max(covered[-1][1], e)
                else:
                    covered.append([s, e])
            outages = [r for r in rows if r["status"] == "outage"]
            gaps: list[dict[str, str]] = []
            cur = start_ms
            holes = []
            for s, e in covered:
                if s > cur:
                    holes.append((cur, s))
                cur = max(cur, e)
            if cur < horizon:
                holes.append((cur, horizon))
            for s, e in holes:
                reason = next((o["reason"] for o in outages if o["start_ms"] < e and o["end_ms"] > s), None)
                if reason is None:
                    reason = "provider not configured" if not configured else "not monitored"
                gaps.append({"start": timeutil.fmt_ms(timeutil.from_ms(s)), "end": timeutil.fmt_ms(timeutil.from_ms(e)),
                             "reason": reason})
            if end_ms > now_ms:
                gaps.append({"start": timeutil.fmt_ms(timeutil.from_ms(max(start_ms, now_ms))),
                             "end": timeutil.fmt_ms(timeutil.from_ms(end_ms)), "reason": "in the future"})
            if not covered:
                status = "outage" if outages else "not_covered"
            elif not gaps:
                status = "covered"
            else:
                status = "partial"
            out.append({"provider": name, "kind": kind, "from_": timeutil.fmt_ms(timeutil.from_ms(start_ms)),
                        "to": timeutil.fmt_ms(timeutil.from_ms(end_ms)), "status": status, "gaps": gaps})
        return out


# ---- bar / quote caches ---------------------------------------------------------------------------------------
class MarketCache:
    def __init__(self, db: Database):
        self.db = db

    def put_bars(self, provider: str, adjustment: str, bars: list[dict[str, Any]], now_ms: int
                 ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Store final/corrected bars. Returns (changed, normalized): `changed` are new or corrected bars (for SSE
        `bar` events); `normalized` is the input with status/revision reconciled against what was stored, so a
        revision never goes backwards (contract §4: stored revision = max(stored + 1, incoming)). Partial bars are
        passed through unchanged and never stored."""
        changed: list[dict[str, Any]] = []
        normalized: list[dict[str, Any]] = []
        with self.db.tx() as c:
            for b in bars:
                if b["status"] == "partial":
                    normalized.append(b)
                    continue
                start_ms = timeutil.to_ms(timeutil.parse(b["start"]))
                old = c.execute("SELECT json, revision FROM bar_cache WHERE instrument_id=? AND adjustment=? AND "
                                "provider=? AND start_ms=?", (b["instrument_id"], adjustment, provider, start_ms)).fetchone()
                if old is not None:
                    prev = json.loads(old["json"])
                    if all(prev.get(k) == b.get(k) for k in ("open", "high", "low", "close", "volume", "trade_count",
                                                            "vwap")):
                        normalized.append({**b, "status": prev.get("status", b["status"]),
                                           "revision": max(int(old["revision"]), int(b["revision"]))})
                        continue
                    b = {**b, "status": "corrected", "revision": max(int(old["revision"]) + 1, int(b["revision"]))}
                payload = json.dumps({k: v for k, v in b.items() if k != "feed"}, sort_keys=True)
                c.execute("INSERT OR REPLACE INTO bar_cache(instrument_id, adjustment, start_ms, provider, json, revision, "
                          "stored_ms) VALUES (?,?,?,?,?,?,?)",
                          (b["instrument_id"], adjustment, start_ms, provider, payload, b["revision"], now_ms))
                changed.append(b)
                normalized.append(b)
        return changed, normalized

    def get_bars(self, provider: str, instrument_id: str, start_ms: int, end_ms: int) -> list[dict[str, Any]]:
        rows = self.db.all("SELECT json FROM bar_cache WHERE provider=? AND instrument_id=? AND adjustment='raw' "
                           "AND start_ms >= ? AND start_ms < ? ORDER BY start_ms", (provider, instrument_id, start_ms, end_ms))
        return [json.loads(r["json"]) for r in rows]

    # watched ids (union of enrolled devices' watchlists, sent on stream connect)
    def set_watched(self, device_id: str, ids: list[str], now_ms: int) -> None:
        with self.db.tx() as c:
            c.execute("DELETE FROM watched_ids WHERE device_id=?", (device_id,))
            c.executemany("INSERT INTO watched_ids(device_id, instrument_id, updated_ms) VALUES (?,?,?)",
                          [(device_id, i, now_ms) for i in ids])

    def watched_union(self, now_ms: int, max_age_ms: int) -> list[str]:
        rows = self.db.all("SELECT w.instrument_id, MAX(w.updated_ms) AS t FROM watched_ids w JOIN devices d "
                           "ON d.device_id = w.device_id WHERE d.revoked_ms IS NULL AND w.updated_ms >= ? "
                           "GROUP BY w.instrument_id ORDER BY t DESC, w.instrument_id", (now_ms - max_age_ms,))
        return [r["instrument_id"] for r in rows]

    def last_bar_end_ms(self, instrument_id: str, provider: str) -> int | None:
        r = self.db.one("SELECT MAX(start_ms) AS m FROM bar_cache WHERE instrument_id=? AND provider=? "
                        "AND adjustment='raw'", (instrument_id, provider))
        return r["m"] + 60_000 if r and r["m"] is not None else None

    def put_quote(self, provider: str, quote: dict[str, Any], now_ms: int) -> None:
        self.db.execute("INSERT OR REPLACE INTO quote_cache(instrument_id, provider, json, stored_ms) VALUES (?,?,?,?)",
                        (quote["instrument_id"], provider, json.dumps({k: v for k, v in quote.items() if k != "feed"}),
                         now_ms))

    def get_quotes(self, provider: str, ids: list[str]) -> dict[str, dict[str, Any]]:
        if not ids:
            return {}
        ph = ",".join("?" * len(ids))
        rows = self.db.all(f"SELECT instrument_id, json FROM quote_cache WHERE provider=? AND instrument_id IN ({ph})",  # noqa: S608
                           (provider, *ids))
        return {r["instrument_id"]: json.loads(r["json"]) for r in rows}
