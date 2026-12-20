"""Internet Archive (Wayback Machine) history: first/last capture, capture count, interesting old URLs."""

from __future__ import annotations

import datetime as dt
import re
import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json, polite_sleep

COUNT_LIMIT = 5000
SAMPLE_LIMIT = 3000
INTERESTING_EXT = re.compile(
    r"\.(?:php\d?|aspx?|jsp|cgi|pl|env|bak|old|orig|save|swp|sql|db|sqlite|zip|tar|gz|tgz|rar|7z|log|conf|"
    r"config|ini|ya?ml|json|xml|txt|csv|xlsx?|docx?|pdf|key|pem|git|svn|sh|py|rb)$", re.I)
INTERESTING_PARAM = re.compile(r"[?&](?:id|user|uid|file|path|page|url|redirect|next|return|dest|q|query|search|"
                               r"cmd|exec|token|key|api_key|apikey|password|pass|email|debug|admin|sort|cat)=", re.I)


def wb_ts(ts: str | None) -> str | None:
    if not ts or not ts[:14].isdigit():
        return None
    try:
        return dt.datetime.strptime(ts[:14].ljust(14, "0"), "%Y%m%d%H%M%S").replace(
            tzinfo=dt.timezone.utc).isoformat()
    except ValueError:
        return None


def cdx_rows(data) -> list[list[str]]:
    """CDX json output: first row is the header."""
    if not isinstance(data, list) or not data:
        return []
    rows = data[1:] if data and isinstance(data[0], list) and data[0] and data[0][0] in (
        "timestamp", "original", "urlkey") else data
    return [r for r in rows if isinstance(r, list)]


def interesting_urls(urls, limit: int = 50) -> list[str]:
    out, seen = [], set()
    for u in urls:
        if not isinstance(u, str) or len(u) > 1000:
            continue
        try:
            p = urllib.parse.urlsplit(u)
        except ValueError:
            continue
        key = (p.netloc.lower().removeprefix("www.").split(":")[0], p.path.lower(),
               tuple(sorted(k for k, _ in urllib.parse.parse_qsl(p.query)))[:10])
        if key in seen:
            continue
        if INTERESTING_EXT.search(p.path) or INTERESTING_PARAM.search("?" + p.query if p.query else ""):
            seen.add(key)
            out.append(u)
            if len(out) >= limit:
                break
    return out


@register
class Wayback(BaseModule):
    name = "wayback"
    label = "Archive History"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Wayback Machine first/last capture, capture count and a sample of interesting historical URLs."
    third_party = True
    order = 80

    def run(self):
        t = self.ctx.target
        if t.is_private or (t.is_ip and t.port not in (80, 443)):
            raise Skip("local/private target is not archived publicly")
        host = t.host
        q = urllib.parse.quote(host, safe="")
        errors: dict[str, str] = {}
        out: dict = {"host": host}

        def call(key, url, **kw):
            try:
                return fetch_json(self.ctx, url, **kw)
            except Exception as e:  # noqa: BLE001
                errors[key] = str(e)[:200]
                return None
            finally:
                polite_sleep(self.ctx, 1.0)

        avail = call("availability", f"https://archive.org/wayback/available?url={q}", tries=2)
        snap = ((avail or {}).get("archived_snapshots") or {}).get("closest") if isinstance(avail, dict) else None
        out["closest_snapshot"] = {"url": snap.get("url"), "timestamp": wb_ts(snap.get("timestamp")),
                                   "status": snap.get("status")} if isinstance(snap, dict) else None
        base = "https://web.archive.org/cdx/search/cdx?output=json"
        first = cdx_rows(call("first", f"{base}&url={q}&fl=timestamp,original,statuscode&limit=1"))
        out["first_capture"] = wb_ts(first[0][0]) if first and first[0] else None
        if "availability" in errors and "first" in errors:
            raise RuntimeError("Wayback Machine unavailable: " + errors["first"])
        last = cdx_rows(call("last", f"{base}&url={q}&fl=timestamp,original,statuscode&limit=-1"))
        out["last_capture"] = wb_ts(last[0][0]) if last and last[0] else None
        cnt = cdx_rows(call("count", f"{base}&url={q}&fl=timestamp&collapse=timestamp:8&limit={COUNT_LIMIT}",
                            max_body=5_000_000))
        out["capture_days"] = len(cnt)
        out["capture_days_capped"] = len(cnt) >= COUNT_LIMIT
        sample = cdx_rows(call("urls", f"{base}&url={q}/*&fl=original&collapse=urlkey&limit={SAMPLE_LIMIT}",
                               max_body=10_000_000))
        all_urls = [r[0] for r in sample if r]
        out["unique_urls_seen"] = len(all_urls)
        out["interesting_urls"] = interesting_urls(all_urls)
        out["errors"] = errors
        if not errors and not out["first_capture"] and not snap:
            out["note"] = "no captures found"
        return out
