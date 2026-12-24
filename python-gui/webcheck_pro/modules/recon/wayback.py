"""Internet Archive (Wayback Machine) history: first/last capture, capture activity per year, and a sample of
interesting historical URLs (old endpoints, backups, parameters) - the passive part of what waybackurls/gau do.

CDX server API: https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server
* first capture: ``limit=1`` (results are sorted oldest first); first *successful* capture adds
  ``filter=statuscode:200``.
* last capture: ``fastLatest=true&limit=-1`` (the documented fast path; plain ``limit=-N`` scans everything).
* capture activity: ``collapse=timestamp:8`` = at most one row per day, then counted per year locally.
* URL sample: prefix query (``url=host/*``) with ``collapse=urlkey`` = one row per distinct URL.
Values of sensitive query parameters (passwords, tokens, e-mail addresses, ...) are masked in the output.
"""

from __future__ import annotations

import datetime as dt
import re
import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json, polite_sleep

CDX = "https://web.archive.org/cdx/search/cdx"
COUNT_LIMIT = 5000
SAMPLE_LIMIT = 3000
INTERESTING_EXT = re.compile(
    r"\.(?:php\d?|aspx?|jsp|cgi|pl|env|bak|old|orig|save|swp|sql|db|sqlite|zip|tar|gz|tgz|rar|7z|log|conf|"
    r"config|ini|ya?ml|json|xml|txt|csv|xlsx?|docx?|pdf|key|pem|git|svn|sh|py|rb)$", re.I)
INTERESTING_PARAM = re.compile(r"[?&](?:id|user|uid|file|path|page|url|redirect|next|return|dest|q|query|search|"
                               r"cmd|exec|token|key|api_key|apikey|password|pass|email|debug|admin|sort|cat)=", re.I)
# parameters whose values are masked in output; SECRET_PARAMS also raise a finding when a value was archived
SECRET_PARAMS = frozenset("password passwd pass pwd secret token access_token id_token refresh_token auth "
                          "api_key apikey api-key client_secret session sessionid session_id sid jsessionid "
                          "phpsessid aspsessionid signature sig x-amz-signature".split())
PERSONAL_PARAMS = frozenset("email e-mail mail user username login phone tel name firstname lastname "
                            "fname lname address".split())
_EXT_GROUPS = {
    "backup/archive": {"bak", "old", "orig", "save", "swp", "zip", "tar", "gz", "tgz", "rar", "7z"},
    "config/secrets": {"env", "conf", "config", "ini", "yml", "yaml", "key", "pem", "git", "svn"},
    "data/logs": {"sql", "db", "sqlite", "log", "csv", "json", "xml", "txt", "xls", "xlsx"},
    "documents": {"pdf", "doc", "docx"},
    "server scripts": {"php", "php3", "php4", "php5", "php7", "asp", "aspx", "jsp", "cgi", "pl", "sh", "py", "rb"},
}


def wb_ts(ts: str | None) -> str | None:
    if not ts or not str(ts)[:14].isdigit():
        return None
    try:
        return dt.datetime.strptime(str(ts)[:14].ljust(14, "0"), "%Y%m%d%H%M%S").replace(
            tzinfo=dt.timezone.utc).isoformat()
    except ValueError:
        return None


def cdx_rows(data) -> list[list[str]]:
    """CDX json output: first row is the header; an empty row separates a resume key (ignored)."""
    if not isinstance(data, list) or not data:
        return []
    rows = data[1:] if data and isinstance(data[0], list) and data[0] and data[0][0] in (
        "timestamp", "original", "urlkey", "statuscode") else data
    out = []
    for r in rows:
        if isinstance(r, list):
            if not r:
                break          # resume-key separator: what follows is not a capture
            out.append([str(x) for x in r[:10]])
    return out


def captures_per_year(day_rows: list[list[str]]) -> dict[str, int]:
    """Rows of a collapse=timestamp:8 query -> {year: days with at least one capture}."""
    years: dict[str, int] = {}
    for r in day_rows:
        if r and r[0][:4].isdigit():
            years[r[0][:4]] = years.get(r[0][:4], 0) + 1
    return dict(sorted(years.items()))


def mask_url(u: str) -> str:
    """Mask values of secret and personal query parameters (people-data policy, no secret re-publication)."""
    try:
        p = urllib.parse.urlsplit(u)
    except ValueError:
        return u[:300]
    if not p.query:
        return u
    parts = []
    for piece in p.query.split("&")[:50]:
        k, eq, v = piece.partition("=")
        name = urllib.parse.unquote_plus(k).lower()
        if eq and v and (name in SECRET_PARAMS or name in PERSONAL_PARAMS or "@" in urllib.parse.unquote(v)):
            v = "***"
        parts.append(k + eq + v)
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, "&".join(parts), ""))


def secret_params(u: str) -> list[str]:
    """Names of secret-looking parameters that carry a non-empty value in an archived URL."""
    try:
        q = urllib.parse.urlsplit(u).query
    except ValueError:
        return []
    return sorted({k.lower() for k, v in urllib.parse.parse_qsl(q, keep_blank_values=False)[:50]
                   if k.lower() in SECRET_PARAMS and v.strip() and len(v) >= 6})


def ext_group(path: str) -> str | None:
    m = INTERESTING_EXT.search(path)
    if not m:
        return None
    ext = m.group(0)[1:].lower()
    return next((g for g, exts in _EXT_GROUPS.items() if ext in exts), "other")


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
            out.append(mask_url(u))
            if len(out) >= limit:
                break
    return out


def summarize_urls(rows: list[list[str]]) -> dict:
    """rows of fl=original,statuscode -> counts per interesting group and secret-parameter URLs."""
    groups: dict[str, int] = {}
    secrets: list[dict] = []
    ok = 0
    for r in rows:
        if not r:
            continue
        u, status = r[0], (r[1] if len(r) > 1 else "")
        if status.startswith("2"):
            ok += 1
        try:
            path = urllib.parse.urlsplit(u).path
        except ValueError:
            continue
        g = ext_group(path)
        if g:
            groups[g] = groups.get(g, 0) + 1
        names = secret_params(u)
        if names and len(secrets) < 20:
            secrets.append({"url": mask_url(u)[:300], "params": names, "status": status})
    return {"by_type": dict(sorted(groups.items())), "secret_param_urls": secrets, "status_2xx": ok}


@register
class Wayback(BaseModule):
    name = "wayback"
    label = "Archive History"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = ("Wayback Machine first/last capture, capture activity per year and interesting historical "
                   "URLs (backups, old endpoints, archived secrets in query strings).")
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
        out["closest_snapshot"] = {"url": str(snap.get("url", ""))[:300], "timestamp": wb_ts(snap.get("timestamp")),
                                   "status": snap.get("status")} if isinstance(snap, dict) else None
        base = f"{CDX}?output=json&url={q}"
        first = cdx_rows(call("first", f"{base}&fl=timestamp,original,statuscode&limit=1", tries=2))
        out["first_capture"] = wb_ts(first[0][0]) if first and first[0] else None
        if "availability" in errors and "first" in errors:
            raise RuntimeError("Wayback Machine unavailable: " + errors["first"])
        if first:
            ok = cdx_rows(call("first_ok", f"{base}&fl=timestamp,statuscode&filter=statuscode:200&limit=1"))
            out["first_successful_capture"] = wb_ts(ok[0][0]) if ok and ok[0] else None
            last = cdx_rows(call("last", f"{base}&fl=timestamp,original,statuscode&fastLatest=true&limit=-1"))
            out["last_capture"] = wb_ts(max((r[0] for r in last if r), default="")) if last else None
            days = cdx_rows(call("count", f"{base}&fl=timestamp&collapse=timestamp:8&limit={COUNT_LIMIT}",
                                 max_body=5_000_000))
            out["capture_days"] = len(days)
            out["capture_days_capped"] = len(days) >= COUNT_LIMIT
            out["captures_per_year"] = captures_per_year(days)
        else:
            out.update(last_capture=None, capture_days=0, capture_days_capped=False, captures_per_year={})
        sample = cdx_rows(call("urls", f"{CDX}?output=json&url={q}/*&fl=original,statuscode&collapse=urlkey"
                                       f"&limit={SAMPLE_LIMIT}", max_body=10_000_000))
        all_urls = [r[0] for r in sample if r]
        out["unique_urls_seen"] = len(all_urls)
        out["unique_urls_capped"] = len(all_urls) >= SAMPLE_LIMIT
        out["interesting_urls"] = interesting_urls(all_urls)
        out.update(summarize_urls(sample))
        out["errors"] = errors
        if not errors and not out["first_capture"] and not snap:
            out["note"] = "no captures found"
        if out["secret_param_urls"]:
            ev = "\n".join(f"{s['url']} ({', '.join(s['params'])})" for s in out["secret_param_urls"][:10])
            self.add("Secrets in archived URLs", Severity.LOW,
                     "The Internet Archive holds URLs of this site whose query string carried passwords, tokens, "
                     "session IDs or API keys. Anyone can retrieve them; if still valid they grant access.",
                     evidence=ev + "\n(values masked)",
                     recommendation="Revoke/rotate the exposed credentials, stop passing secrets in URLs (use "
                                    "headers or POST bodies) and request removal from the archive if needed.",
                     references=["https://cwe.mitre.org/data/definitions/598.html",
                                 "https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url"])
        return out
