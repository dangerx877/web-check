"""Crawler/meta files: robots.txt, sitemap.xml, security.txt, humans.txt, ads.txt."""

from __future__ import annotations

import datetime as dt
import re

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register
from webcheck_pro.modules._util import host_of, is_same_site, is_soft404_text, parse_iso_date, resolve_url

MAX_TXT = 512_000
INTERESTING = re.compile(r"admin|backup|bak|private|secret|config|internal|staging|dev\b|test|debug|"
                         r"\.git|\.env|sql|dump|db\b|database|login|wp-admin|phpmyadmin|cgi-bin|api|old|tmp|"
                         r"upload|console|panel|manage|hidden|confidential", re.I)
_LOC_RE = re.compile(r"<loc>\s*([^<\s]{1,2000})\s*</loc>", re.I)


def parse_robots(text: str) -> dict:
    groups: list[dict] = []
    cur: dict | None = None
    sitemaps: list[str] = []
    last_was_agent = False
    for raw in text[:MAX_TXT].splitlines()[:5000]:
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "user-agent":
            if cur is None or not last_was_agent:
                cur = {"user_agents": [], "allow": [], "disallow": [], "crawl_delay": None}
                groups.append(cur)
            cur["user_agents"].append(v[:100])
            last_was_agent = True
            continue
        last_was_agent = False
        if k == "sitemap":
            if v and len(sitemaps) < 50:
                sitemaps.append(v[:500])
        elif cur is not None:
            if k == "disallow" and v and len(cur["disallow"]) < 1000:
                cur["disallow"].append(v[:300])
            elif k == "allow" and v and len(cur["allow"]) < 1000:
                cur["allow"].append(v[:300])
            elif k == "crawl-delay":
                cur["crawl_delay"] = v[:20]
    disallow = sorted({p for g in groups for p in g["disallow"]})
    allow = sorted({p for g in groups for p in g["allow"]})
    return {"groups": groups[:50], "disallow": disallow, "allow": allow, "sitemaps": sitemaps,
            "interesting": [p for p in disallow if INTERESTING.search(p)][:50],
            "blocks_all": any(g["disallow"] == ["/"] or "/" in g["disallow"] for g in groups
                              if "*" in g["user_agents"])}


def parse_sitemap(text: str) -> dict:
    locs = [m.group(1) for m in _LOC_RE.finditer(text[:5_000_000])][:50_000]
    return {"is_index": "<sitemapindex" in text[:2000].lower(), "url_count": len(locs), "urls": locs[:20]}


def parse_security_txt(text: str, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    fields: dict[str, list[str]] = {}
    signed = "-----BEGIN PGP SIGNED MESSAGE-----" in text[:200]
    for raw in text[:MAX_TXT].splitlines()[:2000]:
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, _, v = line.partition(":")
        k = k.strip().lower()
        if re.fullmatch(r"[a-z-]{2,30}", k) and len(fields.get(k, [])) < 20:
            fields.setdefault(k, []).append(v.strip()[:500])
    exp_raw = (fields.get("expires") or [None])[0]
    exp = parse_iso_date(exp_raw)
    return {"contact": fields.get("contact", []), "expires": exp_raw, "expired": bool(exp and exp < now),
            "encryption": fields.get("encryption", []), "policy": fields.get("policy", []),
            "preferred_languages": (fields.get("preferred-languages") or [None])[0],
            "canonical": fields.get("canonical", []), "hiring": fields.get("hiring", []),
            "signed": signed, "valid": bool(fields.get("contact")) and exp is not None}


@register
class CrawlFiles(BaseModule):
    name = "crawl_files"
    label = "Robots, Sitemap & security.txt"
    category = Category.RECON
    level = Intrusiveness.SAFE
    description = "robots.txt rules, sitemap.xml URLs, security.txt (RFC 9116), humans.txt and ads.txt."
    order = 70

    def _fetch_text(self, path_or_url: str):
        url = path_or_url if "://" in path_or_url else self.ctx.url(path_or_url)
        try:
            r = self.ctx.get(url, max_body=MAX_TXT)
        except Exception as e:  # noqa: BLE001
            self.log(f"{url}: {type(e).__name__}")
            self._failures.append(f"{type(e).__name__}: {e}"[:200])
            return None, url
        self._successes += 1
        # follow-up redirects to another host (e.g. a login page) are not the file we asked for
        if host_of(r.url) and host_of(r.url) != host_of(url) and not host_of(r.url).endswith("." + host_of(url)) \
                and not host_of(url).endswith("." + host_of(r.url)):
            return None, url
        return (None if is_soft404_text(r) else r), url

    def run(self):
        out: dict = {}
        self._failures: list[str] = []
        self._successes = 0
        # robots.txt
        r, url = self._fetch_text("/robots.txt")
        if r is None and self._failures:
            raise RuntimeError(f"could not fetch robots.txt: {self._failures[0]}")
        robots = parse_robots(r.text) if r else None
        out["robots_txt"] = {"url": url, "found": r is not None, **(robots or {})}
        if robots and robots["interesting"]:
            self.add("Interesting robots.txt entries", Severity.INFO,
                     "robots.txt lists paths the site owner prefers not to be indexed; these often point to "
                     "admin interfaces, backups or other sensitive areas (robots.txt is public).",
                     evidence=", ".join(robots["interesting"][:20]),
                     recommendation="Do not rely on robots.txt to hide sensitive paths; protect them with "
                                    "authentication instead.",
                     references=["https://owasp.org/www-project-web-security-testing-guide/latest/"
                                 "4-Web_Application_Security_Testing/01-Information_Gathering/"
                                 "03-Review_Webserver_Metafiles_for_Information_Leakage"])
        self.ctx.check_cancelled()

        # sitemap
        candidates = [resolve_url(self.ctx.target.origin + "/", s) for s in (robots or {}).get("sitemaps", [])][:2]
        # robots.txt is attacker-controlled: never let its Sitemap: lines steer us to other sites
        # (e.g. http://169.254.169.254/); only same-site http(s) sitemaps are fetched.
        candidates = [c for c in candidates if c and c.lower().startswith(("http://", "https://"))
                      and (host_of(c) == self.ctx.target.host or is_same_site(host_of(c), self.ctx.target.apex))]
        candidates = candidates or ["/sitemap.xml"]
        sm = None
        for c in candidates:
            try:
                resp = self.ctx.get(c if "://" in c else self.ctx.url(c), max_body=5_000_000)
            except Exception:  # noqa: BLE001
                continue
            body = resp.text.lstrip()[:500].lower()
            if resp.status == 200 and ("<urlset" in body or "<sitemapindex" in body or body.startswith("<?xml")):
                sm = {"url": resp.url, **parse_sitemap(resp.text)}
                break
        out["sitemap"] = sm or {"found": False}
        if sm:
            sm["found"] = True
        self.ctx.check_cancelled()

        # security.txt
        sec = None
        for path in ("/.well-known/security.txt", "/security.txt"):
            r, url = self._fetch_text(path)
            if r is not None and re.search(r"^[ \t]*contact[ \t]*:", r.text[:MAX_TXT], re.I | re.M):
                sec = {"url": url, **parse_security_txt(r.text)}
                break
        out["security_txt"] = sec or {"found": False}
        if sec:
            sec["found"] = True
            if sec["expired"]:
                self.add("security.txt has expired", Severity.LOW,
                         "The security.txt Expires date is in the past, so researchers may consider the contact "
                         "information stale.", evidence=f"{sec['url']}: Expires: {sec['expires']}",
                         recommendation="Update the Expires field (at most one year ahead) and review contacts.",
                         references=["https://www.rfc-editor.org/rfc/rfc9116"])
        else:
            self.add("No security.txt file", Severity.INFO,
                     "There is no /.well-known/security.txt telling security researchers how to report "
                     "vulnerabilities.", evidence="/.well-known/security.txt and /security.txt not found",
                     recommendation="Publish /.well-known/security.txt with Contact and Expires fields.",
                     references=["https://www.rfc-editor.org/rfc/rfc9116", "https://securitytxt.org/"])
        self.ctx.check_cancelled()

        # humans.txt / ads.txt
        for key, path in (("humans_txt", "/humans.txt"), ("ads_txt", "/ads.txt")):
            r, url = self._fetch_text(path)
            if r is None:
                out[key] = {"found": False}
                continue
            lines = [ln.strip() for ln in r.text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            entry = {"found": True, "url": url, "lines": len(lines), "preview": r.text[:1000]}
            if key == "ads_txt":
                entry["sellers"] = sorted({ln.split(",")[0].strip().lower() for ln in lines if "," in ln})[:50]
            out[key] = entry
        return out
