"""Crawler/meta files: robots.txt, sitemap.xml, security.txt, humans.txt, ads.txt.

security.txt is validated against RFC 9116 (https://www.rfc-editor.org/rfc/rfc9116): Contact (one or
more URIs) and Expires (exactly once, RFC 3339 date-time) are required, web URIs must use https, Expires
should be less than a year ahead, Preferred-Languages at most once, Canonical should list the URL the
file was retrieved from, the file must be served over HTTPS as text/plain, and an OpenPGP cleartext
signature is recognised (the signature itself is not verified: that needs the signer's key).
"""

from __future__ import annotations

import datetime as dt
import re
import zlib

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register
from webcheck_pro.modules._util import host_of, is_same_site, is_soft404_text, parse_iso_date, resolve_url

MAX_TXT = 512_000
# robots.txt paths are matched on whole path *words* (split at / . _ - and digits), so "/latest/" does
# not match "test", "/capital/" not "api" and "/golden/" not "old".
INTERESTING_WORDS = frozenset((
    "admin", "administrator", "backup", "backups", "bak", "private", "secret", "secrets", "config",
    "configuration", "internal", "staging", "stage", "dev", "devel", "test", "tests", "testing", "debug",
    "git", "svn", "env", "sql", "dump", "dumps", "db", "database", "login", "phpmyadmin", "pma", "cgi",
    "api", "old", "tmp", "temp", "upload", "uploads", "console", "panel", "manage", "manager", "hidden",
    "confidential", "beta", "logs", "log", "install", "setup", "actuator", "swagger", "graphql", "phpinfo",
    "cpanel", "webadmin", "sysadmin", "jenkins", "dashboard"))
_WORD_SPLIT_RE = re.compile(r"[^a-z]+")
INTERESTING_PREFIXES = ("wp-admin", "wp-login", "wp-config", "cgi-bin", "server-status", "server-info")


def is_interesting(path: str) -> bool:
    p = (path or "").lower()[:300]
    if any(x in p for x in INTERESTING_PREFIXES):
        return True
    return any(w in INTERESTING_WORDS for w in _WORD_SPLIT_RE.split(p) if w)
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
            "interesting": [p for p in disallow if is_interesting(p)][:50],
            "blocks_all": any(g["disallow"] == ["/"] or "/" in g["disallow"] for g in groups
                              if "*" in g["user_agents"])}


def gunzip_bounded(data: bytes, limit: int = 5_000_000) -> bytes | None:
    """Decompress a gzip body (sitemap.xml.gz) without ever producing more than ``limit`` bytes."""
    if not data.startswith(b"\x1f\x8b"):
        return None
    d = zlib.decompressobj(zlib.MAX_WBITS | 16)
    try:
        out = d.decompress(data, limit)
    except zlib.error:
        return None
    return out


def is_sitemap(text: str) -> bool:
    head = text.lstrip("\ufeff \t\r\n")[:4000].lower()
    return "<urlset" in head or "<sitemapindex" in head


def parse_sitemap(text: str) -> dict:
    locs = [m.group(1) for m in _LOC_RE.finditer(text[:5_000_000])][:50_000]
    return {"is_index": "<sitemapindex" in text[:2000].lower(), "url_count": len(locs), "urls": locs[:20]}


RFC3339_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})\Z")
_URI_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]{0,20}:\S{1,2000}\Z")
KNOWN_FIELDS = ("acknowledgments", "canonical", "contact", "encryption", "expires", "hiring", "policy",
                "preferred-languages", "csaf")


def _signed_body(text: str) -> tuple[str, bool]:
    """Strip an OpenPGP cleartext signature (RFC 4880 section 7): returns (signed text, signed?)."""
    head = text.lstrip("\ufeff \t\r\n")
    if not head.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        return text, False
    lines = head.splitlines()
    body: list[str] = []
    i = 1
    while i < len(lines) and lines[i].strip():          # armor headers ("Hash: SHA256") up to a blank line
        i += 1
    for ln in lines[i + 1:]:
        if ln.startswith("-----BEGIN PGP SIGNATURE-----"):
            break
        body.append(ln[2:] if ln.startswith("- ") else ln)   # dash-escaping
    return "\n".join(body), True


def parse_security_txt(text: str, now: dt.datetime | None = None, url: str = "",
                       content_type: str | None = None) -> dict:
    """Parse and validate security.txt. ``violations`` are RFC 9116 MUST-level problems, ``warnings``
    SHOULD-level ones. ``url`` is where the file was retrieved from (for the Canonical and HTTPS checks)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    body, signed = _signed_body(text[:MAX_TXT])
    fields: dict[str, list[str]] = {}
    for raw in body.splitlines()[:2000]:
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, _, v = line.partition(":")
        k = k.strip().lower()
        if re.fullmatch(r"[a-z-]{2,30}", k) and len(fields.get(k, [])) < 20:
            fields.setdefault(k, []).append(v.strip()[:500])
    violations: list[str] = []
    warnings: list[str] = []
    contacts = fields.get("contact", [])
    expires_all = fields.get("expires", [])
    exp_raw = expires_all[0] if expires_all else None
    exp = parse_iso_date(exp_raw)
    if not contacts:
        violations.append("Contact field missing (required)")
    if not expires_all:
        violations.append("Expires field missing (required)")
    elif len(expires_all) > 1:
        violations.append("Expires field appears more than once")
    if exp_raw is not None:
        if exp is None or not RFC3339_RE.match(exp_raw):
            violations.append(f"Expires is not an RFC 3339 date-time: {exp_raw[:60]!r}")
        if exp is not None and exp > now + dt.timedelta(days=366):
            warnings.append("Expires is more than a year in the future (RFC 9116 recommends less than a year)")
    for name in ("contact", "encryption", "policy", "acknowledgments", "hiring", "canonical", "csaf"):
        for v in fields.get(name, []):
            low = v.lower()
            if not _URI_RE.match(v):
                violations.append(f"{name.capitalize()} value is not a URI: {v[:80]!r}"
                                  + (" (use mailto:)" if name == "contact" and "@" in v else ""))
            elif low.startswith("http://"):
                violations.append(f"{name.capitalize()} uses http:// (web URIs must use https): {v[:80]}")
    if len(fields.get("preferred-languages", [])) > 1:
        violations.append("Preferred-Languages appears more than once")
    canonical = fields.get("canonical", [])
    canonical_ok = None
    if url:
        if url.lower().startswith("http://"):
            violations.append("security.txt is not served over HTTPS")
        if canonical:
            canonical_ok = url in canonical
            if not canonical_ok:
                warnings.append("the retrieval URL is not listed in Canonical")
        if "/.well-known/security.txt" not in url:
            warnings.append("file found only at the legacy /security.txt location (use /.well-known/)")
    ct = (content_type or "").lower()
    if content_type is not None:
        if not ct.startswith("text/plain"):
            violations.append(f"Content-Type is {content_type[:60]!r}, must be text/plain")
        elif "charset" in ct and "utf-8" not in ct:
            violations.append("charset is not utf-8")
    unknown = sorted(k for k in fields if k not in KNOWN_FIELDS)
    return {"contact": contacts, "expires": exp_raw, "expired": bool(exp and exp < now),
            "encryption": fields.get("encryption", []), "policy": fields.get("policy", []),
            "preferred_languages": (fields.get("preferred-languages") or [None])[0],
            "canonical": canonical, "canonical_matches": canonical_ok, "hiring": fields.get("hiring", []),
            "acknowledgments": fields.get("acknowledgments", []), "csaf": fields.get("csaf", []),
            "signed": signed, "signature_verified": False, "unknown_fields": unknown[:20],
            "violations": violations[:30], "warnings": warnings[:30],
            "valid": not violations and bool(contacts) and exp is not None}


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
            if resp.status != 200:
                continue
            text = resp.text
            raw = gunzip_bounded(resp.content)          # sitemap.xml.gz (not Content-Encoding)
            if raw is not None:
                text = raw.decode("utf-8", errors="replace")
            if is_sitemap(text):
                sm = {"url": resp.url, "compressed": raw is not None, **parse_sitemap(text)}
                break
        out["sitemap"] = sm or {"found": False}
        if sm:
            sm["found"] = True
        self.ctx.check_cancelled()

        # security.txt
        sec = None
        for path in ("/.well-known/security.txt", "/security.txt"):
            r, url = self._fetch_text(path)
            if r is not None and re.search(r"^[ \t]*(?:- )?(?:contact|expires)[ \t]*:", r.text[:MAX_TXT], re.I | re.M):
                final = r.url or url
                sec = {"url": final, "requested_url": url,
                       **parse_security_txt(r.text, url=final, content_type=r.headers.get("content-type"))}
                # a plain-http site cannot serve it over HTTPS: that is the site's problem, not the file's
                if not self.ctx.target.url.lower().startswith("https://"):
                    sec["violations"] = [v for v in sec["violations"] if "HTTPS" not in v]
                    sec["valid"] = not sec["violations"] and bool(sec["contact"]) and sec["expires"] is not None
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
            if sec["violations"]:
                self.add("security.txt does not conform to RFC 9116", Severity.LOW,
                         "security.txt has problems that RFC 9116 marks as MUST; researchers and automated tools "
                         "may ignore the file.",
                         evidence=f"{sec['url']}:\n" + "\n".join(f"- {v}" for v in sec["violations"][:10]),
                         recommendation="Fix the listed problems (Contact as mailto:/https: URIs, exactly one "
                                        "Expires in RFC 3339 format, served over HTTPS as text/plain; charset=utf-8).",
                         references=["https://www.rfc-editor.org/rfc/rfc9116#section-2.5",
                                     "https://securitytxt.org/"])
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
