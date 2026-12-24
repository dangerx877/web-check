"""Directory listing detection on the main page, common directories and directories seen in links.

Signatures follow OWASP ZAP's "Directory Browsing" rule (10033/0, Apache-2.0,
https://github.com/zaproxy/zap-extensions) plus nginx/Caddy/Jetty/Node/Go variants. A page only counts
as a listing if the signature matches AND it links to at least one entry. File names in the listing are
classified: backups, dumps, keys and env files raise the severity to HIGH.
"""

from __future__ import annotations

import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import main_page_parsed, parse_html, resolve, safe_request, same_origin

COMMON_DIRS = ["/files/", "/uploads/", "/images/", "/img/", "/backup/", "/backups/", "/static/", "/assets/",
               "/js/", "/css/", "/media/", "/downloads/", "/tmp/", "/logs/", "/data/"]
MAX_DIRS = 25

LISTING_PATTERNS = [
    ("Apache/nginx autoindex", re.compile(r"<title>\s*Index of /", re.I)),
    ("Apache/nginx autoindex", re.compile(r"<h1>\s*Index of /", re.I)),
    ("Python http.server", re.compile(r"<title>\s*Directory listing for /", re.I)),
    ("IIS directory browsing", re.compile(r"\[To Parent Directory\]</a>", re.I)),
    ("IIS directory browsing", re.compile(r"<title>[^<]{0,100} - /[^<]{0,200}</title>[\s\S]{0,500}"
                                          r"\[To Parent Directory\]", re.I)),
    ("Tomcat/Jetty listing", re.compile(r"<title>\s*Directory Listing For /", re.I)),
    ("lighttpd/other", re.compile(r"<h2>\s*Index of /", re.I)),
    ("Jetty listing", re.compile(r"<title>\s*Directory: /", re.I)),
    ("Caddy file browser", re.compile(r"<title>\s*/[^<]{0,300}</title>[\s\S]{0,4000}?caddy", re.I)),
    ("Node http-server/serve", re.compile(r"<title>\s*(?:Index of|Files within) /", re.I)),
    ("WebDAV/other listing", re.compile(r"<title>\s*Index of\s*</title>", re.I)),
]

# Listed entries that make an index much worse (names only; the files themselves are not fetched).
SENSITIVE_NAME_RE = re.compile(
    r"(?:\.(?:sql|sqlite3?|db|bak|backup|old|orig|save|swp|tar|tgz|gz|zip|rar|7z|pem|key|pfx|p12|kdbx|"
    r"ovpn|log|env|conf|cfg|ini)$|^\.env|^\.git$|^\.htpasswd$|^id_(?:rsa|dsa|ecdsa|ed25519)$|"
    r"(?:^|[._-])(?:backup|dump|passwords?|credentials?)(?:[._-]|$)|~$)", re.I)


def detect_listing(html: str) -> str | None:
    """Return the listing flavour if the HTML looks like an auto-generated directory index."""
    head = (html or "")[:200_000]
    for name, rx in LISTING_PATTERNS:
        if rx.search(head):
            # an index lists entries: require at least one same-site link (articles titled "Index of /..."
            # usually link elsewhere, error pages not at all)
            if not re.search(r"<a\s[^>]{0,300}href\s*=\s*[\"']?(?![a-z][a-z0-9+.-]{0,20}:|//|#|\?)[^\s\"'>]",
                             head, re.I):
                return None
            return name
    return None


def listed_entries(html: str, limit: int = 500) -> list[str]:
    """Entry names (relative links) of a directory index, excluding sort links and the parent entry."""
    out: list[str] = []
    for t in parse_html((html or "")[:200_000]).find("a"):
        href = (t.attrs.get("href") or "").strip()
        if not href or href.startswith(("?", "#", "..", "//")) or "://" in href or href.lower().startswith(
                ("javascript:", "mailto:", "data:")):
            continue
        name = urllib.parse.unquote(href.split("?", 1)[0]).rstrip("/")
        if href.startswith("/"):            # IIS lists absolute paths: keep the last segment
            name = name.rsplit("/", 1)[-1]
        name = name[:200]
        if name and name not in out:
            out.append(name)
        if len(out) >= limit:
            break
    return out


def sensitive_entries(names: list[str]) -> list[str]:
    return [n for n in names if SENSITIVE_NAME_RE.search(n.rsplit("/", 1)[-1])][:50]


def dirs_from_links(page, base: str, limit: int = 10) -> list[str]:
    out = []
    for t in page.tags:
        ref = t.attrs.get("src") or t.attrs.get("href") or ""
        if not ref or t.name not in ("a", "link", "script", "img", "source"):
            continue
        u = resolve(base, ref)
        if not u.startswith(("http://", "https://")) or not same_origin(u, base):
            continue
        path = urllib.parse.urlsplit(u).path
        if "/" not in path.strip("/"):
            continue
        d = path.rsplit("/", 1)[0] + "/"
        if d != "/" and d not in out and len(d) < 200:
            out.append(d)
        if len(out) >= limit:
            break
    return out


@register
class DirectoryListing(BaseModule):
    name = "directory_listing"
    label = "Directory Listing"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = "Looks for auto-generated directory indexes ('Index of /') on common and linked directories."
    order = 60

    def run(self):
        r, page = main_page_parsed(self.ctx)
        hits = []
        flavour = detect_listing(r.text) if r.status == 200 else None
        if flavour:
            hits.append({"url": r.url, "flavour": flavour, "status": r.status, "body": r.text})
        dirs = list(dict.fromkeys(COMMON_DIRS + dirs_from_links(page, r.url)))[:MAX_DIRS]

        def check(path):
            resp = safe_request(self.ctx, "GET", self.ctx.url(path), follow_redirects=False, max_body=65536)
            if resp is None or resp.status != 200:
                return None
            if "html" not in (resp.headers.get("content-type") or "html").lower():
                return None
            fl = detect_listing(resp.text)
            return {"url": resp.url, "flavour": fl, "status": resp.status, "body": resp.text} if fl else None

        with ThreadPoolExecutor(6) as pool:
            for res in pool.map(check, dirs):
                if res and res["url"] not in [h["url"] for h in hits]:
                    hits.append(res)
        for h in hits:
            body = h.pop("body", "")
            entries = listed_entries(body)
            risky = sensitive_entries(entries)
            h["entries"] = len(entries)
            h["sensitive_entries"] = risky
            sev = Severity.HIGH if risky else Severity.MEDIUM
            self.add(f"Directory listing enabled: {urllib.parse.urlsplit(h['url']).path}", sev,
                     f"The server returns an auto-generated index ({h['flavour']}), exposing file names that may "
                     "include backups, source code or private documents."
                     + (f" The listing includes sensitive-looking files: {', '.join(risky[:10])}." if risky else ""),
                     evidence=f"GET {h['url']} -> {h['status']} (directory index signature, {len(entries)} entries)"
                              + (f"\nSensitive entries: {', '.join(risky[:20])}" if risky else ""),
                     recommendation="Disable automatic indexes (Apache: Options -Indexes; nginx: autoindex off; "
                                    "IIS: directoryBrowse enabled=false) and add index files.",
                     references=["https://cwe.mitre.org/data/definitions/548.html",
                                 "https://owasp.org/www-project-web-security-testing-guide/latest/"
                                 "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
                                 "04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"])
        return {"checked": dirs, "listings": hits}
