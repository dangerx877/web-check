"""Directory listing detection on the main page, common directories and directories seen in links."""

from __future__ import annotations

import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import main_page_parsed, resolve, safe_request, same_origin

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
]


def detect_listing(html: str) -> str | None:
    """Return the listing flavour if the HTML looks like an auto-generated directory index."""
    head = (html or "")[:200_000]
    for name, rx in LISTING_PATTERNS:
        if rx.search(head):
            return name
    return None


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
        flavour = detect_listing(r.text)
        if flavour:
            hits.append({"url": r.url, "flavour": flavour, "status": r.status})
        dirs = list(dict.fromkeys(COMMON_DIRS + dirs_from_links(page, r.url)))[:MAX_DIRS]

        def check(path):
            resp = safe_request(self.ctx, "GET", self.ctx.url(path), follow_redirects=False, max_body=65536)
            if resp is None or resp.status != 200:
                return None
            if "html" not in (resp.headers.get("content-type") or "html").lower():
                return None
            fl = detect_listing(resp.text)
            return {"url": resp.url, "flavour": fl, "status": resp.status} if fl else None

        with ThreadPoolExecutor(6) as pool:
            for res in pool.map(check, dirs):
                if res and res["url"] not in [h["url"] for h in hits]:
                    hits.append(res)
        for h in hits:
            self.add(f"Directory listing enabled: {urllib.parse.urlsplit(h['url']).path}", Severity.MEDIUM,
                     f"The server returns an auto-generated index ({h['flavour']}), exposing file names that may "
                     "include backups, source code or private documents.",
                     evidence=f"GET {h['url']} -> {h['status']} (directory index signature)",
                     recommendation="Disable automatic indexes (Apache: Options -Indexes; nginx: autoindex off; "
                                    "IIS: directoryBrowse enabled=false) and add index files.",
                     references=["https://cwe.mitre.org/data/definitions/548.html",
                                 "https://owasp.org/www-project-web-security-testing-guide/latest/"
                                 "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
                                 "04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"])
        return {"checked": dirs, "listings": hits}
