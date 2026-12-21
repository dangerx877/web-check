"""Local multi-page test website for crawler integration tests (records every request)."""

from __future__ import annotations

import gzip
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOREM = ("Solar panels convert sunlight into electricity using photovoltaic cells made of silicon. "
         "Modern installations include inverters batteries and monitoring software for homes and businesses. "
         "Efficiency has improved steadily over the past decade while costs have fallen dramatically. ")

NEAR = ("Wind farms generate renewable power from moving air with large three blade turbines mounted on tall towers. "
        "Offshore projects benefit from stronger and steadier winds although construction and maintenance cost more. "
        "Grid operators balance supply using forecasts storage and interconnectors across neighbouring regions. "
        "Planning approval considers noise wildlife visual impact and community benefit funds for local residents. "
        "Our {} engineers survey sites measure wind speeds and design layouts that maximise annual energy yield. "
        "Turbine technology keeps advancing with longer blades lighter materials and smarter control systems. "
        "Maintenance crews inspect gearboxes generators and blade edges using drones rope access and sensors. "
        "Predictive analytics detect vibration anomalies early so that repairs happen before costly failures. "
        "Decommissioning plans recycle steel towers copper cabling and increasingly the composite blade shells. "
        "Hybrid parks combine wind solar and batteries to deliver firm capacity during evening demand peaks. "
        "Community ownership schemes let residents invest directly and share the revenue from local turbines. "
        "Research institutes test floating foundations that open deep water areas to commercial development.")


def page(title: str, body: str, head: str = "", lang: str = "en") -> bytes:
    return (f"<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><title>{title}</title>"
            f"<meta name=\"viewport\" content=\"width=device-width\">{head}</head>"
            f"<body><nav><a href=\"/\">Home</a></nav><main>{body}</main><footer>Footer text</footer></body></html>"
            ).encode("utf-8")


class SiteState:
    def __init__(self, crawl_delay: float = 0.0, slow: float = 0.3, bench_pages: int = 0):
        self.hits: list[tuple[str, str, float]] = []
        self.lock = threading.Lock()
        self.version = 1
        self.crawl_delay = crawl_delay
        self.slow = slow
        self.bench_pages = bench_pages
        self.base = ""

    def paths(self, method: str | None = None) -> list[str]:
        with self.lock:
            return [p for m, p, _ in self.hits if method is None or m == method]


def make_handler(st: SiteState):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # noqa: D401
            pass

        def _send(self, code: int, body: bytes = b"", ctype: str = "text/html; charset=utf-8",
                  headers: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):  # noqa: C901
            path = self.path
            with st.lock:
                st.hits.append((self.command, path, time.monotonic()))
            b = st.base
            if st.bench_pages:
                return self._bench(path)
            if path == "/robots.txt":
                txt = ("User-agent: *\nDisallow: /private/\n"
                       + (f"Crawl-delay: {st.crawl_delay}\n" if st.crawl_delay else "")
                       + "\nUser-agent: BadBot\nDisallow: /\n\n"
                       f"Sitemap: {b}/sitemap_index.xml\n")
                return self._send(200, txt.encode(), "text/plain")
            if path == "/sitemap_index.xml":
                xml = ('<?xml version="1.0" encoding="UTF-8"?>'
                       '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                       f'<sitemap><loc>{b}/sitemap-pages.xml.gz</loc></sitemap>'
                       f'<sitemap><loc>{b}/sitemap-blog.xml</loc><lastmod>2026-01-01</lastmod></sitemap>'
                       '</sitemapindex>')
                return self._send(200, xml.encode(), "application/xml")
            if path == "/sitemap-pages.xml.gz":
                xml = ('<?xml version="1.0" encoding="UTF-8"?>'
                       '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                       f'<url><loc>{b}/</loc><priority>1.0</priority><changefreq>daily</changefreq></url>'
                       f'<url><loc>{b}/about</loc><lastmod>2026-05-01T10:00:00+00:00</lastmod></url>'
                       f'<url><loc>{b}/orphan</loc></url>'
                       f'<url><loc>{b}/private/secret</loc></url>'
                       f'<url><loc>{b}/bad-entry</loc><priority>2.0</priority><lastmod>yesterday</lastmod></url>'
                       '</urlset>')
                return self._send(200, gzip.compress(xml.encode()), "application/gzip")
            if path == "/sitemap-blog.xml":
                xml = ('<?xml version="1.0" encoding="UTF-8"?>'
                       '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                       f'<url><loc>{b}/blog/post-1</loc></url></urlset>')
                return self._send(200, xml.encode(), "application/xml")
            if path in ("/sitemap.xml",):
                return self._send(404, page("Not found", "<p>nope</p>"))
            if path == "/":
                body = ("<h1>Acme Solar</h1><p>" + LOREM + "</p>"
                        '<a href="/about">About us</a> <a href="/products">Products</a> <a href="/blog/">Blog</a> '
                        '<a href="/dup-a">Dup A</a> <a href="/dup-b?utm_source=x">Dup B</a> '
                        '<a href="/near-1">Near 1</a> <a href="/near-2">Near 2</a> '
                        '<a href="/missing">Missing page</a> <a href="/server-error">Server error</a> '
                        '<a href="/redirect-1">Redirecting</a> <a href="/loop-a">Loop</a> '
                        '<a href="/noindex">Noindex</a> <a href="/nofollowed" rel="nofollow">Nofollow</a> '
                        '<a href="/private/secret">Secret</a> <a href="/changing">Changing</a> '
                        '<a href="/deep/1">Deep</a> <a href="/slow">Slow</a> <a href="/doc.pdf">PDF</a> '
                        f'<a href="http://localhost:1/ext">External</a> <a href="mailto:x@example.com">Mail</a>'
                        '<img src="/logo.png"><img src="/missing.png" alt="gone">')
                return self._send(200, page("Acme Solar – Home", body,
                                            '<meta name="description" content="Acme solar home page">'))
            if path == "/about":
                body = ('<h1>About Acme</h1><p>' + LOREM + '</p>'
                        '<div itemscope itemtype="https://schema.org/Organization">'
                        '<span itemprop="name">Acme Solar Ltd</span>'
                        '<a itemprop="url" href="/">site</a></div>')
                head = ('<meta property="og:title" content="About Acme"><meta property="og:type" content="website">'
                        '<meta name="twitter:card" content="summary">')
                return self._send(200, page("About Acme Solar", body, head))
            if path == "/products":
                ld = ('{"@context":"https://schema.org","@type":"Product","name":"Panel X200",'
                      '"offers":{"@type":"Offer","price":"199.00","priceCurrency":"EUR"}}')
                body = ('<h1>Products</h1><p>Our photovoltaic panel range for rooftops.</p>'
                        '<div vocab="https://schema.org/" typeof="Product"><span property="name">Panel X300</span></div>')
                return self._send(200, page("Products", body, f'<script type="application/ld+json">{ld}</script>'
                                                              '<script type="application/ld+json">{bad json</script>'))
            if path == "/blog/":
                return self._send(200, page("Blog", '<h1>Blog</h1><a href="/blog/post-1">Post 1</a>'
                                                    '<a href="/blog/post-2">Post 2</a>'))
            if path.startswith("/blog/post-"):
                n = path.rsplit("-", 1)[1]
                return self._send(200, page(f"Post {n}", f"<h1>Post {n}</h1><p>Blog post number {n} about "
                                                         f"zebrafish{n} wind turbines.</p>"))
            if path in ("/dup-a", "/dup-b"):
                return self._send(200, page("Duplicate", "<h1>Same</h1><p>" + LOREM * 2 + "</p>"))
            if path in ("/near-1", "/near-2"):
                extra = "friendly" if path.endswith("1") else "helpful"
                return self._send(200, page("Near " + path[-1], "<h1>Near</h1><p>" + NEAR.format(extra) + "</p>"))
            if path == "/server-error":
                return self._send(500, page("Error", "<p>boom</p>"))
            if path == "/redirect-1":
                return self._send(301, b"", headers={"Location": "/redirect-2"})
            if path == "/redirect-2":
                return self._send(302, b"", headers={"Location": f"{b}/about"})
            if path == "/loop-a":
                return self._send(302, b"", headers={"Location": "/loop-b"})
            if path == "/loop-b":
                return self._send(302, b"", headers={"Location": "/loop-a"})
            if path == "/noindex":
                return self._send(200, page("Hidden", '<h1>Hidden</h1><p>unique noindexword content</p>'
                                                      '<a href="/hidden-child">child</a>',
                                            '<meta name="robots" content="noindex, nofollow">'))
            if path == "/changing":
                txt = ("<h1>News</h1><p>Version one text about quarterly results.</p>" if st.version == 1 else
                       "<h1>News</h1><p>Version two text about annual results and more.</p>")
                return self._send(200, page("News v%d" % st.version, txt))
            if path.startswith("/deep/"):
                n = int(path.rsplit("/", 1)[1])
                return self._send(200, page(f"Deep {n}", f'<h1>Deep {n}</h1><a href="/deep/{n + 1}">next</a>'))
            if path == "/slow":
                time.sleep(st.slow)
                return self._send(200, page("Slow", "<h1>Slow</h1><p>slow page</p>"))
            if path == "/orphan":
                return self._send(200, page("Orphan", "<h1>Orphan</h1><p>only in the sitemap</p>"))
            if path == "/doc.pdf":
                return self._send(200, b"%PDF-1.4 fake" * 10, "application/pdf")
            if path == "/logo.png":
                return self._send(200, b"\x89PNG....", "image/png")
            if path in ("/private/secret", "/hidden-child", "/nofollowed"):
                return self._send(200, page("x", "<p>x</p>"))
            return self._send(404, page("Not found", "<p>not found</p>"))

        def _bench(self, path: str):
            n = st.bench_pages
            if path == "/robots.txt":
                return self._send(404, b"", "text/plain")
            if path == "/" or path.startswith("/p/"):
                i = 0 if path == "/" else int(path.rsplit("/", 1)[1])
                links = "".join(f'<a href="/p/{(i * 7 + k) % n}">page {(i * 7 + k) % n}</a> ' for k in range(1, 8))
                return self._send(200, page(f"Bench {i}", f"<h1>Page {i}</h1><p>{LOREM} item{i}</p>{links}"))
            return self._send(404, b"nf", "text/plain")
    return H


def start(state: SiteState) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    srv.daemon_threads = True
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    state.base = url
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, url
