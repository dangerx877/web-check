"""
Local, deliberately misconfigured HTTP servers used to test the security modules.

NEVER expose these servers beyond 127.0.0.1. They bind to loopback only.

    VulnerableHandler  - many classic misconfigurations (see ENDPOINTS below)
    HardenedHandler    - a well-configured site; should yield (almost) no findings
    Soft404Handler     - returns HTTP 200 + same page for EVERY path (false-positive trap)

Run manually:  python tests/vulnerable_server.py [port]
"""

from __future__ import annotations

import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VULN_INDEX = """<!DOCTYPE html>
<html lang="en"><head>
<title>Vulnerable Test Site</title>
<meta name="description" content="A deliberately insecure site for testing">
<meta name="generator" content="WordPress 4.7.1">
<meta property="og:title" content="Vuln Test">
<script src="/static/jquery-1.8.3.min.js"></script>
<script src="https://code.jquery.com/jquery-1.8.3.min.js"></script>
<script src="/static/angular.min.js?v=1.5.8"></script>
<link rel="stylesheet" href="http://insecure-cdn.example/style.css">
<link rel="stylesheet" href="/wp-content/themes/twenty/style.css">
</head><body>
<h1>Welcome</h1>
<!-- TODO remove: admin password is hunter2 -->
<a href="/redirect?url=/home">Home</a>
<a href="/login?next=/account">Login</a>
<a href="https://twitter.com/example">Twitter</a>
<a href="https://github.com/example">GitHub</a>
<a href="mailto:admin@example.test">Contact admin@example.test</a>
<img src="http://insecure-cdn.example/logo.png">
<form action="http://insecure.example/login" method="post"><input type="password" name="pw"></form>
<script>var apiKey = "AKIAABCDEFGHIJKLMNOP"; var gkey="AIzaSyA1234567890abcdefghijklmnopqrstuv";</script>
</body></html>"""

HARDENED_INDEX = """<!DOCTYPE html>
<html lang="en"><head><title>Hardened Test Site</title>
<meta name="description" content="A well configured site">
<script src="/static/app.js" integrity="sha384-abc" crossorigin="anonymous"></script>
</head><body><h1>Hello</h1><a href="/about">About</a></body></html>"""

HARDENED_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

# path -> (status, content-type, body) for the vulnerable server
VULN_FILES = {
    "/.git/HEAD": (200, "text/plain", "ref: refs/heads/main\n"),
    "/.git/config": (200, "text/plain", "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://github.com/x/y.git\n"),
    "/.env": (200, "text/plain", "APP_ENV=production\nDB_PASSWORD=supersecret\nAWS_SECRET_ACCESS_KEY=abc123\n"),
    "/.DS_Store": (200, "application/octet-stream", "\x00\x00\x00\x01Bud1" + "\x00" * 32),
    "/backup.sql": (200, "application/sql", "-- MySQL dump 10.13\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n"),
    "/phpinfo.php": (200, "text/html", "<html><title>phpinfo()</title><body>PHP Version 5.6.40</body></html>"),
    "/server-status": (200, "text/html", "<html><title>Apache Status</title><h1>Apache Server Status for localhost</h1></html>"),
    "/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nSitemap: /sitemap.xml\n"),
    "/sitemap.xml": (200, "application/xml", "<?xml version=\"1.0\"?><urlset><url><loc>/</loc></url></urlset>"),
    "/static/jquery-1.8.3.min.js": (200, "application/javascript", "/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n(function(){})();"),
    "/static/angular.min.js": (200, "application/javascript", "/*\n AngularJS v1.5.8\n (c) 2010-2016 Google, Inc.\n*/"),
    "/files/": (200, "text/html", "<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1>"
                                  "<a href=\"secret.txt\">secret.txt</a></body></html>"),
}


class _Base(BaseHTTPRequestHandler):
    server_version = "TestServer/1.0"
    sys_version = ""  # do not leak "Python/3.x" in the Server header
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, status, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode("latin-1", errors="replace") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            if isinstance(v, list):
                for item in v:
                    self.send_header(k, item)
            else:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


class VulnerableHandler(_Base):
    server_version = "Apache/2.2.15 (CentOS) PHP/5.6.40"

    def _common(self):
        h = {"X-Powered-By": "PHP/5.6.40", "Set-Cookie": ["PHPSESSID=abc123; path=/", "tracking=1; SameSite=None"]}
        origin = self.headers.get("Origin")
        if origin:  # reflects ANY origin with credentials (classic CORS misconfig)
            h["Access-Control-Allow-Origin"] = origin
            h["Access-Control-Allow-Credentials"] = "true"
        return h

    def do_GET(self):
        p = urllib.parse.urlsplit(self.path)
        h = self._common()
        if p.path in ("/", "/index.html"):
            return self._send(200, VULN_INDEX, headers=h)
        if p.path in ("/redirect", "/login"):  # open redirect
            q = urllib.parse.parse_qs(p.query)
            dest = (q.get("url") or q.get("next") or ["/"])[0]
            h["Location"] = dest
            return self._send(302, "", headers=h)
        if p.path in VULN_FILES:
            status, ctype, body = VULN_FILES[p.path]
            return self._send(status, body, ctype, headers=h)
        if "<script>" in urllib.parse.unquote(p.query):  # reflected XSS w/ stack trace on error
            return self._send(500, f"<pre>Traceback (most recent call last):\n  File \"app.py\"\nValueError: {urllib.parse.unquote(p.query)}</pre>", headers=h)
        return self._send(404, "<html><body><h1>Not Found</h1><p>Apache/2.2.15 (CentOS) Server at localhost</p></body></html>", headers=h)

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        h = self._common()
        h["Allow"] = "GET, HEAD, POST, PUT, DELETE, TRACE, OPTIONS"
        self._send(200, "", headers=h)

    def do_TRACE(self):  # TRACE enabled -> echoes request
        echo = f"TRACE {self.path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in self.headers.items())
        self._send(200, echo, "message/http")


class HardenedHandler(_Base):
    server_version = "nginx"

    def do_GET(self):
        p = urllib.parse.urlsplit(self.path)
        h = dict(HARDENED_HEADERS)
        h["Set-Cookie"] = "__Host-session=xyz; Path=/; Secure; HttpOnly; SameSite=Strict"
        if p.path == "/":
            return self._send(200, HARDENED_INDEX, headers=h)
        if p.path == "/robots.txt":
            return self._send(200, "User-agent: *\nAllow: /\n", "text/plain", headers=h)
        if p.path == "/.well-known/security.txt":
            return self._send(200, "Contact: mailto:security@example.test\nExpires: 2030-01-01T00:00:00Z\n",
                              "text/plain", headers=h)
        if p.path in ("/redirect", "/login"):
            h["Location"] = "/"
            return self._send(302, "", headers=h)
        return self._send(404, "<html><body>Not found</body></html>", headers=h)

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self._send(204, "", headers={"Allow": "GET, HEAD, OPTIONS", **HARDENED_HEADERS})

    def do_TRACE(self):
        self._send(405, "Method Not Allowed", headers=HARDENED_HEADERS)


class Soft404Handler(_Base):
    """Every path returns 200 with the same HTML - sensitive-file checks must NOT flag these."""
    server_version = "nginx"

    def do_GET(self):
        self._send(200, "<html><head><title>Shop</title></head><body>Welcome to our shop! "
                        f"You requested {urllib.parse.quote(self.path)}</body></html>")

    do_HEAD = do_GET


def start(handler: type[BaseHTTPRequestHandler], port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    """Start a server on 127.0.0.1 in a daemon thread. Returns (server, base_url)."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    for i, hcls in enumerate((VulnerableHandler, HardenedHandler, Soft404Handler)):
        _srv, url = start(hcls, port + i)
        print(f"{hcls.__name__:18} {url}")
    threading.Event().wait()
