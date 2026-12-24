"""Legacy v1 tool (osint_checks.py): regression and fuzz tests for the fixes in docs/improvements/20-fuzz.md.
No internet: a local HTTP server and fake resolvers only."""

from __future__ import annotations

import struct
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fuzz_helpers import (
    HOSTILE,
    ITERATIONS,
    assert_linear,
    collect_crashes,
    mutate_bytes,
    rand_bytes,
    rng,
)

import osint_checks as oc


# ------------------------------------------------------------------------------ SPF / DMARC --
@pytest.mark.parametrize("txt,expected", [
    ("v=spf1 -all", True), ("V=SPF1 include:_spf.example.net ~all", True), ("v=spf1", True), ("  v=spf1 a ", True),
    ("v=spf10 -all", False), ("v=spf1x", False), ("v=spf2.0/pra -all", False), ("xv=spf1 -all", False),
    ("v=spf1-all", False), ("", False),
])
def test_spf_version_tag_exact(txt, expected):
    assert oc.is_spf_record(txt) is expected


@pytest.mark.parametrize("txt,version,expected", [
    ("v=DMARC1; p=reject", "DMARC1", True), ("v = DMARC1 ; p=none", "DMARC1", True), ("V=dmarc1", "DMARC1", True),
    ("v=DMARC10; p=reject", "DMARC1", False), ("v=DMARC1x; p=reject", "DMARC1", False),
    ("p=reject; v=DMARC1", "DMARC1", False), ("v=STSv1; id=1", "STSv1", True), ("v=STSv10; id=1", "STSv1", False),
    ("v=BIMI1; l=https://e/l.svg", "BIMI1", True), ("v=BIMI", "BIMI1", False), ("", "DMARC1", False),
])
def test_tag_value_version_exact(txt, version, expected):
    assert oc.has_version_tag(txt, version) is expected


def test_email_security_uses_exact_tags(monkeypatch):
    answers = {("example.com", "TXT"): ["v=spf10 -all", "v=spf1 -all", "google-site-verification=x"],
               ("_dmarc.example.com", "TXT"): ["v=DMARC10; p=none", "v=DMARC1; p=reject"],
               ("default._bimi.example.com", "TXT"): [], ("_mta-sts.example.com", "TXT"): ["v=STSv10; id=1"]}
    monkeypatch.setattr(oc, "dns_query", lambda name, qt, server=None: answers.get((name, qt), []))
    out = oc.check_email_security(oc.Target.parse("example.com"))
    assert out["SPF"] == ["v=spf1 -all"]
    assert out["DMARC"] == ["v=DMARC1; p=reject"]
    assert out["MTA-STS"] == "not found"


# ---------------------------------------------------------------------------------- Target --
@pytest.mark.parametrize("text,url,host,port", [
    ("example.com", "https://example.com/", "example.com", 443),
    ("HTTP://Example.COM.:8080/a?b=1#f", "http://example.com:8080/a?b=1", "example.com", 8080),
    ("https://user:secret@example.com/", "https://example.com/", "example.com", 443),
    ("http://[2001:db8::1]:8080/", "http://[2001:db8::1]:8080/", "2001:db8::1", 8080),
])
def test_target_parse(text, url, host, port):
    t = oc.Target.parse(text)
    assert (t.url, t.host, t.port) == (url, host, port)
    assert "secret" not in t.url


@pytest.mark.parametrize("text", ["", "   ", "ftp://example.com/", "file:///etc/passwd", "gopher://e/",
                                  "example.com:99999", "exa mple.com", "https://", "http://[::1"])
def test_target_parse_rejects(text):
    with pytest.raises(ValueError):
        oc.Target.parse(text)


def test_target_origin_ipv6_and_ports():
    assert oc.Target.parse("http://[::1]:8080/x").origin == "http://[::1]:8080"
    assert oc.Target.parse("https://example.com:443/").origin == "https://example.com"
    assert oc.Target.parse("http://example.com:443/").origin == "http://example.com:443"


def test_target_parse_never_crashes():
    r = rng(200)
    from fuzz_helpers import mutate_text
    inputs = [mutate_text("https://u:p@[2001:db8::1]:8443/a?b#c", r) for _ in range(ITERATIONS)] + HOSTILE
    bad = collect_crashes(oc.Target.parse, inputs, allowed=(ValueError,))
    assert not bad, "\n".join(bad)


# ----------------------------------------------------------------------------- HTTP helpers --
def test_decode_body_bogus_charset():
    assert oc.decode_body("é".encode(), "x-bogus-charset") == "é"
    assert oc.decode_body("é".encode("latin-1"), "latin-1") == "é"
    assert oc.decode_body(b"\xff", None) == "\ufffd"


FAKE = {"public.example": ["93.184.215.14"], "evil.example": ["127.0.0.1"], "lab.internal": ["10.0.0.5"],
        "lab2.internal": ["10.0.0.6"], "meta.example": ["169.254.169.254"]}


@pytest.mark.parametrize("start,new", [
    ("https://public.example/", "file:///etc/passwd"), ("https://public.example/", "ftp://public.example/x"),
    ("https://public.example/", "http://evil.example/"), ("https://public.example/", "http://127.0.0.1:8080/"),
    ("https://public.example/", "http://[::1]/"), ("https://public.example/", "http://meta.example/latest"),
    ("https://public.example/", "http://[::ffff:169.254.169.254]/"),
])
def test_redirect_guard_refuses(start, new):
    with pytest.raises(urllib.error.URLError):
        oc.check_redirect_target(start, new, resolve=lambda h: FAKE.get(h, [h] if h[:1].isdigit() or ":" in h else []))


@pytest.mark.parametrize("start,new", [
    ("https://public.example/", "https://public.example/login"), ("http://public.example/", "https://public.example/"),
    ("https://lab.internal/", "http://lab2.internal/"),       # private target: lab use stays possible
])
def test_redirect_guard_allows(start, new):
    oc.check_redirect_target(start, new, resolve=lambda h: FAKE.get(h, []))


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/bogus-charset":
            body = "café".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=x-not-a-charset")
        elif self.path == "/to-file":
            body = b""
            self.send_response(302)
            self.send_header("Location", "file:///etc/passwd")
        else:
            body = b"<html><title>t</title></html>"
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_http_get_bogus_charset(server):
    _final, status, _h, body, _ms, _r = oc._http_get(server + "/bogus-charset")
    assert status == 200 and body == "café"


def test_http_get_does_not_follow_file_redirect(server):
    # urllib refuses the file: Location (HTTPError, reported as the 302 itself); never reads the file
    try:
        _final, status, _h, body, _ms, _r = oc._http_get(server + "/to-file")
    except urllib.error.URLError:
        return
    assert status == 302 and "root:" not in body


# ------------------------------------------------------------------------------------- DNS --
def test_encode_qname():
    assert oc.encode_qname("example.com.") == b"\x07example\x03com\x00"
    assert oc.encode_qname("bücher.example") == b"\x0dxn--bcher-kva\x07example\x00"
    for bad in ("a" * 64 + ".com", ".".join(["a" * 63] * 5), "a..b", ""):
        with pytest.raises(ValueError):
            oc.encode_qname(bad)


def _answer(rdata: bytes, rtype: int = 16) -> bytes:
    hdr = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    q = b"\x07example\x03com\x00" + struct.pack("!HH", rtype, 1)
    a = b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
    return hdr + q + a


def test_dns_wire_parsers_bounded_on_hostile_packets():
    """_read_name/_parse_rdata parse attacker-controlled UDP answers: only the errors dns_query catches may
    escape, compression-pointer loops terminate and every call is fast."""
    r = rng(201)
    seeds = [_answer(b"\x0bv=spf1 -all"), _answer(b"\x00\x0a\x04mail\xc0\x0c", 15),
             _answer(b"\xc0\x0c\xc0\x0c" + b"\x00" * 20, 6), _answer(b"\x00\x05issue\x00", 257),
             _answer(b"\x7f\x00\x00\x01", 1), b"\xc0\x0c" * 50]
    allowed = (IndexError, struct.error, ValueError, OSError, UnicodeError)

    def run(pkt):
        oc._read_name(pkt, 12)
        for rtype in (1, 2, 5, 6, 15, 16, 28, 257, 99):
            try:
                oc._parse_rdata(rtype, pkt, 12, max(0, len(pkt) - 12))
            except allowed:
                pass
    inputs = [mutate_bytes(r.choice(seeds), r) for _ in range(ITERATIONS)] + [rand_bytes(r, 600) for _ in range(50)]
    bad = collect_crashes(run, inputs, allowed=allowed, max_seconds_per_call=0.5)
    assert not bad, "\n".join(bad)
    loop = b"\x00" * 12 + b"\xc0\x0c"            # pointer to itself
    assert oc._read_name(loop, 12)[0] == ""


# ------------------------------------------------------------------------------- page / HSTS --
PAGE = ('<html lang="en"><head><title>Acme &amp; Co</title><meta name="description" content="Widgets">'
        '<meta content="WordPress 6.4" name="generator"></head><body>'
        '<a href="/about">a</a><a href="https://blog.example.com/x">b</a><a href="https://evilexample.com/">c</a>'
        '<a href="https://twitter.com/acme">t</a><a href="https://dropbox.com/s/x">d</a><a href="javascript:x">j</a>'
        'Contact security@example.com or info@example.com; jane.doe@example.com; sales@other.org</body></html>')


def test_parse_page():
    p = oc.parse_page(PAGE, "https://www.example.com/", "example.com")
    assert p["title"] == "Acme & Co" and p["language"] == "en"
    assert p["meta"]["description"] == "Widgets" and p["meta"]["generator"] == "WordPress 6.4"
    hosts = {u.split("/")[2] for u in p["external"]}
    assert "evilexample.com" in hosts and "blog.example.com" not in hosts       # suffix confusion fixed
    assert p["social"] == ["https://twitter.com/acme"]                           # dropbox.com is not x.com
    assert p["role_emails"] == ["info@example.com", "security@example.com"]      # no personal addresses


@pytest.mark.parametrize("unit", ["<title>", "<meta ", "<a ", "<a href=", "a", "a@", "<", "=\"", "a.a"])
def test_parse_page_linear(unit):
    assert_linear(lambda b: oc.parse_page(b, "https://example.com/", "example.com"), lambda n: unit * n, 20_000,
                  label=f"parse_page {unit!r}")


def test_parse_page_never_crashes():
    from fuzz_helpers import mutate_text
    r = rng(202)
    inputs = [mutate_text(PAGE, r, tokens=("<a href='", "<meta ", "\"", "'", ">", "<title>", "@", "[::1")) for _ in
              range(ITERATIONS)]
    bad = collect_crashes(lambda b: oc.parse_page(b, "https://example.com/", "example.com"), inputs)
    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("value,expected", [
    ("max-age=31536000; includeSubDomains; preload", 31536000), ("Max-Age=600", 600), ('max-age="600"', 600),
    ("includeSubDomains; MAX-AGE = 60 ;preload", 60), ("max-age=abc", 0), ("xmax-age=5", 0), ("max-age=²", 0), ("", 0),
])
def test_hsts_max_age(value, expected):
    assert oc.hsts_max_age(value) == expected
