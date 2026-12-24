"""Fuzz / property tests for the SSRF scope guards (core.context, platform.http, the REST API's private-target
check), URL canonicalisation (crawler.urls) and the ReDoS-safe URL filter compiler.

No network: DNS is replaced by a fake ``getaddrinfo`` that maps test names and otherwise only resolves
numeric host forms (``AI_NUMERICHOST``), which the OS does without any query.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import time

import pytest
from fuzz_helpers import (
    HOSTILE,
    ITERATIONS,
    assert_linear,
    collect_crashes,
    mutate_text,
    rng,
)

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

REPORT = "reported in docs/improvements/20-fuzz.md"

# Every one of these must be classified non-public (loopback, private, link-local, CGNAT, reserved,
# metadata endpoints, IPv4-mapped / 6to4 / Teredo forms).
NON_PUBLIC = [
    "127.0.0.1", "127.255.255.254", "0.0.0.0", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
    "169.254.169.254", "100.64.0.1", "100.127.255.255", "192.0.0.8", "192.0.2.1", "198.18.0.1",
    "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
    "::", "::1", "fe80::1", "fe80::1%eth0", "fc00::1", "fd00:ec2::254", "ff02::1", "2001:db8::1", "100::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "0:0:0:0:0:ffff:7f00:0001", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
    "2002:7f00:1::", "2002:a9fe:a9fe::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "64:ff9b:1::a00:1",
    "not-an-ip", "", "::ffff:999.0.0.1",
]
PUBLIC = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"]


@pytest.mark.parametrize("ip", NON_PUBLIC)
def test_ip_is_non_public_known_forms(ip):
    from webcheck_pro.core.context import ip_is_non_public
    assert ip_is_non_public(ip) is True


def test_ip_is_non_public_inet_aton_shorthand():
    """'1.2.3' is what getaddrinfo dials as 1.2.0.3, so the guard must judge it as that address."""
    from webcheck_pro.core.context import ip_is_non_public
    assert ip_is_non_public("1.2.3") == ip_is_non_public("1.2.0.3")
    assert ip_is_non_public("127.1") is True and ip_is_non_public("2130706433") is True


@pytest.mark.parametrize("ip", PUBLIC)
def test_ip_is_non_public_public_forms(ip):
    from webcheck_pro.core.context import ip_is_non_public
    assert ip_is_non_public(ip) is False


@pytest.mark.parametrize("ip", ["64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "::ffff:0:7f00:1", "::7f00:1"])
def test_ip_is_non_public_embedded_ipv4_regression(ip):
    from webcheck_pro.core.context import ip_is_non_public
    assert ip_is_non_public(ip) is True


def test_ip_is_non_public_property_random_v4():
    """For random IPv4 addresses: the v4 and IPv4-mapped forms agree, the 6to4 form is at least as strict
    (6to4 is deprecated, RFC 7526, and the guard refuses it), and special-purpose blocks are non-public."""
    from webcheck_pro.core.context import ip_is_non_public
    special = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                                                    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
                                                    "224.0.0.0/4", "240.0.0.0/4")]
    r = rng(100)
    for _ in range(5000):
        v4 = ipaddress.IPv4Address(r.getrandbits(32))
        a = ip_is_non_public(str(v4))
        assert ip_is_non_public(f"::ffff:{v4}") == a, v4
        sixto4 = ip_is_non_public(str(ipaddress.IPv6Address((0x2002 << 112) | (int(v4) << 80))))
        assert sixto4 or not a, v4
        if any(v4 in n for n in special):
            assert a, v4


def test_ip_is_non_public_never_raises():
    from webcheck_pro.core.context import ip_is_non_public
    bad = collect_crashes(ip_is_non_public, [mutate_text("::ffff:127.0.0.1%eth0", rng(101)) for _ in range(ITERATIONS)]
                          + HOSTILE, check=lambda _x, out: isinstance(out, bool) or (_ for _ in ()).throw(
                              AssertionError("not a bool")))
    assert not bad, bad


# --------------------------------------------------------------------------------- fake DNS --
FAKE_DNS = {"example.com": ["93.184.215.14"], "rebind.example.net": ["127.0.0.1"],
            "meta.example.net": ["169.254.169.254"], "mixed.example.net": ["93.184.215.15", "10.1.2.3"],
            "v6loop.example.net": ["::1"], "mapped.example.net": ["::ffff:127.0.0.1"]}


@pytest.fixture
def fake_dns(monkeypatch):
    real = socket.getaddrinfo

    def fake(host, port, family=0, type=0, proto=0, flags=0):
        h = host.decode() if isinstance(host, bytes) else str(host)
        h = h.encode("idna").decode("ascii").lower().rstrip(".") if h else h
        if h in FAKE_DNS:
            out = []
            for ip in FAKE_DNS[h]:
                fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
                out.append((fam, socket.SOCK_STREAM, 6, "", (ip, port or 0) if fam == socket.AF_INET
                            else (ip, port or 0, 0, 0)))
            return out
        return real(host, port, family, type, proto, flags | socket.AI_NUMERICHOST)   # never a DNS query
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return fake


def _numeric_resolves(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None, flags=socket.AI_NUMERICHOST)
        return True
    except (OSError, UnicodeError):
        return False


# Hosts that all reach loopback / private / metadata space; written in the encodings an attacker uses in
# a redirect Location or a crafted link (inet_aton short / hex / octal / decimal forms, IPv6 literals,
# full-width dots, trailing dot, upper case, userinfo / fragment / backslash parser tricks).
BLOCKED_URLS = [
    "http://127.0.0.1/", "http://127.1/", "http://0x7f.1/", "http://0x7f000001/", "http://2130706433/",
    "http://017700000001/", "http://0177.0.0.1/", "http://127.000.000.001/", "http://[::1]/",
    "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/", "http://[0:0:0:0:0:ffff:7f00:1]/",
    "http://169.254.169.254/latest/meta-data/", "http://[::ffff:a9fe:a9fe]/", "http://0251.0376.0251.0376/",
    "http://rebind.example.net/", "http://REBIND.EXAMPLE.NET./", "http://meta.example.net/",
    "http://mixed.example.net/", "http://v6loop.example.net/", "http://mapped.example.net/",
    "http://example.com@127.0.0.1/", "http://example.com\\@127.0.0.1/", "http://127.0.0.1#@example.com/",
    "http://127.0.0.1?@example.com/", "http://127\u30020\u30020\u30021/", "http://127\uff0e0\uff0e0\uff0e1/",
    "https://rebind.example.net:8443/x", "http://0/", "http://0.0.0.0/", "http://[::]/",
]


def _needs_numeric(url):
    import urllib.parse
    h = urllib.parse.urlsplit(url).hostname or ""
    return h not in FAKE_DNS and h.rstrip(".") not in FAKE_DNS


@pytest.mark.parametrize("url", BLOCKED_URLS)
def test_scan_context_scope_guard_blocks_encoded_private_hosts(url, fake_dns):
    import urllib.parse

    from webcheck_pro.core.context import BlockedRequest, ScanConfig, ScanContext
    from webcheck_pro.core.target import Target
    host = urllib.parse.urlsplit(url).hostname or ""
    if _needs_numeric(url) and not _numeric_resolves(host):
        pytest.skip(f"this OS does not resolve the numeric form {host!r} at all (so it cannot be reached)")
    ctx = ScanContext(Target.parse("https://example.com/"), ScanConfig())
    try:
        with pytest.raises(BlockedRequest):
            ctx.check_scope(url)
    finally:
        ctx.close()


def test_scan_context_scope_guard_allows_public_and_same_host(fake_dns):
    from webcheck_pro.core.context import ScanConfig, ScanContext
    from webcheck_pro.core.target import Target
    ctx = ScanContext(Target.parse("https://example.com/"), ScanConfig())
    try:
        ctx.check_scope("https://example.com/x")
        ctx.check_scope("http://8.8.8.8/")
        ctx.check_scope("http://[2606:4700:4700::1111]/")
    finally:
        ctx.close()


@pytest.mark.parametrize("url", BLOCKED_URLS)
def test_platform_http_scope_guard_blocks_encoded_private_hosts(url, fake_dns):
    import urllib.parse

    from webcheck_pro.platform.http import (
        HttpClientFactory,
        HttpSettings,
        ScopeError,
        default_resolver,
    )
    host = urllib.parse.urlsplit(url).hostname or ""
    if _needs_numeric(url) and not _numeric_resolves(host):
        pytest.skip(f"this OS does not resolve the numeric form {host!r} at all")
    f = HttpClientFactory(HttpSettings(), resolver=default_resolver)
    c = f.client("fuzz", allow_private=False)
    try:
        with pytest.raises(ScopeError):
            c.check_scope(url)
    finally:
        f.close()


def test_platform_http_scope_guard_refuses_other_schemes(fake_dns):
    from webcheck_pro.platform.http import HttpClientFactory, HttpSettings, ScopeError
    f = HttpClientFactory(HttpSettings(), resolver=lambda h: ["93.184.215.14"])
    c = f.client("fuzz", allow_private=False)
    try:
        for u in ("file:///etc/passwd", "gopher://example.com/", "ftp://example.com/", "dict://e:11211/",
                  "javascript:alert(1)", "//example.com/", "http:///x"):
            with pytest.raises(ScopeError):
                c.check_scope(u)
    finally:
        f.close()


@pytest.mark.parametrize("target", ["localhost", "LOCALHOST.", "foo.localhost", "127.1", "0x7f000001",
                                    "2130706433", "[::1]", "[::ffff:127.0.0.1]", "http://169.254.169.254/",
                                    "rebind.example.net", "10.0.0.1:8080", "https://[fd00::1]:8443/x"])
def test_api_private_target_detection(target, fake_dns):
    """The REST API demands the 'scan:private' scope for these; a miss would let any scanner user aim
    the server at its own network."""
    from webcheck_pro.api.routers.scans import _non_public_target
    from webcheck_pro.core.target import Target
    host = Target.parse(target).host
    if host not in FAKE_DNS and not host.endswith("localhost") and not _numeric_resolves(host):
        pytest.skip(f"this OS does not resolve {host!r}")
    assert _non_public_target(target) is True


def test_scope_guards_never_crash_on_fuzzed_urls(fake_dns):
    from webcheck_pro.core.context import BlockedRequest, ScanConfig, ScanContext
    from webcheck_pro.core.target import Target
    from webcheck_pro.platform.http import HttpClientFactory, HttpSettings, ScopeError
    ctx = ScanContext(Target.parse("https://example.com/"), ScanConfig())
    f = HttpClientFactory(HttpSettings(), resolver=lambda h: FAKE_DNS.get(h, []))
    c = f.client("fuzz", allow_private=False)
    r = rng(102)
    seeds = BLOCKED_URLS + ["https://example.com/a?b=c#d"]
    inputs = [mutate_text(r.choice(seeds), r, tokens=("@", "\\", "#", "?", "[", "]", ":", "%", "0x", "%2e"))
              for _ in range(ITERATIONS)]
    inputs = [s.encode("utf-8", "surrogatepass").decode("utf-8", "replace") for s in inputs]
    try:
        bad = collect_crashes(ctx.check_scope, inputs, allowed=(BlockedRequest,))
        assert not bad, "\n".join(bad)
        # platform.http: urlsplit's ValueError for a malformed bracketed host is an acceptable refusal too
        bad = collect_crashes(c.check_scope, inputs, allowed=(ScopeError, ValueError))
        assert not bad, "\n".join(bad)
    finally:
        ctx.close()
        f.close()


# ------------------------------------------------------------------------- canonicalisation --
URL_SEEDS = ["https://User:Pw@Example.COM:443/a/./b/../c/%7euser/%e2%82%ac?utm_source=x&b=2&a=1#frag",
             "http://example.com:8080/", "https://xn--bcher-kva.example/p?q=%20", "https://[2001:DB8::1]/x",
             "HTTPS://bücher.example/ä?ö=ü", "http:\\\\example.com\\a\\b"]
URL_TOKENS = ("/", "//", "../", "./", "%", "%2e", "%2F", "?", "&", "=", "#", "@", ":", "[", "]", "\\", " ", "\t",
              "utm_x=1", "xn--", "\u3002", "\uff0e")


def test_canonicalize_properties():
    """canonicalize either raises InvalidUrl or returns an absolute http(s) URL that is idempotent, has no
    credentials, fragment, whitespace or control characters, and respects MAX_URL_LENGTH."""
    import urllib.parse

    from webcheck_pro.crawler.urls import (
        MAX_URL_LENGTH,
        InvalidUrl,
        canonicalize,
        host_of,
    )
    r = rng(110)

    def check(u, out):
        assert out.startswith(("http://", "https://")), out
        assert len(out) <= MAX_URL_LENGTH
        p = urllib.parse.urlsplit(out)
        assert "@" not in p.netloc and not p.fragment and "#" not in out
        assert not any(ord(ch) <= 0x20 or 0x7f <= ord(ch) <= 0x9f for ch in out), out
        assert canonicalize(out) == out, ("not idempotent", out, canonicalize(out))
        assert host_of(out) == host_of(out).lower()

    inputs = [mutate_text(r.choice(URL_SEEDS), r, tokens=URL_TOKENS) for _ in range(ITERATIONS * 2)]
    inputs = [s.encode("utf-8", "surrogatepass").decode("utf-8", "replace") for s in inputs] + \
        [h.encode("utf-8", "surrogatepass").decode("utf-8", "replace") for h in HOSTILE]
    bad = collect_crashes(canonicalize, inputs, allowed=(InvalidUrl,), check=check)
    assert not bad, "\n".join(bad)
    # with a base: urljoin's ValueError is a known bug (test_canonicalize_with_base_malformed_regression)
    bad = collect_crashes(lambda u: canonicalize(u, base="https://example.com/dir/page"), inputs,
                          allowed=(InvalidUrl, ValueError), check=check)
    assert not bad, "\n".join(bad)


@pytest.mark.xfail(strict=True, raises=ValueError, reason="crawler.urls.canonicalize: urljoin(base, url) runs "
                   "outside the try, so a malformed bracketed host raises plain ValueError, not InvalidUrl "
                   "(try_canonicalize still copes); " + REPORT)
def test_canonicalize_with_base_malformed_regression():
    from webcheck_pro.crawler.urls import InvalidUrl, canonicalize
    try:
        canonicalize("https://[2001:db8:x:1]/", base="https://example.com/")
    except InvalidUrl:
        pass


def test_canonicalize_strips_credentials_and_tracking():
    from webcheck_pro.crawler.urls import canonicalize
    assert canonicalize("https://u:p@EXAMPLE.com:443/a/../b?utm_source=x&z=1&a=2#f") == "https://example.com/b?a=2&z=1"
    assert canonicalize("http://127\u30020\u30020\u30021/") == "http://127.0.0.1/"


def test_canonicalize_linear():
    from webcheck_pro.crawler.urls import InvalidUrl, canonicalize

    def c(u):
        try:
            canonicalize(u)
        except InvalidUrl:
            pass
    for unit in ("/..", "/.", "%2e", "a=b&", "%", "//"):
        assert_linear(c, lambda n, u=unit: "https://example.com/" + u * n, 250, label=f"canonicalize {unit!r}")


def test_crawl_scope_never_crashes():
    from webcheck_pro.crawler.urls import CrawlScope
    scope = CrawlScope.build(["https://www.example.com/"], include_patterns=[r"/blog/", r"\.html$"],
                             exclude_patterns=[r"/private/"])
    r = rng(111)
    inputs = [mutate_text(r.choice(URL_SEEDS), r, tokens=URL_TOKENS) for _ in range(ITERATIONS)]
    bad = collect_crashes(lambda u: scope.allows(u), inputs,
                          check=lambda _u, out: isinstance(out, bool) or (_ for _ in ()).throw(AssertionError()))
    assert not bad, "\n".join(bad)


# ------------------------------------------------------------------------ ReDoS-safe filters --
@pytest.mark.parametrize("pattern", [r"(a+)+$", r"(a|aa)*$", r"(a*)*b", r"(\w+\s?)+$", r"(.*a){12}", r"(a|a)+",
                                     r"(a*)\1", r"(?:a+){2,}", r"((ab)*)+", r"(?=(a+)+)b"])
def test_compile_safe_regex_refuses_classic_redos(pattern):
    from webcheck_pro.crawler.urls import UnsafeRegex, compile_safe_regex
    with pytest.raises(UnsafeRegex):
        compile_safe_regex(pattern)


POLY_BUG = ("crawler.urls.compile_safe_regex accepts adjacent overlapping unbounded quantifiers such as "
            "'.*.*.*x' or '\\d*\\d*\\d*x', which backtrack polynomially (O(n^4) with search): ~15 s on an "
            "800-char URL, hours at MAX_URL_LENGTH; " + REPORT)


@pytest.mark.xfail(strict=True, reason=POLY_BUG)
@pytest.mark.parametrize("pattern", [r".*.*.*x", r"\d*\d*\d*x", r"a*b?a*b?a*x"])
def test_compile_safe_regex_polynomial_regression(pattern):
    from webcheck_pro.crawler.urls import UnsafeRegex, compile_safe_regex
    try:
        rx = compile_safe_regex(pattern)
    except UnsafeRegex:
        return
    subject = ("1" if "d" in pattern else "a")
    assert_linear(lambda s: rx.search(s), lambda n: subject * n, 60, floor=0.02, label=pattern)


def _random_pattern(r):
    atoms = ["a", "b", ".", r"\d", r"\w", "[a-z]", "[^/]", "x", "/", r"\.", "(?:ab)", "(?:a|b)", "(a)"]
    quants = ["", "", "*", "+", "?", "{2}", "{1,3}", "*?", "+?"]
    return "".join(r.choice(atoms) + r.choice(quants) for _ in range(r.randint(1, 6))) + r.choice(["", "$", "x"])


def test_compile_safe_regex_accepted_patterns_are_fast():
    """Every random pattern the compiler accepts must stay fast on adversarial subjects of URL length.
    Patterns that would be slow are collected; the known polynomial class (adjacent overlapping unbounded
    quantifiers, see test_compile_safe_regex_polynomial_regression) is excluded here and pinned there."""
    import re as _re

    from webcheck_pro.crawler.urls import UnsafeRegex, compile_safe_regex
    r = rng(112)
    slow = []
    for _ in range(150):
        pat = _random_pattern(r)
        try:
            rx = compile_safe_regex(pat)
        except UnsafeRegex:
            continue
        if len(_re.findall(r"(?<!\\)(?:\*|\+|\{\d+,\})", pat)) > 1:
            continue        # known bug class, pinned separately
        for subj in ("a" * 400, "1" * 400, "ab" * 200, "/" * 400):
            t = time.perf_counter()
            rx.search(subj)
            if time.perf_counter() - t > 0.2:
                slow.append((pat, subj[:4]))
    assert not slow, slow
