"""Property-based / fuzz tests (stdlib ``random`` with a fixed seed) for the parsers that read untrusted
input: robots.txt, sitemaps, security.txt, HTML, HTTP headers (cookies, CSP, HSTS, methods, banners,
technology / WAF fingerprints), DNS text records (SPF, DMARC, MTA-STS, MX, SOA, DNSKEY),
X.509 certificates, SBOMs (CycloneDX JSON/XML, SPDX JSON/tag-value), purl / CPE / CVSS strings and
OSV / NVD / CVE5 / GHSA / KEV / EPSS / CWE feed records.

Each target asserts: no exception other than the documented error types, bounded time per call,
and safe outputs where the parser makes a promise (types, caps). Crash reproducers found by the
fuzzer are pinned in ``REGRESSIONS`` below; bugs that belong to other areas are marked
``xfail(strict=True)`` and documented in docs/improvements/20-fuzz.md, so they flip to XPASS (and fail
the run) once fixed - then just drop the marker.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import xml.etree.ElementTree as ET

import pytest
from fuzz_helpers import (
    HOSTILE,
    ITERATIONS,
    assert_linear,
    collect_crashes,
    mutate_bytes,
    mutate_text,
    peak_memory,
    rand_bytes,
    rand_text,
    rng,
)

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

REPORT = "reported in docs/improvements/20-fuzz.md"


def _http_text(s: str) -> str:
    """What a str from the network looks like: decoded with errors='replace', so never a lone surrogate
    (lone surrogates only reach parsers through JSON ``\\ud800`` escapes; the JSON-fed targets keep them)."""
    return s.encode("utf-8", "surrogatepass").decode("utf-8", "replace")


def _texts(seed: str, salt: int, tokens=(), n: int = ITERATIONS, surrogates: bool = False):
    r = rng(salt)
    conv = (lambda s: s) if surrogates else _http_text
    for h in HOSTILE:
        yield conv(h)
    for i in range(n):
        if i % 4 == 0:
            yield conv(rand_text(r))
        else:
            yield conv(mutate_text(seed, r, tokens=tokens))


def _no_crash(fn, inputs, allowed=(), check=None):
    bad = collect_crashes(fn, inputs, allowed, check)
    assert not bad, "\n".join(bad)


# ====================================================================== robots.txt ==
ROBOTS = """User-agent: *
Disallow: /admin/
Allow: /admin/public$
Crawl-delay: 2.5
Request-rate: 1/5s
Sitemap: https://example.com/sitemap.xml

User-agent: WebCheckPro
User-agent: other
Disallow: /*.php$
Disallow: /p*a*t*h
"""
ROBOT_TOKENS = ("User-agent:", "Disallow:", "Allow:", "Crawl-delay:", "Request-rate:", "Sitemap:", "*", "$",
                "\n", "#", "%2F", "%c3%a9")


def test_crawler_robots_parse_and_match_never_crash():
    from webcheck_pro.crawler.robots import RobotsRules, parse_robots_directives
    r = rng(1)

    def run(text):
        rules = RobotsRules.parse(text)
        rules2 = RobotsRules.parse(text.encode("utf-8"))
        for ua in ("WebCheckPro/3.0", "", "*", rand_text(r, 20)):
            for url in ("https://example.com/", "https://example.com/admin/x", "https://example.com/" +
                        _http_text(rand_text(r, 60)), "https://e.com/%zz/é?q=%00"):
                assert isinstance(rules.can_fetch(ua, url), bool)
                rules2.can_fetch(ua, url)
            d = rules.crawl_delay(ua)
            assert d is None or 0 <= d < 86400
        rules.to_dict("WebCheckPro")
        parse_robots_directives([text[:600], text[:50]], "WebCheckPro/3.0")
    _no_crash(run, _texts(ROBOTS, 1, ROBOT_TOKENS))


@pytest.mark.xfail(strict=True, raises=ValueError,
                   reason="RobotsRules.can_fetch: urlsplit ValueError on a malformed URL escapes; " + REPORT)
def test_robots_can_fetch_malformed_url_regression():
    from webcheck_pro.crawler.robots import RobotsRules
    assert RobotsRules.parse("User-agent: *\nDisallow: /x\n").can_fetch("ua", "http://[::1/x") in (True, False)


def test_crawler_robots_matching_is_bounded():
    from webcheck_pro.crawler.robots import RobotsRules
    text = "User-agent: *\n" + "".join(f"Disallow: /{'*a' * 200}{i}$\n" for i in range(3000))
    rules = RobotsRules.parse(text)
    url = "https://example.com/" + "a" * 2000
    assert timed_call(lambda: rules.can_fetch("x", url)) < 5.0
    assert_linear(RobotsRules.parse, lambda n: "User-agent: *\n" + "Disallow: /x\n" * n, 20_000, label="robots")


def timed_call(fn) -> float:
    import time
    t = time.perf_counter()
    fn()
    return time.perf_counter() - t


def test_recon_crawl_files_parsers_never_crash():
    from webcheck_pro.modules.recon.crawl_files import (
        parse_robots,
        parse_security_txt,
        parse_sitemap,
    )
    sec = ("Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\nEncryption: https://e/k\n"
           "Policy: https://e/p\nPreferred-Languages: en\n")

    def run(t):
        out = parse_robots(t)
        assert len(out["groups"]) <= 50 and len(out["sitemaps"]) <= 50
        parse_sitemap(t)
        s = parse_security_txt(t, now=dt.datetime(2026, 1, 1, tzinfo=dt.UTC))
        assert isinstance(s["valid"], bool)
    _no_crash(run, _texts(ROBOTS, 2, ROBOT_TOKENS))
    _no_crash(run, _texts(sec, 3, ("Expires:", "Contact:", "9999-99-99", "T", "Z", "+25:00")))


def test_recon_crawl_files_linear():
    from webcheck_pro.modules.recon.crawl_files import (
        parse_robots,
        parse_security_txt,
        parse_sitemap,
    )
    assert_linear(parse_robots, lambda n: "User-agent: a\n" * n, 2_000, label="parse_robots")
    assert_linear(parse_sitemap, lambda n: "<loc>" + " " * n, 50_000, label="parse_sitemap <loc>")
    assert_linear(parse_security_txt, lambda n: "a:" * n, 50_000, label="security.txt")


# ======================================================================= sitemaps ==
SITEMAP = (b'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
           b'<url><loc>https://example.com/a</loc><lastmod>2024-01-02T03:04:05+00:00</lastmod>'
           b'<changefreq>daily</changefreq><priority>0.8</priority></url>'
           b'<url><loc>https://example.com/b?x=1&amp;y=2</loc></url></urlset>')
SITEMAP_INDEX = (b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap>'
                 b'<loc>https://example.com/s1.xml.gz</loc></sitemap></sitemapindex>')


def _sitemap_inputs():
    r = rng(4)
    yield from (h.encode("utf-8", "surrogatepass") for h in HOSTILE)
    for i in range(ITERATIONS):
        seed = SITEMAP if i % 2 else SITEMAP_INDEX
        if i % 5 == 0:
            yield rand_bytes(r)
        elif i % 7 == 0:
            yield gzip.compress(mutate_bytes(seed, r))
        elif i % 11 == 0:
            yield mutate_bytes(gzip.compress(seed), r)
        else:
            yield mutate_bytes(seed, r)


def test_sitemap_parser_never_raises():
    from webcheck_pro.crawler.sitemaps import Sitemap, parse_sitemap

    def check(_x, sm):
        assert isinstance(sm, Sitemap) and sm.kind in ("urlset", "index", "text", "invalid")
        assert len(sm.entries) <= 50_000 and len(sm.sitemaps) <= 50_000
        for e in sm.entries + sm.sitemaps:
            assert len(e.loc) <= 4096
    # LookupError (unknown encoding= in the XML declaration) is a known bug pinned by
    # test_sitemap_unknown_encoding_regression; allowed here so the fuzzer keeps looking for others.
    _no_crash(lambda b: parse_sitemap(b, "https://example.com/sitemap.xml", max_entries=1000), _sitemap_inputs(),
              allowed=(LookupError,), check=check)


@pytest.mark.xfail(strict=True, raises=LookupError,
                   reason="crawler.sitemaps.parse_sitemap: an unknown encoding= in the XML declaration raises "
                          "LookupError although the function promises never to raise; " + REPORT)
def test_sitemap_unknown_encoding_regression():
    from webcheck_pro.crawler.sitemaps import parse_sitemap
    sm = parse_sitemap(b'<?xml version="1.0" encoding="x-bogus"?><urlset><url><loc>http://e/</loc></url></urlset>')
    assert sm.kind == "invalid"


@pytest.mark.parametrize("doc", [
    b'<!DOCTYPE u [<!ENTITY a "x">]><urlset><url><loc>http://e/&a;</loc></url></urlset>',
    b'<?xml version="1.0"?>' + b" " * 10_000 + b'<!DOCTYPE u SYSTEM "file:///etc/passwd"><urlset/>',
    b'<urlset><!ENTITY x SYSTEM "http://169.254.169.254/"></urlset>',
])
def test_sitemap_refuses_dtd_anywhere(doc):
    from webcheck_pro.crawler.sitemaps import parse_sitemap
    sm = parse_sitemap(doc)
    assert sm.kind == "invalid" and any("DTD" in p for p in sm.problems)
    sm = parse_sitemap(gzip.compress(doc))
    assert sm.kind == "invalid"


def test_sitemap_bomb_and_bounds():
    from webcheck_pro.crawler.sitemaps import parse_sitemap
    bomb = gzip.compress(b"<urlset>" + b" " * (60 * 1024 * 1024), 9)
    peak = peak_memory(lambda: parse_sitemap(bomb, max_bytes=2 * 1024 * 1024))
    assert peak < 64 * 1024 * 1024, peak
    deep = b"<urlset>" + b"<url>" * 50_000 + b"</url>" * 50_000 + b"</urlset>"
    parse_sitemap(deep)
    assert_linear(lambda b: parse_sitemap(b, max_entries=10**6),
                  lambda n: b"<urlset>" + b"<url><loc>http://e/x</loc></url>" * n + b"</urlset>", 5_000,
                  label="sitemap urlset")
    assert_linear(parse_sitemap, lambda n: b"http://e/x\n" * n, 5_000, label="text sitemap")


# =========================================================================== HTML ==
HTML = """<!doctype html><html lang="en"><head><title>T &amp; t</title><meta charset="utf-8">
<meta name="description" content="d"><meta property="og:title" content="o">
<meta name="robots" content="noindex, nofollow"><link rel="canonical" href="/c">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Acme"}</script>
<script src="https://cdn.example.com/jquery-3.5.1.min.js" integrity="sha384-x"></script></head>
<body><h1>Hello</h1><a href="/a?x=1#f" rel="nofollow">a</a><form action="/login" method="post">
<input type="password" name="p"></form><iframe src="https://e/"></iframe><img src="i.png" alt="i">
<div itemscope itemtype="https://schema.org/Product"><span itemprop="name">P</span></div><!-- c --></body></html>"""
HTML_TOKENS = ("<", ">", "</", "<script>", "</script>", "<!--", "<![CDATA[", "&#", "&#x", "<a href='", "<meta ",
               "itemscope", 'itemprop="', "<script type=application/ld+json>", "{", "[", "<svg>", "<math>",
               "<template>", "<noscript>", "<style>", "<base href=", "\x00")


def test_html_parsers_never_crash():
    from webcheck_pro.crawler.extract import extract_page
    from webcheck_pro.modules._util import parse_html as util_parse_html
    from webcheck_pro.modules.security._common import parse_html as sec_parse_html

    def run(h):
        pe = extract_page(h, "webcheckpro")
        pe.to_dict()
        pe.structured_types()
        d = util_parse_html(h)
        assert isinstance(d["title"], str) and len(d["title"]) <= 500
        sec_parse_html(h)
    _no_crash(run, _texts(HTML, 5, HTML_TOKENS))


@pytest.mark.parametrize("unit", ["<div>", "<a href=x>", "<!--", "<script>", "&#", "<", "[", "{\"a\":",
                                  "<span itemscope itemprop=a>", "<p>x"])
def test_html_parsers_linear(unit):
    from webcheck_pro.crawler.extract import extract_page
    from webcheck_pro.modules._util import parse_html as util_parse_html
    from webcheck_pro.modules.security._common import parse_html as sec_parse_html
    assert_linear(extract_page, lambda n: unit * n, 5_000, label=f"extract_page {unit!r}")
    assert_linear(util_parse_html, lambda n: unit * n, 5_000, label=f"_util.parse_html {unit!r}")
    assert_linear(sec_parse_html, lambda n: unit * n, 5_000, label=f"_common.parse_html {unit!r}")


def test_jsonld_deep_nesting_is_bounded():
    from webcheck_pro.crawler.extract import extract_page
    deep = '<script type="application/ld+json">' + "[" * 100_000 + "]" * 100_000 + "</script>"
    extract_page(deep)
    deep_obj = '<script type="application/ld+json">' + '{"a":' * 50_000 + "1" + "}" * 50_000 + "</script>"
    extract_page(deep_obj)


# ======================================================================== headers ==
def test_header_parsers_never_crash():
    from webcheck_pro.modules.recon.tech_stack import (
        cookie_names,
        detect_technologies,
        version_disclosures,
    )
    from webcheck_pro.modules.recon.waf_cdn import detect_waf_cdn
    from webcheck_pro.modules.security.cookies import cookie_lifetime, parse_set_cookie
    from webcheck_pro.modules.security.http_methods import parse_methods
    from webcheck_pro.modules.security.info_disclosure import banner_versions
    from webcheck_pro.modules.security.security_headers import (
        analyze_cors_header,
        parse_csp,
    )
    from webcheck_pro.modules.security.waf_probe import detect_waf, header_hints

    def run(v):
        c = parse_set_cookie(v)
        if c is not None:
            assert c["name"] and len(c["raw"]) <= 500
            cookie_lifetime(c, now=1_700_000_000.0)
        try:
            parse_csp(v)
        except ValueError:
            pass
        parse_methods(v)
        analyze_cors_header(v, v[:5], v)
        hdr = {"server": v, "x-powered-by": v, "set-cookie": v, "via": v, "x-aspnet-version": v, "cf-ray": v,
               "x-generator": v, "content-security-policy": v}
        banner_versions(hdr)
        version_disclosures(hdr)
        names = cookie_names([v, v + "=1"])
        detect_technologies(hdr, names, {"generator": v}, [v], v)
        detect_waf_cdn(hdr, names)
        detect_waf(200, 403, v, hdr)
        header_hints(hdr)
    seeds = ["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000; Expires=Wed, 21 Oct 2037 07:28:00 GMT",
             "default-src 'self'; script-src 'nonce-abc' https:; report-uri /r", "GET, POST, OPTIONS",
             "Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3", "nginx/1.18.0"]
    for i, s in enumerate(seeds):
        _no_crash(run, _texts(s, 10 + i, (";", "=", ",", "/", " ", "Max-Age=", "Expires=", "'nonce-")))


def test_hsts_parser_never_crashes():
    from webcheck_pro.modules.recon.hsts_preload import parse_hsts

    def check(_x, out):
        if out is not None:
            assert out["max_age"] is None or out["max_age"] >= 0
    _no_crash(parse_hsts, _texts("max-age=31536000; includeSubDomains; preload", 20, ("max-age=", "=", ";", '"')),
              check=check)


@pytest.mark.parametrize("value", ["max-age=²", "max-age=①; includeSubDomains"])
def test_hsts_non_ascii_digit_regression(value):
    """str.isdigit() is True for superscripts / circled digits but int() rejects them."""
    from webcheck_pro.modules.recon.hsts_preload import parse_hsts
    assert parse_hsts(value)["valid"] is False


@pytest.mark.parametrize("unit", [" ", ";", ",", "=", "a", "'", "\t"])
def test_header_parsers_linear(unit):
    from webcheck_pro.modules.recon.tech_stack import detect_technologies
    from webcheck_pro.modules.security.cookies import parse_set_cookie
    from webcheck_pro.modules.security.security_headers import parse_csp

    def csp(v):
        try:
            parse_csp(v)
        except ValueError:
            pass
    assert_linear(parse_set_cookie, lambda n: "a=b" + unit * n, 20_000, label="set-cookie")
    assert_linear(csp, lambda n: "default-src " + unit * n, 20_000, label="csp")
    assert_linear(lambda v: detect_technologies({"server": v, "x-powered-by": v}, [], {"generator": v}, [v], v),
                  lambda n: unit * n, 20_000, label="tech fingerprints")


# ============================================================== DNS TXT records ==
SPF = 'v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.net a mx:mail.example.com ~all redirect=x.example'
DMARC = "v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.com; adkim=s; aspf=r"


def test_email_record_parsers_never_crash():
    from webcheck_pro.modules.security.email_security import (
        count_spf_lookups,
        parse_spf,
        parse_sts_policy,
        parse_tags,
        spoofability,
        txt_join,
    )

    def run(v):
        txt_join(v)
        txt_join('"' + v + '" "' + v + '"')
        spf = parse_spf(v)
        assert spf["all"] in (None, "+", "-", "~", "?")
        tags = parse_tags(v)
        spoofability(spf["all"], tags)
        parse_sts_policy(v)

        def dns(name, rtype):
            return [v, '"v=spf1 include:' + name + '.x -all"']
        calls = []

        def counting_dns(name, rtype):
            calls.append(name)
            return dns(name, rtype)
        count_spf_lookups("example.com", counting_dns, cap=30)
        assert len(calls) <= 31, len(calls)       # the cap bounds DNS traffic, whatever the record says
    _no_crash(run, _texts(SPF, 30, ("include:", "redirect=", "%{d}", "-all", " ", "a:", "mx", "exists:")))
    _no_crash(run, _texts(DMARC, 31, (";", "=", "p=", "pct=", " ")))


def test_spf_recursion_bounded_on_include_loop_and_fanout():
    from webcheck_pro.modules.security.email_security import count_spf_lookups
    calls = []

    def dns(name, rtype):
        calls.append(name)
        return ["v=spf1 " + " ".join(f"include:{name}.{i}" for i in range(20)) + " -all"]
    res = count_spf_lookups("example.com", dns)
    assert len(calls) <= 31 and any("lookup" in e for e in res["errors"]), (res["count"], len(calls))


@pytest.mark.parametrize("unit", ['"', '\\', 'a"', '""'])
def test_txt_join_linear(unit):
    from webcheck_pro.modules.security.email_security import txt_join
    assert_linear(txt_join, lambda n: unit * n, 20_000, label=f"txt_join {unit!r}")


@pytest.mark.xfail(strict=True, reason="email_security.txt_join: regex '\"((?:[^\"\\\\]|\\\\.)*)\"' is quadratic on "
                   "'\"\\\\' * n (unterminated quotes; 64 KB TXT answer ~ 6 s); " + REPORT)
def test_txt_join_quadratic_regression():
    from webcheck_pro.modules.security.email_security import txt_join
    assert_linear(txt_join, lambda n: '"\\' * n, 2_000, floor=0.05, label="txt_join '\"\\\\'")


def test_dns_record_parsers_never_crash():
    from webcheck_pro.modules.recon.dns_records import parse_mx, parse_soa, unquote_txt
    from webcheck_pro.modules.recon.dns_security import parse_dnskey

    def run(v):
        parse_dnskey([v])
        unquote_txt(v)
    _no_crash(run, _texts("257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
                          32))
    _no_crash(lambda v: (parse_mx([v]), parse_soa(v)),
              _texts("ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300", 33,
                     ("1", " ", ".")))


@pytest.mark.xfail(strict=True, raises=ValueError,
                   reason="dns_records.parse_mx/parse_soa use str.isdigit() then int(): '²' crashes; " + REPORT)
@pytest.mark.parametrize("call", ["mx", "soa"])
def test_dns_non_ascii_digit_regression(call):
    from webcheck_pro.modules.recon.dns_records import parse_mx, parse_soa
    if call == "mx":
        parse_mx(["² mail.example.com."])
    else:
        parse_soa("ns. host. ² 1 2 3 4")


# ======================================================================= X.509 ==
@pytest.fixture(scope="module")
def cert_der():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "*.example.com"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme <script>\u202e")])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(12345).not_valid_before(now).not_valid_after(now + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com"),
                                                        x509.DNSName("*.example.com")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def test_parse_x509_on_mutated_der(cert_der):
    from webcheck_pro.modules._util import parse_x509
    from webcheck_pro.modules.recon.ssl_certificate import assess_cert
    now = dt.datetime(2026, 2, 1, tzinfo=dt.UTC)
    info = parse_x509(cert_der, now=now)
    assert info["wildcard"] and info["days_remaining"] == 59 and info["key_type"].startswith("EC")
    r = rng(40)

    def run(der):
        i = parse_x509(der, now=now)
        assert isinstance(i["sans"], list) and len(i["sans"]) <= 500
        assess_cert(i, None)
    inputs = [mutate_bytes(cert_der, r, rounds=3) for _ in range(ITERATIONS)] + [b"", b"\x30", b"\x30\x80",
                                                                                   rand_bytes(r, 2000)]
    # cryptography raises ValueError for undecodable DER; that is the documented error of parse_x509.
    # UnsupportedAlgorithm is a known bug pinned by test_parse_x509_unknown_key_regression.
    from cryptography.exceptions import UnsupportedAlgorithm
    _no_crash(run, inputs, allowed=(ValueError, UnsupportedAlgorithm))


@pytest.mark.xfail(strict=True, reason="modules._util.parse_x509: cert.public_key() raises UnsupportedAlgorithm "
                   "for an unknown key type / curve, so the SSL module loses the whole certificate report; " + REPORT)
def test_parse_x509_unknown_key_regression(cert_der):
    from webcheck_pro.modules._util import parse_x509
    oid_p256 = bytes.fromhex("06082a8648ce3d030107")           # 1.2.840.10045.3.1.7 (prime256v1)
    assert oid_p256 in cert_der
    bogus = cert_der.replace(oid_p256, bytes.fromhex("06082a8648ce3d030199"), 1)
    info = parse_x509(bogus, now=dt.datetime(2026, 2, 1, tzinfo=dt.UTC))
    assert info["common_name"] == "*.example.com"


# ========================================================================= SBOM ==
CDX_JSON = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "app"}},
    "components": [{"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20",
                    "licenses": [{"license": {"id": "MIT"}}], "hashes": [{"alg": "SHA-256", "content": "ab"}],
                    "components": [{"name": "inner", "version": "1", "cpe": "cpe:2.3:a:x:inner:1:*:*:*:*:*:*:*"}]}],
})
SPDX_JSON = json.dumps({
    "spdxVersion": "SPDX-2.3", "name": "doc", "packages": [{
        "name": "openssl", "versionInfo": "3.0.1", "SPDXID": "SPDXRef-1", "supplier": "Organization: OpenSSL",
        "licenseConcluded": "Apache-2.0", "checksums": [{"algorithm": "SHA1", "checksumValue": "aa"}],
        "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/openssl@3.0.1"},
                         {"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*"}]}],
})
CDX_XML = ('<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components>'
           '<component type="library" bom-ref="r1"><name>log4j-core</name><version>2.14.1</version>'
           '<group>org.apache.logging.log4j</group><purl>pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1</purl>'
           '<licenses><license><id>Apache-2.0</id></license></licenses></component></components></bom>')
SPDX_TAG = ("SPDXVersion: SPDX-2.3\nDocumentName: d\nPackageName: zlib\nSPDXID: SPDXRef-z\nPackageVersion: 1.2.11\n"
            "PackageSupplier: Organization: zlib\nExternalRef: PACKAGE-MANAGER purl pkg:generic/zlib@1.2.11\n"
            "PackageChecksum: SHA1: 00\nPackageLicenseConcluded: Zlib\nPackageComment: <text>multi\nline</text>\n")


def _sbom_documented():
    from webcheck_pro.vulnintel.sbom import SbomError
    return (SbomError,)


def _sbom_inputs(salt: int):
    r = rng(salt)
    seeds = [CDX_JSON, SPDX_JSON, CDX_XML, SPDX_TAG]
    for i in range(ITERATIONS):
        s = seeds[i % 4]
        yield mutate_text(s, r, tokens=('"', "{", "}", "[", "]", ",", ":", "null", "1", '""', "<", ">", "</",
                                        "\n")).encode("utf-8", "surrogatepass")


def test_sbom_parser_text_mutations():
    """Syntactic mutations: only SbomError may escape (an import of a broken file must be a clean 400,
    not an unhandled 500)."""
    from webcheck_pro.vulnintel.sbom import parse_sbom
    # ET.ParseError escaping is a known bug pinned by test_sbom_malformed_xml_regression; allow it here so
    # this test keeps hunting for other crash types.
    _no_crash(parse_sbom, _sbom_inputs(50), allowed=_sbom_documented() + (ET.ParseError,))


def _type_confused(doc, r, depth=0):
    """Replace random JSON values by values of a different type (list<->dict<->str<->int<->null)."""
    choices = [None, 1, 1.5, True, "", "x", [], {}, ["x"], [1], {"a": 1}, [[]], [None]]
    if isinstance(doc, dict):
        return {k: (r.choice(choices) if r.random() < 0.15 else _type_confused(v, r, depth + 1)) for k, v in doc.items()}
    if isinstance(doc, list):
        return [r.choice(choices) if r.random() < 0.15 else _type_confused(v, r, depth + 1) for v in doc]
    return doc


SBOM_TYPE_BUG = ("sbom._cdx_json/_spdx_pkg assume dict/list/str field types; a type-confused but valid JSON "
                 "SBOM raises AttributeError/TypeError instead of SbomError; " + REPORT)


@pytest.mark.xfail(strict=True, reason=SBOM_TYPE_BUG)
def test_sbom_parser_type_confusion():
    from webcheck_pro.vulnintel.sbom import parse_sbom
    r = rng(51)
    inputs = [json.dumps(_type_confused(json.loads(CDX_JSON if i % 2 else SPDX_JSON), r)).encode()
              for i in range(ITERATIONS)]
    _no_crash(parse_sbom, inputs, allowed=_sbom_documented())


@pytest.mark.xfail(strict=True, reason=SBOM_TYPE_BUG)
@pytest.mark.parametrize("doc", [
    {"bomFormat": "CycloneDX", "components": [{"name": "a", "licenses": ["MIT"]}]},
    {"bomFormat": "CycloneDX", "components": [{"name": "a", "hashes": ["x"]}]},
    {"bomFormat": "CycloneDX", "components": [{"name": "a", "supplier": "Acme"}]},
    {"bomFormat": "CycloneDX", "components": [{"name": 5}]},
    {"bomFormat": "CycloneDX", "metadata": {"component": "app"}},
    {"spdxVersion": "SPDX-2.3", "packages": [{"name": "a", "externalRefs": ["x"]}]},
    {"spdxVersion": "SPDX-2.3", "packages": [{"name": "a", "checksums": [1]}]},
    {"spdxVersion": "SPDX-2.3", "packages": [{"name": ["a"]}]},
], ids=lambda d: json.dumps(d)[:60])
def test_sbom_type_confusion_regressions(doc):
    from webcheck_pro.vulnintel.sbom import SbomError, parse_sbom
    try:
        parse_sbom(json.dumps(doc).encode())
    except SbomError:
        pass


@pytest.mark.xfail(strict=True, reason="sbom: deeply nested JSON raises RecursionError (not SbomError); " + REPORT)
def test_sbom_deep_json_regression():
    from webcheck_pro.vulnintel.sbom import SbomError, parse_sbom
    try:
        parse_sbom(b'{"bomFormat":"CycloneDX","x":' + b"[" * 200_000 + b"]" * 200_000 + b"}")
    except SbomError:
        pass


@pytest.mark.xfail(strict=True, reason="sbom._cdx_xml: malformed XML raises xml ParseError (not SbomError); "
                   + REPORT)
def test_sbom_malformed_xml_regression():
    from webcheck_pro.vulnintel.sbom import SbomError, parse_sbom
    try:
        parse_sbom(b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component>')
    except SbomError:
        pass


@pytest.mark.parametrize("doc", [
    b'<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY a "x">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5"/>',
    b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><!ENTITY x SYSTEM "file:///etc/passwd"></bom>',
])
def test_sbom_xml_refuses_dtd(doc):
    from webcheck_pro.vulnintel.sbom import SbomError, parse_sbom
    with pytest.raises(SbomError):
        parse_sbom(doc)


def test_sbom_linear():
    from webcheck_pro.vulnintel.sbom import parse_sbom
    comp = {"name": "a", "version": "1", "purl": "pkg:npm/a@1"}
    assert_linear(parse_sbom, lambda n: json.dumps({"bomFormat": "CycloneDX", "components": [comp] * n}).encode(),
                  500, label="cdx json")
    assert_linear(parse_sbom, lambda n: ("SPDXVersion: SPDX-2.3\n" + "PackageName: a\nPackageVersion: 1\n" * n).encode(),
                  2_000, label="spdx tag")
    assert_linear(parse_sbom, lambda n: ("SPDXVersion: SPDX-2.3\nPackageName: a\nPackageComment: <text>\n" + "x\n" * n)
                  .encode(), 20_000, label="spdx tag text")


# ================================================================= purl / CPE / CVSS ==
def test_purl_cpe_cvss_never_crash():
    from webcheck_pro.vulnintel import cvss as C
    from webcheck_pro.vulnintel.cpe import Cpe, CpeError
    from webcheck_pro.vulnintel.purl import PackageURL, PurlError

    def purl(s):
        p = PackageURL.parse(s)
        again = PackageURL.parse(str(p))
        assert again == p, (str(p), str(again))

    def cpe(s):
        c = Cpe.parse(s)
        c.to_fs()
        Cpe.parse(c.to_fs())

    def cvss(s):
        for fn in (C.parse_v3, C.parse_v2, C.parse_v4):
            try:
                res = fn(s)
                assert res.base_score is None or 0.0 <= res.base_score <= 10.0
            except C.CvssError:
                pass
    _no_crash(purl, _texts("pkg:maven/org.apache/log4j-core@2.14.1?type=jar&classifier=x#sub/path", 60,
                           ("@", "?", "#", "/", "%", "=", "&", "pkg:", "%2F", "%40")), allowed=(PurlError,))
    _no_crash(cpe, _texts("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", 61, (":", "\\", "*", "?", "-")),
              allowed=(CpeError,))
    _no_crash(cpe, _texts("cpe:/a:apache:http_server:2.4.49::~~~~~", 62, (":", "~", "%", "%01")), allowed=(CpeError,))
    _no_crash(cvss, _texts("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 63, ("/", ":", "CVSS:4.0/", "AV:")))
    _no_crash(cvss, _texts("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 64, ("/", ":")))
    _no_crash(cvss, _texts("AV:N/AC:L/Au:N/C:P/I:P/A:P", 65, ("/", ":")))


# ========================================================================= feeds ==
NVD_PAGE = {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "format": "NVD_CVE", "version": "2.0",
            "vulnerabilities": [{"cve": {
                "id": "CVE-2021-44228", "published": "2021-12-10T10:15:09.143", "lastModified": "2023-04-03T20:15:08.093",
                "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Log4Shell <script>"}],
                "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
                    "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
                "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{
                    "vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.0.1", "versionEndExcluding": "2.15.0"}]}]}],
                "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html", "tags": ["Vendor Advisory"]}]}}]}
OSV = {"schema_version": "1.6.0", "id": "GHSA-jfh8-c2jp-5v3q", "modified": "2024-01-01T00:00:00Z",
       "published": "2021-12-10T00:00:00Z", "aliases": ["CVE-2021-44228"], "summary": "Log4Shell",
       "details": "RCE", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
       "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core",
                                 "purl": "pkg:maven/org.apache.logging.log4j/log4j-core"},
                     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}]}],
                     "versions": ["2.14.1"], "database_specific": {"cwe_ids": ["CWE-502"]}}],
       "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}],
       "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-502"]}}
CVE5 = {"dataType": "CVE_RECORD", "dataVersion": "5.1", "cveMetadata": {
    "cveId": "CVE-2021-44228", "state": "PUBLISHED", "datePublished": "2021-12-10T00:00:00.000Z",
    "dateUpdated": "2024-01-01T00:00:00.000Z"}, "containers": {"cna": {
        "descriptions": [{"lang": "en", "value": "Log4Shell"}],
        "affected": [{"vendor": "Apache", "product": "Log4j2", "versions": [
            {"version": "2.0-beta9", "lessThan": "2.15.0", "status": "affected", "versionType": "custom"}]}],
        "metrics": [{"cvssV3_1": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "baseScore": 10.0}}],
        "problemTypes": [{"descriptions": [{"cweId": "CWE-502", "lang": "en", "type": "CWE"}]}],
        "references": [{"url": "https://logging.apache.org/"}]}}}
GHSA = {"ghsa_id": "GHSA-jfh8-c2jp-5v3q", "cve_id": "CVE-2021-44228", "summary": "s", "description": "d",
        "severity": "critical", "published_at": "2021-12-10T00:00:00Z", "updated_at": "2024-01-01T00:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
        "cvss": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "score": 10.0},
        "cwes": [{"cwe_id": "CWE-502"}], "identifiers": [{"type": "CVE", "value": "CVE-2021-44228"}],
        "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "org.apache.logging.log4j:log4j-core"},
                             "vulnerable_version_range": ">= 2.0-beta9, < 2.15.0",
                             "first_patched_version": {"identifier": "2.15.0"}}]}
KEV = {"title": "CISA KEV", "catalogVersion": "2024.01.01", "dateReleased": "2024-01-01T00:00:00.000Z", "count": 1,
       "vulnerabilities": [{"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
                            "vulnerabilityName": "x", "dateAdded": "2021-12-10", "shortDescription": "d",
                            "requiredAction": "a", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known",
                            "cwes": ["CWE-502"]}]}


def _feed_parsers():
    from webcheck_pro.vulnintel.parsers import feeds as P
    return [("nvd", P.parse_nvd_page, NVD_PAGE), ("osv", P.parse_osv, OSV), ("cve5", P.parse_cve5, CVE5),
            ("ghsa", P.parse_ghsa_rest, GHSA), ("kev", P.parse_kev, KEV)]


@pytest.mark.parametrize("name", ["nvd", "osv", "cve5", "ghsa", "kev"])
def test_feed_parsers_accept_their_seed(name):
    fn, seed = {n: (f, s) for n, f, s in _feed_parsers()}[name]
    out = fn(json.loads(json.dumps(seed)))
    assert out


def test_feed_parsers_on_hostile_strings():
    """Same structure, hostile string values: must parse (strings are data, never markup) and the stored
    text stays bounded."""
    from webcheck_pro.vulnintel.parsers import FeedFormatError
    r = rng(70)

    def swap_strings(doc):
        if isinstance(doc, dict):
            return {k: swap_strings(v) for k, v in doc.items()}
        if isinstance(doc, list):
            return [swap_strings(v) for v in doc]
        if isinstance(doc, str) and r.random() < 0.3:
            return r.choice(HOSTILE)
        return doc
    for name, fn, seed in _feed_parsers():
        inputs = [swap_strings(seed) for _ in range(ITERATIONS // 2)]
        _no_crash(fn, inputs, allowed=(FeedFormatError,))


FEED_TYPE_BUG = ("vulnintel.parsers.feeds assume dict/list field types; one type-confused record raises "
                 "AttributeError/TypeError, which the bulk OSV/CVE importers (sources.py) do not catch, "
                 "aborting a whole feed import; " + REPORT)


@pytest.mark.xfail(strict=True, reason=FEED_TYPE_BUG)
@pytest.mark.parametrize("name", ["nvd", "osv", "cve5", "ghsa", "kev"])
def test_feed_parsers_type_confusion(name):
    from webcheck_pro.vulnintel.parsers import FeedFormatError
    fn, seed = {n: (f, s) for n, f, s in _feed_parsers()}[name]
    r = rng(71)
    inputs = [_type_confused(seed, r) for _ in range(ITERATIONS)]
    _no_crash(fn, inputs, allowed=(FeedFormatError, ValueError))


@pytest.mark.xfail(strict=True, reason=FEED_TYPE_BUG)
@pytest.mark.parametrize("rec", [
    {"id": "GHSA-x", "affected": ["x"]},
    {"id": "GHSA-x", "references": ["https://e/"]},
    {"id": "GHSA-x", "severity": "CRITICAL"},
    {"id": "GHSA-x", "affected": [{"package": "npm/x"}]},
], ids=lambda d: json.dumps(d)[:50])
def test_osv_type_confusion_regressions(rec):
    from webcheck_pro.vulnintel.parsers import FeedFormatError
    from webcheck_pro.vulnintel.parsers.feeds import parse_osv
    try:
        parse_osv(rec)
    except (FeedFormatError, ValueError):
        pass


def test_epss_and_cwe_parsers():
    from webcheck_pro.vulnintel.parsers import FeedFormatError
    from webcheck_pro.vulnintel.parsers.feeds import iter_cwe_xml, iter_epss_csv
    epss = "#model_version:v2023.03.01,score_date:2024-01-01T00:00:00+0000\ncve,epss,percentile\nCVE-2021-44228,0.97,0.99\n"

    def run_epss(t):
        _meta, rows = iter_epss_csv(t)
        for row in rows:
            assert row["cve"]
    _no_crash(run_epss, _texts(epss, 72, (",", "\n", "#", "\"", "nan", "inf", "1e999")),
              allowed=(FeedFormatError, ValueError))
    cwe = (b'<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7"><Weaknesses><Weakness ID="79" Name="XSS" '
           b'Abstraction="Base" Status="Stable"><Description>d</Description></Weakness></Weaknesses></Weakness_Catalog>')
    r = rng(73)
    _no_crash(lambda b: list(iter_cwe_xml(b)), [mutate_bytes(cwe, r) for _ in range(ITERATIONS)],
              allowed=(FeedFormatError, ValueError, ET.ParseError))


@pytest.mark.parametrize("doc", [
    b'<!DOCTYPE w [<!ENTITY a "x">]><Weakness_Catalog/>',
    b'<Weakness_Catalog><!ENTITY x SYSTEM "file:///etc/passwd"></Weakness_Catalog>',
])
def test_cwe_xml_refuses_entities(doc):
    from webcheck_pro.vulnintel.parsers.feeds import iter_cwe_xml
    try:
        out = list(iter_cwe_xml(doc))
    except Exception as e:  # noqa: BLE001 - any refusal is fine, only expansion is not
        assert "passwd" not in str(e)
        return
    assert not any("root:" in json.dumps(o) for o in out)


def test_nmap_xml_parser_hostile_inputs():
    """The nmap XML importer refuses DTDs/entities (XXE, billion laughs) and survives random mutations."""
    from webcheck_pro.modules.security._nmap_xml import NmapXmlError, parse_nmap_xml
    xxe = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           '<nmaprun><host><address addr="1.2.3.4" addrtype="ipv4"/><ports><port protocol="tcp" portid="22">'
           '<state state="open"/><service name="&x;"/></port></ports></host></nmaprun>')
    bomb = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">'
            ']><nmaprun>&b;</nmaprun>')
    for doc in (xxe, bomb):
        with pytest.raises(NmapXmlError):
            parse_nmap_xml(doc)
    good = ('<nmaprun><host><status state="up"/><address addr="192.0.2.7" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>'
            '</ports></host></nmaprun>')
    parse_nmap_xml(good)
    r = rng(801)
    for _ in range(400):
        doc = list(good)
        for _ in range(r.randint(1, 6)):
            i = r.randrange(len(doc))
            doc[i] = r.choice(["<", ">", "&", '"', "\x00", "x", "", "<!--", "]]>"])
        try:
            parse_nmap_xml("".join(doc))
        except NmapXmlError:
            pass
