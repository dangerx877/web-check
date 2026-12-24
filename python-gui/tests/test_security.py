"""Tests for the security-test modules (local servers + pure functions; no internet needed)."""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import ssl
import tempfile
import threading
from http.server import ThreadingHTTPServer

import pytest

import vulnerable_server as vs
from webcheck_pro.core.context import ScanConfig
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import Severity
from webcheck_pro.core.module import load_all

REGISTRY = load_all()
SECURITY_MODULES = [n for n, c in REGISTRY.items() if c.__module__.startswith("webcheck_pro.modules.security.")]
HTTP_MODULES = [m for m in SECURITY_MODULES if m not in ("port_scan", "tls_config", "email_security",
                                                          "subdomain_takeover")]


def scan(url, modules, profile="active"):
    return Scanner(url, ScanConfig.for_profile(profile, authorized=True, timeout=5), modules=modules).run()


def by_module(report):
    return {r.module: r for r in report.results}


def titles(result):
    return [f.title for f in result.findings]


def has(result, text, sev=None):
    return any(text.lower() in f.title.lower() and (sev is None or f.severity == sev) for f in result.findings)


# ------------------------------------------------------------------------------- registry --
def test_all_security_modules_registered_with_levels():
    from webcheck_pro.core.models import Category, Intrusiveness
    expected = {
        "security_headers": Intrusiveness.PASSIVE, "tls_config": Intrusiveness.SAFE, "cors": Intrusiveness.SAFE,
        "cookies": Intrusiveness.PASSIVE, "http_methods": Intrusiveness.SAFE, "sensitive_files": Intrusiveness.SAFE,
        "directory_listing": Intrusiveness.SAFE, "info_disclosure": Intrusiveness.SAFE,
        "js_libraries": Intrusiveness.SAFE, "mixed_content_sri": Intrusiveness.PASSIVE,
        "email_security": Intrusiveness.PASSIVE, "subdomain_takeover": Intrusiveness.PASSIVE,
        "open_redirect": Intrusiveness.SAFE, "port_scan": Intrusiveness.ACTIVE, "waf_probe": Intrusiveness.SAFE,
    }
    for name, level in expected.items():
        assert name in REGISTRY, name
        assert REGISTRY[name].level == level, name
        assert REGISTRY[name].category == Category.SECURITY
    assert REGISTRY["subdomain_takeover"].third_party


# ---------------------------------------------------------------------------- integration --
@pytest.fixture(scope="module")
def vuln_report(vuln_url):
    return by_module(scan(vuln_url, HTTP_MODULES))


def test_vulnerable_no_module_errors(vuln_report):
    for name, r in vuln_report.items():
        assert r.error is None, (name, r.error)


def test_vuln_sensitive_files(vuln_report):
    r = vuln_report["sensitive_files"]
    assert has(r, "Git repository exposed", Severity.HIGH)
    assert has(r, "Environment file exposed: /.env", Severity.CRITICAL)
    assert has(r, "Database dump exposed: /backup.sql", Severity.HIGH)
    assert has(r, "phpinfo", Severity.MEDIUM)
    assert has(r, "server-status", Severity.MEDIUM)
    env = next(f for f in r.findings if "/.env" in f.title)
    assert "supersecret" not in env.evidence and "DB_PASSWORD=su" in env.evidence
    assert not any("robots" in t or "sitemap" in t for t in titles(r))


def test_vuln_cors(vuln_report):
    r = vuln_report["cors"]
    assert has(r, "arbitrary Origin reflected with credentials", Severity.HIGH)
    assert has(r, "'null' Origin allowed with credentials", Severity.HIGH)


def test_vuln_methods(vuln_report):
    r = vuln_report["http_methods"]
    assert has(r, "TRACE method enabled", Severity.LOW)
    assert has(r, "dangerous HTTP methods advertised", Severity.LOW)
    assert r.data["trace_enabled"] is True and "PUT" in r.data["dangerous_advertised"]


def test_vuln_directory_listing(vuln_report):
    assert has(vuln_report["directory_listing"], "Directory listing enabled: /files/", Severity.MEDIUM)


def test_vuln_js_libraries(vuln_report):
    r = vuln_report["js_libraries"]
    assert has(r, "jQuery 1.8.3", Severity.MEDIUM)
    assert has(r, "AngularJS 1.5.8", Severity.HIGH)
    jq = next(f for f in r.findings if "jQuery 1.8.3" in f.title)
    for cve in ("CVE-2012-6708", "CVE-2015-9251", "CVE-2020-11023", "CVE-2019-11358"):  # retire.js ranges
        assert cve in jq.description


def test_vuln_info_disclosure(vuln_report):
    r = vuln_report["info_disclosure"]
    assert has(r, "stack trace", Severity.MEDIUM)
    assert has(r, "AWS access key", Severity.HIGH)
    aws = next(f for f in r.findings if "AWS" in f.title)
    assert "AKIAABCDEFGHIJKLMNOP" not in aws.evidence and "AKIAAB" in aws.evidence
    assert has(r, "meta generator", Severity.LOW)
    assert has(r, "HTML comments", Severity.LOW)
    # Server / X-Powered-By versions are kept as data (findings belong to recon.tech_stack)
    assert "Apache/2.2.15" in r.data["banners"]["server"]
    assert "PHP/5.6.40" in r.data["banners"]["x-powered-by"]


def test_vuln_open_redirect(vuln_report):
    r = vuln_report["open_redirect"]
    assert has(r, "Open redirect via /redirect?url=", Severity.MEDIUM)


def test_vuln_cookies(vuln_report):
    r = vuln_report["cookies"]
    assert has(r, "Session cookie 'PHPSESSID' without HttpOnly", Severity.MEDIUM)
    assert has(r, "'tracking' has an invalid SameSite", Severity.LOW)


def test_vuln_headers(vuln_report):
    r = vuln_report["security_headers"]
    assert has(r, "Content-Security-Policy not implemented", Severity.MEDIUM)
    assert has(r, "Clickjacking", Severity.MEDIUM)
    assert has(r, "X-Content-Type-Options", Severity.LOW)
    assert not has(r, "Strict-Transport-Security")        # plain http: N/A
    assert r.data["grade"] in ("D-", "F") and r.data["score"] < 30
    assert r.data["tests"]["strict-transport-security"]["applicable"] is False


def test_vuln_mixed_content(vuln_report):
    r = vuln_report["mixed_content_sri"]
    assert has(r, "Credentials submitted over unencrypted HTTP", Severity.MEDIUM)
    assert has(r, "without Subresource Integrity", Severity.LOW)
    assert any("code.jquery.com" in f.evidence for f in r.findings)


def test_vuln_waf(vuln_report):
    r = vuln_report["waf_probe"]
    assert r.data["waf_detected"] is False
    assert has(r, "No WAF detected", Severity.INFO)


def test_hardened_has_no_medium_findings(hardened_url):
    mods = ["security_headers", "cookies", "cors", "http_methods", "sensitive_files", "directory_listing",
            "open_redirect", "mixed_content_sri", "info_disclosure", "js_libraries"]
    res = by_module(scan(hardened_url, mods))
    for name in mods:
        r = res[name]
        assert r.error is None, (name, r.error)
        bad = [f.title for f in r.findings if f.severity >= Severity.MEDIUM]
        assert not bad, (name, bad)
    assert res["security_headers"].data["grade"] in ("A", "A+")
    assert res["security_headers"].data["tests"]["x-frame-options"]["modifier"] == 5


def test_soft404_no_false_positives(soft404_url):
    res = by_module(scan(soft404_url, ["sensitive_files", "directory_listing", "open_redirect"]))
    assert res["sensitive_files"].error is None
    assert res["sensitive_files"].data["soft_404"] is True
    assert res["sensitive_files"].findings == []
    assert res["directory_listing"].findings == []


def test_port_scan_lists_open_port(vuln_url, monkeypatch):
    from webcheck_pro.modules.security.port_scan import PortScan
    port = int(vuln_url.rsplit(":", 1)[1])
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed = s.getsockname()[1]
    s.close()
    monkeypatch.setattr(PortScan, "PORTS", [port, closed])
    r = by_module(scan(vuln_url, ["port_scan"]))["port_scan"]
    assert r.error is None, r.error
    assert [p["port"] for p in r.data["open"]] == [port]
    assert "Apache/2.2.15" in r.data["open"][0]["banner"]


def test_port_scan_requires_authorisation(vuln_url):
    rep = Scanner(vuln_url, ScanConfig.for_profile("active", authorized=False), modules=["port_scan"]).run()
    assert rep.results[0].skipped


def test_dns_modules_skip_on_ip(vuln_url):
    res = by_module(scan(vuln_url, ["email_security", "subdomain_takeover", "tls_config"]))
    assert all(r.skipped for r in res.values()), {k: (r.skipped, r.error) for k, r in res.items()}


# ----------------------------------------------------------------------------- TLS server --
@pytest.fixture(scope="module")
def tls_url():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wcp-test.local")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    d = tempfile.mkdtemp()
    cp, kp = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    with open(cp, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_2
    sctx.load_cert_chain(cp, kp)
    sctx.set_alpn_protocols(["http/1.1"])
    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):  # failed probe handshakes are expected
            pass

    srv = QuietServer(("127.0.0.1", 0), vs.HardenedHandler)
    srv.daemon_threads = True
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"https://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_tls_config_against_local_tls_server(tls_url):
    r = by_module(scan(tls_url, ["tls_config"]))["tls_config"]
    assert r.error is None, r.error
    p = r.data["protocols"]
    assert p["TLSv1.2"]["supported"] is True and p["TLSv1.3"]["supported"] is True
    assert p["TLSv1.0"]["supported"] in (False, None) and p["TLSv1.1"]["supported"] in (False, None)
    assert p["SSLv3"]["supported"] is False         # probed with a raw ClientHello, independent of local OpenSSL
    assert r.data["forward_secrecy"]["forward_secrecy"] is True
    assert r.data["certificate_verified"] is False   # self-signed; the finding itself belongs to ssl_certificate
    assert not has(r, "Deprecated TLS")
    assert not has(r, "Weak cipher")


# -------------------------------------------------------------------------- pure functions --
def test_csp_parser_and_grading():
    from webcheck_pro.modules.security.security_headers import analyze_csp, parse_csp
    pol = parse_csp("default-src 'none'; script-src 'self' https://cdn.example; frame-ancestors 'none'")
    assert pol["script-src"] == ["'self'", "https://cdn.example"]
    assert analyze_csp(None)["modifier"] == -25
    assert analyze_csp("default-src 'none'; base-uri 'none'")["modifier"] == 10
    assert analyze_csp("default-src 'self'")["modifier"] == 5
    assert analyze_csp("default-src 'self'; script-src 'self' 'unsafe-inline'")["modifier"] == -20
    assert analyze_csp("default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-abc'")["modifier"] == 5
    assert analyze_csp("default-src 'self'; script-src 'self' 'unsafe-eval'")["modifier"] == -10
    assert analyze_csp("default-src 'self'; script-src *")["modifier"] == -20
    assert analyze_csp("default-src 'self'; script-src https:")["modifier"] == -20
    assert analyze_csp("default-src 'self'; script-src 'nonce-x' 'strict-dynamic' https:")["modifier"] == 5
    assert analyze_csp("default-src 'self'; img-src http://x.example")["modifier"] == -10
    assert analyze_csp("default-src 'self'; style-src 'self' 'unsafe-inline'")["modifier"] == 0
    assert analyze_csp("img-src 'self'")["modifier"] == -20       # scripts unrestricted
    # browsers ignore a malformed directive instead of discarding the policy
    assert analyze_csp("default-src 'self'; bad_directive!")["result"] == "csp-implemented-with-no-unsafe"
    assert analyze_csp("bad_directive!")["result"] == "csp-header-invalid"
    missing = analyze_csp("script-src 'self'")["missing"]
    assert {"object-src", "base-uri", "frame-ancestors"} <= set(missing)


def test_observatory_score_and_grades():
    from webcheck_pro.modules.security.security_headers import (analyze_hsts, analyze_referrer, analyze_xfo,
                                                                 grade_for, total_score)
    assert grade_for(100) == "A+" and grade_for(90) == "A" and grade_for(85) == "A-" and grade_for(24) == "F"
    assert grade_for(65) == "B-" and grade_for(45) == "C-" and grade_for(25) == "D-"
    # bonuses only apply when the score after penalties is >= 90
    assert total_score({"a": {"modifier": -20}, "b": {"modifier": 10}}) == 80
    assert total_score({"a": {"modifier": -5}, "b": {"modifier": 10}}) == 105
    assert total_score({"a": {"modifier": -90}, "b": {"modifier": -50}}) == 0
    assert analyze_hsts(None, "http")["applicable"] is False
    assert analyze_hsts(None, "https")["modifier"] == -20
    assert analyze_hsts("max-age=300", "https")["modifier"] == -10
    assert analyze_hsts("max-age=63072000; includeSubDomains", "https")["modifier"] == 0
    assert analyze_referrer("no-referrer")["modifier"] == 5
    assert analyze_referrer("unsafe-url")["modifier"] == -5
    assert analyze_referrer("unsafe-url, strict-origin-when-cross-origin")["modifier"] == 5
    assert analyze_referrer("bogus")["modifier"] == -5
    assert analyze_xfo("DENY", {"policy": {}, "source": "header"})["modifier"] == 5      # Observatory v6
    assert analyze_xfo("ALLOW-FROM x", {"policy": {}, "source": "header"})["pass"] is False
    assert analyze_xfo(None, {"policy": {"frame-ancestors": ["'none'"]}, "source": "header"})["modifier"] == 5


def test_cookie_parsing_and_analysis():
    from webcheck_pro.modules.security.cookies import analyze_cookies, is_session_cookie, parse_set_cookie
    c = parse_set_cookie("__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600")
    assert c["name"] == "__Host-sid" and "secure" in c["flags"] and c["attrs"]["samesite"] == "Strict"
    assert parse_set_cookie("novalue") is None
    a = analyze_cookies([c], True, "example.com")[0]
    assert a["session"] and a["secure"] and a["httponly"] and not a["issues"]
    bad = analyze_cookies([parse_set_cookie("__Host-x=1; Path=/app; Domain=example.com"),
                           parse_set_cookie("t=1; SameSite=None"),
                           parse_set_cookie("JSESSIONID=1; Domain=.example.com; Max-Age=99999999")],
                          True, "www.example.com")
    assert any("__Host-" in i for i in bad[0]["issues"])
    assert bad[1]["samesite_invalid"]
    assert bad[2]["broad_domain"] and bad[2]["long_lived"] and bad[2]["session"]
    for n in ("PHPSESSID", "connect.sid", "laravel_session", "ASP.NET_SessionId", "auth_token", "jwt"):
        assert is_session_cookie(n), n
    for n in ("_ga", "theme", "XSRF-TOKEN", "csrftoken"):
        assert not is_session_cookie(n), n


def test_cookie_score():
    from webcheck_pro.modules.security.cookies import analyze_cookies, parse_set_cookie
    from webcheck_pro.modules.security.security_headers import analyze_cookie_score
    good = analyze_cookies([parse_set_cookie("sid=1; Secure; HttpOnly; SameSite=Lax")], True)
    assert analyze_cookie_score(good, False)["modifier"] == 5
    nosec = analyze_cookies([parse_set_cookie("sid=1; HttpOnly")], True)
    assert analyze_cookie_score(nosec, False)["modifier"] == -40
    assert analyze_cookie_score(nosec, True)["modifier"] == -10
    assert analyze_cookie_score([], False)["modifier"] == 0


class FakeDNS:
    def __init__(self, records):
        self.records = records
        self.queries = []

    def __call__(self, name, rtype):
        self.queries.append((name, rtype))
        return [f'"{r}"' for r in self.records.get((name, rtype), [])]


def test_spf_lookup_counting():
    from webcheck_pro.modules.security.email_security import count_spf_lookups, parse_spf, spoofability, txt_join
    assert txt_join('"v=spf1 include:a.example " "-all"') == "v=spf1 include:a.example -all"
    dns = FakeDNS({
        ("example.com", "TXT"): ["v=spf1 a mx include:_spf.one.example include:two.example -all"],
        ("_spf.one.example", "TXT"): ["v=spf1 include:three.example ip4:1.2.3.4 ~all"],
        ("three.example", "TXT"): ["v=spf1 a:x.example exists:%{i}.y.example -all"],
        ("two.example", "TXT"): ["v=spf1 redirect=loop.example"],
        ("loop.example", "TXT"): ["v=spf1 include:example.com -all"],
    })
    res = count_spf_lookups("example.com", dns)
    # example.com: a, mx, include, include (4); one: include (1); three: a, exists (2);
    # two: redirect (1); loop: include (1) -> example.com loop detected
    assert res["count"] == 9
    assert any("loop" in e for e in res["errors"])
    many = FakeDNS({("big.example", "TXT"): ["v=spf1 " + " ".join(f"include:i{i}.example" for i in range(12)) + " -all"],
                    **{(f"i{i}.example", "TXT"): ["v=spf1 ip4:10.0.0.1 -all"] for i in range(12)}})
    assert count_spf_lookups("big.example", many)["count"] == 12
    assert parse_spf("v=spf1 +all")["all"] == "+"
    assert parse_spf("v=spf1 ip4:1.1.1.1 ?all")["all"] == "?"
    assert spoofability("-", {"p": "reject"}) == "protected"
    assert spoofability("~", None) == "spoofable"
    assert spoofability("-", {"p": "quarantine", "pct": "50"}) == "partially protected"


def test_version_comparison():
    from webcheck_pro.modules.security._common import compare_versions, version_in_range
    assert compare_versions("1.8.3", "1.9.0") < 0
    assert compare_versions("1.12.4", "1.9.0") > 0
    assert compare_versions("3.0.0-beta1", "3.0.0") < 0
    assert compare_versions("3.0.0-rc1", "3.0.0-beta2") > 0
    assert compare_versions("1.6.0.2", "1.6.0") > 0
    assert compare_versions("v2.29.4", "2.29.4") == 0
    assert version_in_range("1.8.3", below="1.9.0")
    assert not version_in_range("1.12.2", below="3.0.0", at_or_above="1.12.3")
    assert version_in_range("2.2.4", below="3.0.0", at_or_above="1.12.3")
    assert not version_in_range("garbage", below="1.0.0")


def test_js_library_detection_and_assessment():
    from webcheck_pro.modules.security.js_libraries import assess, detect_from_content, detect_from_url
    assert detect_from_url("https://code.jquery.com/jquery-3.4.1.min.js") == [("jquery", "3.4.1")]
    assert detect_from_url("https://ajax.googleapis.com/ajax/libs/jquery/1.8.3/jquery.min.js") == [("jquery", "1.8.3")]
    assert ("jquery-ui", "1.12.1") in detect_from_url("https://cdnjs.cloudflare.com/ajax/libs/jqueryui/1.12.1/jquery-ui.min.js")
    assert ("jquery", "1.12.1") not in detect_from_url("https://cdnjs.cloudflare.com/ajax/libs/jqueryui/1.12.1/jquery-ui.min.js")
    assert detect_from_url("https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js") == [("lodash", "4.17.15")]
    assert detect_from_url("/static/app.js?v=1.2.3") == []
    assert ("bootstrap", "3.3.7") in detect_from_content("/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */")
    assert ("moment", "2.24.0") in detect_from_content("//! moment.js\n//! version : 2.24.0\n")
    assert assess("jquery", "3.5.0")["severity"] is None
    assert assess("jquery", "3.4.1")["severity"] == "MEDIUM"
    assert assess("lodash", "4.17.20")["severity"] == "HIGH" and "CVE-2021-23337" in assess("lodash", "4.17.20")["cves"]
    assert "CVE-2019-10744" in assess("lodash", "4.17.11")["cves"]
    assert "CVE-2019-8331" in assess("bootstrap", "4.3.0")["cves"]
    assert "CVE-2019-8331" not in assess("bootstrap", "3.4.1")["cves"]
    assert assess("bootstrap", "5.3.0")["severity"] is None
    assert "CVE-2022-31129" in assess("moment", "2.29.3")["cves"]
    assert assess("moment", "2.31.0")["severity"] is None  # 2.29.4 < 2.31.0 has CVE-2026-17495 (retire.js)
    assert assess("vue", "2.7.16")["eol"] and assess("vue", "3.4.0")["severity"] is None


def test_subdomain_fingerprints():
    from webcheck_pro.modules.security.subdomain_takeover import classify, match_fingerprint
    assert match_fingerprint(["foo.github.io"])["service"] == "GitHub Pages"
    assert match_fingerprint(["bucket.s3-website-us-east-1.amazonaws.com"])["service"] == "AWS S3"
    assert match_fingerprint(["app.azurewebsites.net"])["service"] == "Microsoft Azure"
    assert match_fingerprint(["notgithub.io.example.com"]) is None
    assert match_fingerprint(["www.example.com"]) is None
    v = classify("docs.example.com", ["x.github.io"], False, "<h1>There isn't a GitHub Pages site here.</h1>",
                 "example.com")
    assert v["severity"] == Severity.MEDIUM   # GitHub Pages is an "edge case" in can-i-take-over-xyz
    assert classify("docs.example.com", ["x.github.io"], False, "<h1>Welcome</h1>", "example.com") is None
    assert classify("a.example.com", ["gone.cloudapp.net"], True, None, "example.com")["severity"] == Severity.HIGH
    assert classify("a.example.com", ["gone.other-saas.example"], True, None, "example.com")["severity"] == Severity.MEDIUM
    assert classify("a.example.com", ["b.example.com"], True, None, "example.com") is None


def test_secret_masking_and_detection():
    from webcheck_pro.modules.security._common import mask_secret, redact
    from webcheck_pro.modules.security.info_disclosure import find_secrets
    assert mask_secret("AKIAABCDEFGHIJKLMNOP", 4).startswith("AKIA") and "MNOP" not in mask_secret("AKIAABCDEFGHIJKLMNOP")
    red = redact("APP_ENV=production\nDB_PASSWORD=supersecret\nurl=https://u:pw123@h/\n")
    assert "supersecret" not in red and "DB_PASSWORD=su" in red and "production" not in red
    red_key = redact("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----")
    assert "MIIEow" not in red_key and "BEGIN RSA PRIVATE KEY" in red_key
    found = find_secrets('k="AKIAABCDEFGHIJKLMNOP"; s="sk_live_' + "a" * 24 + '"; t="ghp_' + "b" * 36 + '"')
    types = {f["type"] for f in found}
    assert {"AWS access key ID", "Stripe live secret key", "GitHub token"} <= types
    assert all("a" * 24 not in f["masked"] for f in found)
    assert find_secrets("AKIA-not-a-key and AKIAabc") == []


def test_sensitive_file_evaluation_rules():
    from webcheck_pro.modules.security.sensitive_files import Baseline, build_probes, evaluate
    probes = {p.path: p for p in build_probes("example.com")}
    env = probes["/.env"]
    assert evaluate(env, 200, "text/plain", b"", "A=1\nB=2\n", []) == Severity.HIGH
    assert evaluate(env, 200, "text/plain", b"", "A=1\nSECRET_KEY=x\n", []) == Severity.CRITICAL
    assert evaluate(env, 200, "text/html", b"", "<html><body>A=1\nB=2</body></html>", []) is None
    assert evaluate(env, 404, "text/plain", b"", "A=1\nB=2\n", []) is None
    git = probes["/.git/HEAD"]
    assert evaluate(git, 200, "text/plain", b"", "ref: refs/heads/main\n", []) == Severity.HIGH
    assert evaluate(git, 200, "text/plain", b"", "Welcome to our shop", []) is None
    page = "<html><title>phpinfo()</title>PHP Version 8</html>"
    assert evaluate(probes["/phpinfo.php"], 200, "text/html", b"", page, []) == Severity.MEDIUM
    assert evaluate(probes["/phpinfo.php"], 200, "text/html", b"", page,
                    [Baseline(200, page.replace("8", "7"), len(page))]) is None
    assert evaluate(probes["/backup.zip"], 200, "application/zip", b"PK\x03\x04rest", "PK", []) == Severity.HIGH


def test_cors_classification_and_waf_detection():
    from webcheck_pro.modules.security.cors import classify_cors
    from webcheck_pro.modules.security.waf_probe import detect_waf
    assert classify_cors("https://evil.example", "https://evil.example", "true") == "reflected"
    assert classify_cors("null", "null", None) == "null"
    assert classify_cors("https://evil.example", "*", None) == "wildcard"
    assert classify_cors("https://evil.example", "https://site.example", None) == "restricted"
    assert classify_cors("https://evil.example", None, None) == "none"
    assert detect_waf(200, 403, "<title>Attention Required! | Cloudflare</title>", {})["vendor"] == "Cloudflare"
    assert detect_waf(200, 406, "x", {})["blocked"]
    assert not detect_waf(200, 500, "Traceback", {})["blocked"]


def test_directory_listing_signatures():
    from webcheck_pro.modules.security.directory_listing import detect_listing
    assert detect_listing('<html><title>Index of /files</title><a href="../">../</a>')
    assert detect_listing('<title>Directory listing for /</title><li><a href="a.txt">a.txt</a>')
    assert detect_listing("<html><title>Index of /files</title>") is None    # no entries: not a listing
    assert detect_listing('<A HREF="/">[To Parent Directory]</A>')
    assert detect_listing("<p>The index of /products shows ...</p>") is None
