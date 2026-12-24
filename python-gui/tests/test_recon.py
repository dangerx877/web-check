"""Tests for the RECON modules. No test touches the internet: pure functions + local servers only."""

from __future__ import annotations

import datetime as dt
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import vulnerable_server as vs
from webcheck_pro.core.context import ScanConfig, ScanContext
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import Intrusiveness, Severity
from webcheck_pro.core.module import load_all
from webcheck_pro.core.target import Target
from webcheck_pro.modules import _util
from webcheck_pro.modules.recon import (crawl_files, dns_records, dns_security, hsts_preload, ip_info,
                                        page_content, redirects, ssl_certificate, subdomains, tech_stack,
                                        waf_cdn, wayback, whois_rdap)

RECON = ["http_info", "dns_records", "dns_security", "whois_rdap", "ip_info", "ssl_certificate", "redirects",
         "hsts_preload", "tech_stack", "waf_cdn", "page_content", "crawl_files", "subdomains", "wayback"]
UTC = dt.timezone.utc


# ------------------------------------------------------------------------ registry --
def test_all_recon_modules_registered():
    reg = load_all()
    for name in RECON:
        assert name in reg, name
        cls = reg[name]
        assert cls.category == "recon" and cls.label and cls.description
    assert reg["dns_security"].level == Intrusiveness.SAFE
    assert reg["crawl_files"].level == Intrusiveness.SAFE
    for n in ("whois_rdap", "subdomains", "ip_info", "wayback", "hsts_preload"):
        assert reg[n].third_party
    orders = [reg[n].order for n in RECON]
    assert len(set(orders)) == len(orders)


# ---------------------------------------------------------------------- HTML utils --
def test_parse_html_extracts_structure():
    p = _util.parse_html(vs.VULN_INDEX)
    assert p["title"] == "Vulnerable Test Site"
    assert p["lang"] == "en"
    assert p["meta"]["generator"] == "WordPress 4.7.1"
    assert p["meta"]["og:title"] == "Vuln Test"
    srcs = [s["src"] for s in p["scripts"]]
    assert "/static/jquery-1.8.3.min.js" in srcs and len(srcs) == 3
    assert len(p["inline_scripts"]) == 1 and "AKIA" in p["inline_scripts"][0]
    assert p["forms"][0]["has_password"] and p["forms"][0]["method"] == "post"
    assert any("hunter2" in c for c in p["comments"])
    assert p["headings"][0] == {"tag": "h1", "text": "Welcome"}
    assert "apiKey" not in p["text"]          # script content is not visible text


def test_parse_html_hostile_input_is_bounded():
    evil = "<a href='x'>" * 50_000 + "<title>" + "A" * 100_000 + "<!--" * 1000
    p = _util.parse_html(evil)
    assert len(p["links"]) <= _util.MAX_ITEMS * 4
    assert len(p["title"]) <= 1000
    assert _util.parse_html(None)["title"] == ""
    assert _util.parse_html("<<<>>></div></script><script")["title"] == ""


def test_similarity_and_soft404_helpers():
    assert _util.similarity("abc", "abc") == 1.0
    assert _util.similarity("", "x") == 0.0
    assert _util.similarity("hello world page", "hello world page 2") > 0.8
    assert _util.looks_like_html("<!DOCTYPE html><html>")
    assert _util.looks_like_html("  <html><body>")
    assert _util.looks_like_html("anything", "text/html; charset=utf-8")
    assert not _util.looks_like_html("User-agent: *\nDisallow: /", "text/plain")
    assert _util.is_same_site("a.b.example.com", "example.com")
    assert not _util.is_same_site("badexample.com", "example.com")
    assert _util.resolve_url("https://x.test/a/", "javascript:alert(1)") == ""
    assert _util.resolve_url("https://x.test/a/", "../b") == "https://x.test/b"
    assert _util.parse_iso_date("2030-01-01T00:00:00Z").year == 2030
    assert _util.parse_iso_date("15-Mar-2025").month == 3
    assert _util.parse_iso_date("garbage") is None


# ---------------------------------------------------------------------- tech stack --
VULN_HEADERS = {"server": "Apache/2.2.15 (CentOS) PHP/5.6.40", "x-powered-by": "PHP/5.6.40"}


def test_tech_signatures_on_vulnerable_index():
    page = _util.parse_html(vs.VULN_INDEX)
    techs = tech_stack.detect_technologies(VULN_HEADERS, ["PHPSESSID", "tracking"], page["meta"],
                                           [s["src"] for s in page["scripts"]], vs.VULN_INDEX)
    labels = {t["label"] for t in techs}
    for want in ("WordPress 4.7.1", "Apache 2.2.15", "PHP 5.6.40", "jQuery 1.8.3", "AngularJS 1.5.8", "CentOS"):
        assert want in labels, (want, labels)
    assert all(t["evidence"] for t in techs)


def test_tech_signature_db_size_and_misc():
    assert len(tech_stack.SIGNATURES) >= 60
    techs = tech_stack.detect_technologies(
        {"server": "cloudflare", "cf-ray": "abc", "x-powered-by": "Next.js 13.4.1"}, ["__cf_bm"], {}, [],
        '<div id="__next"></div><script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>')
    names = {t["name"]: t for t in techs}
    assert {"Cloudflare", "Next.js", "React", "Google Analytics"} <= set(names)
    assert names["Next.js"]["version"] == "13.4.1"
    assert tech_stack.version_disclosures({"server": "nginx"}) == []
    assert tech_stack.version_disclosures({"server": "nginx/1.18.0"}) == [("server", "nginx/1.18.0")]


def test_waf_cdn_detection():
    found = waf_cdn.detect_waf_cdn({"cf-ray": "1-LHR", "server": "cloudflare"}, ["__cf_bm"])
    assert found[0]["name"] == "Cloudflare" and len(found[0]["evidence"]) == 3
    names = {f["name"] for f in waf_cdn.detect_waf_cdn({"x-amz-cf-id": "x", "via": "1.1 abc.cloudfront.net (CloudFront)"},
                                                       ["BIGipServerpool", "incap_ses_1"])}
    assert {"Amazon CloudFront", "F5 BIG-IP", "Imperva Incapsula"} <= names
    assert waf_cdn.detect_waf_cdn({"server": "nginx"}, []) == []


# -------------------------------------------------------------------- page content --
def test_page_summary_and_contacts():
    page = _util.parse_html(vs.VULN_INDEX)
    s = page_content.summarize_page(page, "http://127.0.0.1:8000/", "127.0.0.1")
    assert s["title"] == "Vulnerable Test Site"
    assert s["emails"] == ["admin@example.test"]
    assert {p["network"] for p in s["social_profiles"]} == {"Twitter/X", "GitHub"}
    assert s["links"]["internal"] == 2 and s["links"]["external"] == 2
    assert s["forms"][0]["insecure_action"] and s["forms"][0]["has_password"]
    assert s["comments_count"] == 1
    # people-data policy: phones only from tel: links / org JSON-LD, e-mails only role mailboxes
    assert page_content.extract_phones(["tel:+1-202-555-0143", "/x"]) == ["+1-202-555-0143"]
    assert page_content.extract_emails("logo@2x.png info@site.org jane.doe@site.org", []) == ["info@site.org"]


# --------------------------------------------------------------------- crawl files --
def test_parse_robots():
    r = crawl_files.parse_robots("User-agent: Googlebot\nUser-agent: *\nDisallow: /admin/ # x\nDisallow: /backup/\n"
                                 "Allow: /public\nCrawl-delay: 5\n\nSitemap: https://x.test/sitemap.xml\n"
                                 "User-agent: BadBot\nDisallow: /\n")
    assert r["groups"][0]["user_agents"] == ["Googlebot", "*"]
    assert r["disallow"] == ["/", "/admin/", "/backup/"]
    assert r["interesting"] == ["/admin/", "/backup/"]
    assert r["sitemaps"] == ["https://x.test/sitemap.xml"]
    assert r["groups"][0]["crawl_delay"] == "5"
    assert not r["blocks_all"]
    assert crawl_files.parse_robots("User-agent: *\nDisallow: /")["blocks_all"]


def test_parse_sitemap_and_security_txt():
    sm = crawl_files.parse_sitemap("<urlset>" + "".join(f"<url><loc>https://x.test/{i}</loc></url>" for i in range(30))
                                   + "</urlset>")
    assert sm["url_count"] == 30 and len(sm["urls"]) == 20 and not sm["is_index"]
    now = dt.datetime(2026, 1, 1, tzinfo=UTC)
    sec = crawl_files.parse_security_txt("# hi\nContact: mailto:a@b.test\nContact: https://b.test/sec\n"
                                         "Expires: 2025-06-01T00:00:00Z\nPolicy: https://b.test/p\n", now)
    assert sec["contact"] == ["mailto:a@b.test", "https://b.test/sec"] and sec["expired"] and sec["valid"]
    assert not crawl_files.parse_security_txt("Contact: x\nExpires: 2030-01-01T00:00:00Z", now)["expired"]


# ------------------------------------------------------------------------- TLS/x509 --
def _make_cert(tmp_path, cn="localhost", days=365, key_size=2048, sha1=False, ip="127.0.0.1"):
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "T")])
    now = dt.datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(0xABCDEF).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn), x509.DNSName("*." + cn),
                                                        x509.IPAddress(ipaddress.ip_address(ip))]), critical=False)
            .add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
                x509.oid.AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier("http://ocsp.example.test"))]), critical=False)
            .sign(key, hashes.SHA1() if sha1 else hashes.SHA256()))
    cert_p, key_p = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                        serialization.NoEncryption()))
    return cert.public_bytes(serialization.Encoding.DER), str(cert_p), str(key_p)


def test_parse_x509_self_signed(tmp_path):
    der, _, _ = _make_cert(tmp_path, days=10)
    info = _util.parse_x509(der)
    assert info["common_name"] == "localhost" and info["self_signed"] and info["wildcard"]
    assert info["sans"] == ["localhost", "*.localhost"] and info["ip_sans"] == ["127.0.0.1"]
    assert info["key_type"] == "RSA" and info["key_size"] == 2048 and info["signature_hash"] == "sha256"
    assert info["serial"] == "ABCDEF" and info["ocsp_urls"] == ["http://ocsp.example.test"]
    assert 8 <= info["days_remaining"] <= 10 and not info["expired"] and info["sct_count"] == 0
    json.dumps(info)
    sev = {(t[1], t[0].split(":")[0]) for t in ssl_certificate.assess_cert(info, "self-signed")}
    assert (Severity.HIGH, "TLS certificate not trusted") in sev
    assert not any("expires" in t for s, t in sev)   # 11-day lifetime, 10 days left: a fresh short-lived cert


def test_assess_weak_cert(tmp_path):
    der, _, _ = _make_cert(tmp_path, days=20)
    info = _util.parse_x509(der)
    # modern OpenSSL refuses to create SHA-1/1024-bit certs: simulate a weak CA-issued cert
    info.update(self_signed=False, key_size=1024, signature_hash="sha1",
                not_before=(dt.datetime.now(UTC) - dt.timedelta(days=345)).isoformat())   # 1-year lifetime
    titles = {t[0]: t[1] for t in ssl_certificate.assess_cert(info, None)}
    assert titles["Weak RSA key"] == Severity.MEDIUM
    assert titles["Weak certificate signature algorithm"] == Severity.MEDIUM
    assert any("expires in" in t and s == Severity.LOW for t, s in titles.items())


@pytest.fixture
def tls_url(tmp_path):
    _, cert_p, key_p = _make_cert(tmp_path)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), vs.HardenedHandler)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert_p, key_p)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"https://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_ssl_certificate_module_against_local_tls(tls_url):
    rep = Scanner(tls_url, ScanConfig.for_profile("standard", verify_tls=False), modules=["ssl_certificate"]).run()
    r = rep.results[0]
    assert r.ok, r.error or r.skipped
    assert r.data["trusted"] is False and r.data["verify_error"] in ("self-signed", "untrusted (unable to get local issuer)")
    assert r.data["tls_version"].startswith("TLS") and r.data["cipher"]
    assert r.data["common_name"] == "localhost"
    assert any(f.severity == Severity.HIGH and "not trusted" in f.title for f in r.findings)


# --------------------------------------------------------------------- RDAP / WHOIS --
RDAP_SAMPLE = {
    "objectClassName": "domain", "ldhName": "EXAMPLE.COM", "handle": "2336799_DOMAIN_COM-VRSN",
    "status": ["client delete prohibited", "client update prohibited"],
    "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2027-01-05T04:00:00Z"},
               {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:34Z"}],
    "entities": [{"objectClassName": "entity", "roles": ["registrar"], "handle": "376",
                  "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
                  "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-IANA"]]],
                  "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@iana.test"]]]}]}],
    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
    "secureDNS": {"delegationSigned": True},
}


def test_parse_rdap_and_assess():
    reg = whois_rdap.parse_rdap(json.loads(json.dumps(RDAP_SAMPLE)))
    assert reg["name"] == "example.com" and reg["registrar"] == "RESERVED-IANA"
    assert reg["registrar_iana_id"] == "376" and reg["abuse_contact"] == "abuse@iana.test"
    assert reg["created"].startswith("1995") and reg["expires"].startswith("2027")
    assert reg["nameservers"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert reg["dnssec_delegation"] is True
    now = dt.datetime(2026, 12, 20, tzinfo=UTC)
    out = {t[0]: t[1] for t in whois_rdap.assess(reg, now)}
    assert out["Domain expires in 16 days"] == Severity.MEDIUM
    assert out["Domain transfer lock not enabled"] == Severity.LOW
    expired = {t[0]: t[1] for t in whois_rdap.assess(dict(reg), dt.datetime(2028, 1, 1, tzinfo=UTC))}
    assert expired["Domain registration expired"] == Severity.HIGH
    locked = dict(reg, status=["client transfer prohibited"])
    assert not [t for t in whois_rdap.assess(locked, dt.datetime(2020, 1, 1, tzinfo=UTC))]


def test_parse_whois_and_referral():
    iana = "% IANA WHOIS server\nrefer:        whois.verisign-grs.com\n\ndomain:       COM\n"
    assert whois_rdap.whois_referral(iana) == "whois.verisign-grs.com"
    text = ("   Domain Name: EXAMPLE.ORG\n   Registrar WHOIS Server: whois.registrar.test\n"
            "   Registrar: Example Registrar, Inc.\n   Creation Date: 2000-01-01T00:00:00Z\n"
            "   Registry Expiry Date: 2030-01-01T00:00:00Z\n"
            "   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\n"
            "   Name Server: NS1.EXAMPLE.ORG\n   Name Server: ns2.example.org.\n   DNSSEC: unsigned\n")
    w = whois_rdap.parse_whois(text)
    assert w["registrar"] == "Example Registrar, Inc." and w["expires"].startswith("2030")
    assert w["status"] == ["clientTransferProhibited"] and w["nameservers"] == ["ns1.example.org", "ns2.example.org"]
    assert w["dnssec_delegation"] is False
    assert whois_rdap.whois_referral(text) == "whois.registrar.test"
    assert whois_rdap.assess(w, dt.datetime(2026, 1, 1, tzinfo=UTC)) == []


# ------------------------------------------------------------------- subdomains/CT --
CRTSH_SAMPLE = [
    {"issuer_name": "C=US, O=Let's Encrypt", "common_name": "www.example.com",
     "name_value": "example.com\nwww.example.com"},
    {"common_name": "*.dev.example.com", "name_value": "*.dev.example.com\nAPI.Example.com"},
    {"common_name": "mail.example.com", "name_value": "mail.example.com\nevil.com\nexample.com.evil.net\nbad_*x.example.com"},
]


def test_parse_crtsh_certspotter_hackertarget():
    names = subdomains.parse_crtsh(CRTSH_SAMPLE, "example.com")
    assert names == ["api.example.com", "dev.example.com", "mail.example.com", "www.example.com"]
    cs = subdomains.parse_certspotter([{"dns_names": ["a.example.com", "*.b.example.com", "x.other.com"]}], "example.com")
    assert cs == ["a.example.com", "b.example.com"]
    ht = subdomains.parse_hackertarget("ns1.example.com,1.2.3.4\nexample.com,1.2.3.5\n", "example.com")
    assert ht == ["ns1.example.com"]
    with pytest.raises(RuntimeError):
        subdomains.parse_hackertarget("API count exceeded - Increase Quota with Membership", "example.com")
    assert subdomains.parse_crtsh(None, "example.com") == []
    assert len(subdomains.normalize_names((f"h{i}.example.com" for i in range(2000)), "example.com")) == 500


def test_get_subdomains_ip_target_is_empty():
    ctx = ScanContext(Target.parse("http://127.0.0.1:1"), ScanConfig())
    try:
        assert subdomains.get_subdomains(ctx) == []
    finally:
        ctx.close()


# ------------------------------------------------------------------- DNS / misc --
def test_dns_helpers():
    assert dns_records.parse_mx(["20 b.mx.test.", "10 a.mx.test."]) == [
        {"priority": 10, "host": "a.mx.test"}, {"priority": 20, "host": "b.mx.test"}]
    assert dns_records.unquote_txt('"v=spf1 include:_spf.test " "-all"') == "v=spf1 include:_spf.test -all"
    assert dns_records.caa_candidates("a.b.example.com", "example.com") == ["a.b.example.com", "b.example.com",
                                                                             "example.com"]
    soa = dns_records.parse_soa("ns1.test. hostmaster.test. 2024010101 7200 3600 1209600 3600")
    assert soa["serial"] == 2024010101 and soa["mname"] == "ns1.test"
    assert dns_security.dnssec_status([], []) == "unsigned"
    assert dns_security.dnssec_status(["257 3 13 x"], ["1 13 2 y"]) == "signed"
    assert dns_security.parse_dnskey(["257 3 13 abc"])[0] == {"flags": "257", "role": "KSK",
                                                              "algorithm": "ECDSAP256SHA256"}


def test_axfr_attempt_fails_cleanly():
    # Windows reports a refused TCP connect only after ~2 s of SYN retransmits, so give it time to see the RST.
    t = 3 if sys.platform == "win32" else 1
    r = dns_security.axfr_attempt("127.0.0.1", "example.test", timeout=t, lifetime=t + 1)
    assert r["result"] == "refused" and r["detail"]


def test_hsts_redirect_wayback_ipinfo_helpers():
    h = hsts_preload.parse_hsts("max-age=63072000; includeSubDomains; preload")
    assert h["preload_eligible"] and h["max_age"] == 63072000
    h2 = hsts_preload.parse_hsts("max-age=300; preload")
    assert h2["preload"] and not h2["preload_eligible"]
    assert not hsts_preload.parse_hsts("includeSubDomains")["valid"]
    assert hsts_preload.parse_hsts(None) is None
    chain = redirects.parse_history(["301 http://a.test/ -> https://a.test/"])
    info = redirects.analyse_chain("http://a.test/", chain, "https://a.test/")
    assert info["redirects_to_https"] and info["first_hop_https_same_host"] and info["permanent"]
    off = redirects.analyse_chain("http://a.test/", redirects.parse_history(["302 http://a.test/ -> http://b.test/"]),
                                  "http://b.test/")
    assert off["first_hop_off_host"] and not off["redirects_to_https"] and not off["permanent"]
    urls = ["https://x.test/a.php?id=1", "https://x.test/a.php?id=2", "https://x.test/img.png",
            "https://x.test/backup.zip", "https://x.test/search?q=1"]
    assert wayback.interesting_urls(urls) == ["https://x.test/a.php?id=1", "https://x.test/backup.zip",
                                              "https://x.test/search?q=1"]
    assert wayback.wb_ts("20200102030405") == "2020-01-02T03:04:05+00:00"
    assert wayback.cdx_rows([["timestamp"], ["2020"]]) == [["2020"]]
    assert ip_info.risky_ports([80, 443, 3306, "6379", "x"]) == [{"port": 3306, "service": "MySQL"},
                                                                 {"port": 6379, "service": "Redis"}]
    assert ip_info.is_public_ip("8.8.8.8") and not ip_info.is_public_ip("10.0.0.1")


# ------------------------------------------------------------------- integration --
def _scan(url, modules=RECON):
    rep = Scanner(url, ScanConfig.for_profile("standard"), modules=modules).run()
    json.dumps(rep.to_dict())   # JSON-serialisable
    return {r.module: r for r in rep.results}


def test_integration_vulnerable_server(vuln_url):
    res = _scan(vuln_url)
    for name, r in res.items():
        assert r.error is None, f"{name}: {r.error}"
    # Modules that need a public domain / TLS / third parties skip cleanly on http://127.0.0.1:PORT
    for name in ("dns_records", "dns_security", "whois_rdap", "ssl_certificate", "redirects", "hsts_preload",
                 "subdomains", "wayback"):
        assert res[name].skipped, name
    labels = {t["label"] for t in res["tech_stack"].data["technologies"]}
    assert {"WordPress 4.7.1", "Apache 2.2.15", "PHP 5.6.40", "jQuery 1.8.3"} <= labels
    titles = {f.title: f.severity for f in res["tech_stack"].findings}
    assert titles["Server version disclosed"] == Severity.LOW
    assert titles["Version disclosed in X-Powered-By header"] == Severity.LOW
    pc = res["page_content"].data
    assert pc["title"] == "Vulnerable Test Site" and pc["emails"] == ["admin@example.test"]
    cf = res["crawl_files"].data
    assert cf["robots_txt"]["found"] and "/admin/" in cf["robots_txt"]["interesting"]
    assert cf["sitemap"]["found"] and cf["sitemap"]["url_count"] == 1
    cft = {f.title for f in res["crawl_files"].findings}
    assert {"Interesting robots.txt entries", "No security.txt file"} <= cft
    ipd = res["ip_info"].data
    assert ipd["ips"][0]["ip"] == "127.0.0.1" and "note" in ipd and not res["ip_info"].findings
    assert res["waf_cdn"].data["detected"] == []


def test_integration_hardened_server(hardened_url):
    res = _scan(hardened_url, ["http_info", "tech_stack", "waf_cdn", "page_content", "crawl_files", "ip_info"])
    for name, r in res.items():
        assert r.ok, f"{name}: {r.error or r.skipped}"
    cf = res["crawl_files"].data
    assert cf["security_txt"]["found"] and cf["security_txt"]["contact"] == ["mailto:security@example.test"]
    assert not cf["security_txt"]["expired"]
    assert not res["crawl_files"].findings
    assert cf["robots_txt"]["found"] and cf["robots_txt"]["interesting"] == []
    assert res["page_content"].data["title"] == "Hardened Test Site"
    assert "nginx" in {t["name"] for t in res["tech_stack"].data["technologies"]}
    assert not any("X-Powered-By" in f.title for f in res["tech_stack"].findings)


def test_integration_soft404_no_false_positives(soft404_url):
    res = _scan(soft404_url, ["crawl_files"])
    r = res["crawl_files"]
    assert r.ok, r.error
    assert not r.data["robots_txt"]["found"] and not r.data["sitemap"]["found"]
    assert not r.data["humans_txt"]["found"] and not r.data["ads_txt"]["found"]
    assert {f.title for f in r.findings} == {"No security.txt file"}


def test_unreachable_target_errors_cleanly():
    # bind+close to get a free port with nothing listening
    s = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = s.server_address[1]
    s.server_close()
    res = _scan(f"http://127.0.0.1:{port}", ["tech_stack", "page_content", "crawl_files", "waf_cdn"])
    for name, r in res.items():
        assert r.error and "Traceback" not in r.error, name


def test_passive_profile_excludes_safe_modules(vuln_url):
    rep = Scanner(vuln_url, ScanConfig.for_profile("passive"), modules=["crawl_files", "dns_security"]).run()
    for r in rep.results:
        assert r.skipped and "profile" in r.skipped
