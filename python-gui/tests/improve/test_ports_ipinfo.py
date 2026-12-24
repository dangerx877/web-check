"""ip_info: offline classification, Team Cymru DNS ASN parsing, FCrDNS, response sanitising (no internet)."""

from __future__ import annotations

import pytest

from webcheck_pro.core.context import ScanConfig, ScanContext
from webcheck_pro.core.target import Target
from webcheck_pro.modules.recon import ip_info


@pytest.mark.parametrize("ip,label", [
    ("8.8.8.8", "global"), ("10.1.2.3", "private (RFC 1918)"), ("100.64.0.1", "shared address space / CGNAT (RFC 6598)"),
    ("192.0.2.5", "documentation (TEST-NET-1)"), ("127.0.0.1", "loopback"), ("169.254.169.254", "link-local"),
    ("2001:db8::1", "documentation"), ("fd12::1", "unique local (ULA)"), ("fe80::1", "link-local"),
    ("::ffff:10.0.0.1", "IPv4-mapped"), ("2001:0::1", "Teredo"), ("2606:4700::1111", "global"), ("x", "invalid"),
])
def test_classify_ip(ip, label):
    assert ip_info.classify_ip(ip) == label


def test_is_public_ip():
    assert ip_info.is_public_ip("1.1.1.1") and ip_info.is_public_ip("2606:4700::1111")
    for ip in ("10.0.0.1", "100.64.0.1", "::ffff:127.0.0.1", "224.0.0.1", "nope"):
        assert not ip_info.is_public_ip(ip), ip


def test_cymru_names_and_parsing():
    assert ip_info.cymru_origin_name("8.8.4.4") == "4.4.8.8.origin.asn.cymru.com"
    name6 = ip_info.cymru_origin_name("2001:4860::8888")
    assert name6.endswith(".0.6.8.4.1.0.0.2.origin6.asn.cymru.com") and name6.count(".") == 35
    o = ip_info.parse_cymru_origin('"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"')
    assert o == {"asn": 15169, "asns": [15169], "prefix": "8.8.8.0/24", "country": "US", "registry": "arin",
                 "allocated": "2023-12-28"}
    moas = ip_info.parse_cymru_origin('"13335 209242 | 1.1.1.0/24 | AU | apnic | 2011-08-11"')
    assert moas["asns"] == [13335, 209242]
    split = ip_info.parse_cymru_origin('"15169 | 8.8.8.0/24 " "| US | arin | 2023-12-28"')
    assert split["country"] == "US"
    for bad in ('"garbage"', '"x | y | z"', '"99999999999 | 1.0.0.0/24 | US"', ""):
        assert ip_info.parse_cymru_origin(bad) is None
    assert ip_info.parse_cymru_asname('"15169 | US | arin | 2000-03-30 | GOOGLE, US"') == "GOOGLE, US"
    assert ip_info.parse_cymru_asname('"15169 | US"') == ""


def test_sanitize_third_party_json():
    g = ip_info.sanitize_ipapi({"status": "success", "country": "X" * 500, "lat": "<script>", "lon": 9.5,
                                "hosting": "yes", "proxy": False, "extra": {"a": 1}})
    assert g == {"status": "success", "country": "X" * 120, "lon": 9.5, "proxy": False}
    assert ip_info.sanitize_ipapi(["x"]) is None
    idb = ip_info.sanitize_internetdb({"ports": [22, "80", 70000, True, 3306], "vulns": ["CVE-2021-44228", "bad"],
                                       "cpes": ["cpe:/a:openbsd:openssh:8.9", 5], "hostnames": ["A B"],
                                       "tags": None})
    assert idb == {"ports": [22, 3306], "cpes": ["cpe:/a:openbsd:openssh:8.9"], "hostnames": [], "tags": [],
                   "vulns": ["CVE-2021-44228"]}
    assert ip_info.sanitize_internetdb({"detail": "No information available"}) is None
    assert ip_info.sanitize_internetdb({"ports": None}) is None


def test_module_with_offline_fakes(monkeypatch):
    dns_answers = {
        ("8.8.8.8.in-addr.arpa.", "PTR"): ["dns.google."],
        ("dns.google", "A"): ["8.8.8.8", "8.8.4.4"],
        ("8.8.8.8.origin.asn.cymru.com", "TXT"): ['"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"',
                                                  '"15169 | 8.0.0.0/9 | US | arin | 1992-12-01"'],
        ("AS15169.asn.cymru.com", "TXT"): ['"15169 | US | arin | 2000-03-30 | GOOGLE, US"'],
    }
    monkeypatch.setattr(ScanContext, "dns", lambda self, name, rtype: dns_answers.get((name, rtype), []))

    def fake_fetch(ctx, url, **kw):
        if "ip-api.com" in url:
            return {"status": "success", "country": "United States", "as": "AS15169 Google LLC", "lat": 39.03,
                    "hosting": True}
        return {"ports": [53, 443, 6379], "vulns": ["CVE-2099-0001x"], "cpes": [], "hostnames": ["dns.google"],
                "tags": []}
    monkeypatch.setattr(ip_info, "fetch_json", fake_fetch)
    ctx = ScanContext(Target.parse("https://8.8.8.8/"), ScanConfig.for_profile("passive"))
    try:
        mod = ip_info.IpInfo(ctx)
        data = mod.run()
    finally:
        ctx.close()
    e = data["ips"][0]
    assert e["class"] == "global" and e["ptr"] == ["dns.google"]
    assert e["ptr_forward_confirmed"] == {"dns.google": True}
    assert e["asn"]["asn"] == 15169 and e["asn"]["prefix"] == "8.8.8.0/24" and e["asn"]["as_name"] == "GOOGLE, US"
    assert e["geo"]["hosting"] is True and "unencrypted" in e["geo"]["source"]
    assert e["internetdb"]["vulns"] == []            # malformed CVE id dropped
    titles = {f.title for f in mod.findings}
    assert "Sensitive service ports exposed to the internet" in titles
    assert "Known vulnerabilities reported by Shodan InternetDB" not in titles


def test_module_mixed_public_private_resolution(monkeypatch):
    answers = {("mixed.example.com", "A"): ["93.184.216.34", "10.0.0.5"], ("mixed.example.com", "AAAA"): []}
    monkeypatch.setattr(ScanContext, "dns", lambda self, name, rtype: answers.get((name, rtype), []))
    monkeypatch.setattr(ip_info, "fetch_json", lambda ctx, url, **kw: None)
    ctx = ScanContext(Target.parse("https://mixed.example.com/"), ScanConfig.for_profile("passive"))
    try:
        mod = ip_info.IpInfo(ctx)
        data = mod.run()   # InternetDB "no data" (None) still counts as an answer
    finally:
        ctx.close()
    assert [e["class"] for e in data["ips"]] == ["global", "private (RFC 1918)"]
    assert any(f.title == "Hostname resolves to both public and non-public addresses" for f in mod.findings)
