"""Pure-function tests for dns_records / dns_security / _dns_common (no network)."""

from __future__ import annotations

import time
import warnings

import dns.name
import dns.rdata
import dns.rrset

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import dns.dnssec

from webcheck_pro.modules.recon import _dns_common as common
from webcheck_pro.modules.recon import dns_records as rec
from webcheck_pro.modules.recon import dns_security as sec


# ------------------------------------------------------------------ records --
def test_caa_candidates_always_reach_apex_for_deep_hosts():
    host = "a.b.c.d.e.f.g.h.i.j.k.example.com"
    c = rec.caa_candidates(host, "example.com")
    assert c[0] == host and c[-1] == "example.com" and len(c) <= rec.MAX_CAA_LABELS
    assert rec.caa_candidates("Example.COM.", "example.com") == ["example.com"]


def test_unquote_txt_decodes_decimal_escapes_as_utf8():
    # dnspython renders non-ASCII bytes as \DDD: "café" -> "caf\195\169"
    assert rec.unquote_txt('"caf\\195\\169"') == "café"
    assert rec.unquote_txt('"a\\"b" "c\\\\d"') == 'a"bc\\d'
    assert rec.unquote_txt('"v=spf1 " "-all"') == "v=spf1 -all"
    assert rec.unquote_txt("plain") == "plain"


def test_parse_and_analyze_caa():
    caa = rec.parse_caa(['0 issue "letsencrypt.org"', '0 issue "pki.goog; cansignhttpexchanges=yes"',
                         '0 issuewild ";"', '128 tbs "x"', '0 iodef "mailto:security@example.com"',
                         '0 future "ignored"'])
    a = rec.analyze_caa(caa)
    assert a["issue"] == ["letsencrypt.org", "pki.goog"]
    assert a["issuewild"] == [] and not a["issuance_forbidden"]
    assert [p["severity"] for p in a["problems"]] == ["medium"]          # only the critical unknown tag
    bad = rec.analyze_caa(rec.parse_caa(['0 issue "https://letsencrypt.org"', '0 iodef "security@example.com"']))
    assert {p["severity"] for p in bad["problems"]} == {"low"} and len(bad["problems"]) == 2
    wild_only = rec.analyze_caa(rec.parse_caa(['0 issuewild "digicert.com"']))
    assert any("only issuewild" in p["issue"] for p in wild_only["problems"])
    assert wild_only["issue"] == [] and wild_only["issuewild"] == ["digicert.com"]
    assert rec.analyze_caa(rec.parse_caa(['0 issue ";"']))["issuance_forbidden"] is True
    assert rec.analyze_caa(rec.parse_caa(['0 ISSUE "letsencrypt.org"']))["issue"] == ["letsencrypt.org"]


def test_soa_checks_zonemaster_ranges():
    good = rec.parse_soa("ns1.t. h.t. 1 86400 7200 3600000 3600")
    assert rec.soa_checks(good) == []
    bad = rec.parse_soa("ns1.t. h.t. 1 600 900 86400 172800")
    msgs = " ".join(rec.soa_checks(bad))
    for s in ("refresh 600s", "retry 900s is not lower", "retry 900s is below", "expire", "minimum"):
        assert s in msgs
    assert rec.soa_checks({"raw": "x"}) == [] and rec.soa_checks(None) == []


def test_mx_helpers():
    assert rec.is_null_mx(rec.parse_mx(["0 ."]))
    assert not rec.is_null_mx(rec.parse_mx(["0 .", "10 mx.example.com."]))
    assert rec.mx_issue("192.0.2.1") and rec.mx_issue("bad host!") and rec.mx_issue("mx1.example.com") is None


def test_regexes_are_linear():
    """Growth test like tests/test_hardening.py: 10x input must not cost ~100x."""
    def t(n):
        s = "a" * n + "!"
        start = time.perf_counter()
        for _ in range(20):
            rec._issue_value_ok(s + ";" + "k=" + "v" * n + " ;")
            rec._CAA_DOMAIN_RE.match(("a-" * n)[:250] + "-")
            rec._LABEL_RE.match("a" * n + "-")
        return time.perf_counter() - start
    small, big = t(200), t(2000)
    assert big < max(small * 40, 0.05)


# ------------------------------------------------------------------- common --
def test_to_unicode_idna2008():
    assert common.to_unicode("xn--fa-hia.de") == "faß.de"
    assert common.to_unicode("www.xn--bcher-kva.example") == "www.bücher.example"
    assert common.to_unicode("xn--zz.com") == "xn--zz.com"          # undecodable: unchanged
    assert common.parent_zone("example.co.uk") == "co.uk" and common.parent_zone("uk") == ""
    assert common.random_label() != common.random_label()


# ------------------------------------------------------------------- DNSSEC --
def _signed(zone="example.test.", alg=dns.dnssec.Algorithm.ED25519, lifetime=30 * 86400, expired=False):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    priv = ed25519.Ed25519PrivateKey.generate()
    key = dns.dnssec.make_dnskey(priv.public_key(), alg, flags=257)
    name = dns.name.from_text(zone)
    keyset = dns.rrset.RRset(name, 1, dns.rdatatype.DNSKEY)
    keyset.add(key, 300)
    soa = dns.rrset.from_text(zone, 300, "IN", "SOA", f"ns1.{zone} h.{zone} 1 7200 3600 1209600 300")
    now = int(time.time())
    inc, exp = (now - 40 * 86400, now - 86400) if expired else (now - 3600, now + lifetime)

    def sig(rrset):
        rr = dns.dnssec.sign(rrset, priv, name, key, inception=inc, expiration=exp)
        s = dns.rrset.RRset(name, 1, dns.rdatatype.RRSIG, rrset.rdtype)
        s.add(rr, 300)
        return s
    ds = dns.rrset.RRset(name, 1, dns.rdatatype.DS)
    ds.add(dns.dnssec.make_ds(name, key, "SHA256"), 300)
    return {"ds": ds, "dnskey": keyset, "dnskey_sigs": sig(keyset), "soa": soa, "soa_sigs": sig(soa)}


def _an(d, **over):
    d = {**d, **over}
    return sec.analyze_dnssec("example.test", d["ds"], d["dnskey"], d["dnskey_sigs"], d["soa"], d["soa_sigs"],
                              d.get("nsec3"))


def test_analyze_dnssec_states():
    d = _signed()
    assert _an(d)["status"] == "secure"
    assert sec.analyze_dnssec("example.test", None, None, None, None, None)["status"] == "unsigned"
    assert _an(d, ds=None)["status"] == "insecure"
    r = _an(d, dnskey=None, dnskey_sigs=None, soa_sigs=None)
    assert r["status"] == "bogus" and r["errors"][0]["code"] == "DS_NO_DNSKEY"
    # resolver stripped RRSIGs: cannot validate -> indeterminate, never a false "bogus"
    assert _an(d, dnskey_sigs=None, soa_sigs=None)["status"] == "indeterminate"
    # SOA signed by a different key -> invalid signature
    other = _signed()
    r = _an(d, soa_sigs=other["soa_sigs"])
    assert r["status"] == "bogus" and any(e["code"] == "RRSIG_INVALID" for e in r["errors"])
    soon = _signed(lifetime=3600)
    r = _an(soon)
    assert r["status"] == "secure" and any(w["code"] == "RRSIG_EXPIRES_SOON" for w in r["warnings"])


def test_nsec3_iterations():
    d = _signed()
    p = dns.rrset.from_text("example.test.", 0, "IN", "NSEC3PARAM", "1 0 150 ab")
    r = _an(d, nsec3=p)
    assert r["nsec3"] == {"iterations": 150, "salt": "ab", "algorithm": 1}
    assert any(w["code"] == "NSEC3_ITERATIONS_HIGH" for w in r["warnings"])
    r0 = _an(d, nsec3=dns.rrset.from_text("example.test.", 0, "IN", "NSEC3PARAM", "1 0 0 -"))
    assert not r0["warnings"]


def test_rsa_bits_and_legacy_helpers():
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    dk = dns.dnssec.make_dnskey(k.public_key(), dns.dnssec.Algorithm.RSASHA256, flags=256)
    assert sec.rsa_bits(dk.key) == 1024
    assert sec.rsa_bits(b"") is None
    assert sec.dnssec_status(["257 3 13 x"], []).startswith("signed (")
    assert sec.parse_dnskey(["256 3 8 abc"])[0]["algorithm"] == "RSASHA256"


# -------------------------------------------------------------- nameservers --
def _ns(name, ip, status="ok", rcode="NOERROR", aa=True, serial=1, ns=("ns1.e.test", "ns2.e.test"), rec=False):
    return {"nameserver": name, "address": ip, "family": 6 if ":" in ip else 4, "status": status, "rcode": rcode,
            "aa": aa, "serial": serial, "ns": list(ns), "recursive": rec}


def test_analyze_nameservers_ignores_unreachable_family():
    names = ["ns1.e.test", "ns2.e.test"]
    res = [_ns("ns1.e.test", "192.0.2.1"), _ns("ns2.e.test", "192.0.2.2"),
           _ns("ns1.e.test", "2001:db8::1", status="unreachable"), _ns("ns2.e.test", "2001:db8::2", status="timeout")]
    h = sec.analyze_nameservers("e.test", names, res, names)
    assert h["issues"] == [] and h["unreachable_families"] == [6] and h["ipv6_nameservers"]


def test_analyze_nameservers_problems():
    names = ["ns1.e.test", "ns2.e.test"]
    res = [_ns("ns1.e.test", "192.0.2.1"), _ns("ns2.e.test", "192.0.2.2", serial=2, rec=True),
           _ns("ns2.e.test", "192.0.2.3", aa=False), _ns("ns1.e.test", "192.0.2.4", status="timeout")]
    codes = {i["code"] for i in sec.analyze_nameservers("e.test", names, res, ["ns1.e.test", "ns3.e.test"])["issues"]}
    assert codes == {"SOA_SERIAL_MISMATCH", "OPEN_RECURSION", "LAME", "NS_NOT_RESPONDING", "DELEGATION_MISMATCH"}
    one = sec.analyze_nameservers("e.test", ["ns1.e.test"], [_ns("ns1.e.test", "192.0.2.1", ns=["ns1.e.test"])],
                                  None)
    assert [i["code"] for i in one["issues"]] == ["SINGLE_NS"]
