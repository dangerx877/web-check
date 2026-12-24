"""dns_records / dns_security against local DNS servers (no internet): signed, bogus and broken zones."""

from __future__ import annotations

import json
import time

import dns.dnssec
import dns_fakeserver as fk
import pytest

from webcheck_pro.core.context import ScanConfig
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import Severity
from webcheck_pro.modules.recon import dns_security

CHILD = """
$TTL 300
@       IN SOA ns1.example.test. hostmaster.example.test. 2024010101 7200 3600 1209600 300
@       IN NS  ns1.example.test.
@       IN NS  ns2.example.test.
@       IN A   192.0.2.10
@       IN MX  10 mail.example.test.
@       IN MX  20 gone.example.test.
@       IN CAA 0 issue "letsencrypt.org"
@       IN CAA 128 tbs "unknown"
@       IN CAA 0 iodef "security@example.test"
www     IN A   192.0.2.10
www     IN AAAA 2001:db8::10
mail    IN A   192.0.2.20
ns1     IN A   127.0.0.1
ns2     IN A   127.0.0.1
old     IN CNAME deleted.cloud.test.
"""
PARENT = """
$TTL 300
@       IN SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@       IN NS  ns.test.
ns      IN A   127.0.0.1
example IN NS  ns1.example.test.
example IN NS  ns2.example.test.
cloud   IN NS  ns.test.
"""
CLOUD = """
$TTL 300
@       IN SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@       IN NS  ns.test.
other   IN A   192.0.2.99
"""


def build(signed=True, ds_ok=True, expired=False, deprecated_digest=False):
    child = fk.make_zone(CHILD, "example.test.")
    parent = fk.make_zone(PARENT, "test.")
    cloud = fk.make_zone(CLOUD, "cloud.test.")
    if signed:
        key = fk.gen_key()
        if expired:
            now = int(time.time())
            fk.sign(child, key, inception=now - 40 * 86400, expiration=now - 86400)
        else:
            fk.sign(child, key)
        ds = dns.dnssec.make_ds("example.test.", key[1], "SHA1" if deprecated_digest else "SHA256",
                                policy=dns.dnssec.allow_all_policy)
        if not ds_ok:
            ds = ds.replace(digest=b"\x00" * len(ds.digest))
        with parent.writer() as txn:
            txn.add("example", 300, ds)
    return child, parent, cloud


@pytest.fixture
def servers(request):
    started = []

    def start(zones, **kw):
        s = fk.FakeDNS(zones, **kw)
        started.append(s)
        return s
    yield start
    for s in started:
        s.close()


def run_scan(servers, zones, *, ns1=None, ns2=None, profile="standard", authorized=False, target="example.test",
             monkeypatch=None):
    child, parent, cloud = zones
    resolver = servers([child, parent, cloud], mode="resolver")
    ns1 = ns1 or servers([child])
    ns2 = ns2 or servers([child])
    pns = servers([parent])
    ports = {"ns1.example.test": ns1.port, "ns2.example.test": ns2.port, "ns.test": pns.port}
    monkeypatch.setattr(dns_security.DnsSecurity, "_ns_addresses",
                        lambda self, n: [("127.0.0.1", ports[n])] if n in ports else [])
    sc = Scanner(target, ScanConfig.for_profile(profile, authorized=authorized),
                 modules=["dns_records", "dns_security"])
    sc.ctx.resolver.nameservers = ["127.0.0.1"]
    sc.ctx.resolver.port = resolver.port
    sc.ctx.resolver.timeout, sc.ctx.resolver.lifetime = 1.0, 3.0
    rep = sc.run()
    json.dumps(rep.to_dict())
    return {r.module: r for r in rep.results}


def titles(res):
    return {f.title: f.severity for f in res.findings}


def test_signed_healthy_zone(servers, monkeypatch):
    res = run_scan(servers, build(), monkeypatch=monkeypatch)
    sec, rec = res["dns_security"], res["dns_records"]
    assert sec.error is None and rec.error is None, (sec.error, rec.error)
    d = sec.data
    assert d["zone"] == "example.test"
    assert d["dnssec"]["status"] == "secure", d["dnssec"]
    assert d["dnssec"]["ds"][0]["matches"] is True
    t = titles(sec)
    assert not any("DNSSEC" in x for x in t), t
    assert "Lame delegation" not in t and "Nameserver allows recursion (open resolver)" not in t
    assert d["zone_transfer"] == [] and "not tested" in d["zone_transfer_status"]


def test_records_findings(servers, monkeypatch):
    res = run_scan(servers, build(signed=False), monkeypatch=monkeypatch)
    rec = res["dns_records"]
    assert rec.error is None, rec.error
    d = rec.data
    assert d["zone"] == "example.test" and d["CAA_at"] == "example.test"
    assert d["caa_summary"]["issue"] == ["letsencrypt.org"]
    t = titles(rec)
    assert t["CAA record problems"] in (Severity.MEDIUM, Severity.LOW)
    caa_ev = " ".join(f.evidence for f in rec.findings if f.title == "CAA record problems")
    assert "tbs" in caa_ev and "iodef" in caa_ev
    assert "Mail exchanger (MX) problems" in t
    mxp = " ".join(d["mx_problems"])
    assert "gone.example.test does not exist" in mxp and "mail.example.test" not in mxp
    assert "No CAA record" not in t
    assert not d["wildcard"]["detected"]
    assert "refresh 7200s" in " ".join(d["soa_checks"])
    assert titles(res["dns_security"])["DNSSEC not enabled"] == Severity.LOW


def test_dangling_cname(servers, monkeypatch):
    res = run_scan(servers, build(signed=False), target="old.example.test", monkeypatch=monkeypatch)
    rec = res["dns_records"]
    assert rec.error is None, rec.error
    f = [x for x in rec.findings if x.title == "Dangling CNAME record"]
    assert f and "deleted.cloud.test" in f[0].evidence and f[0].severity == Severity.MEDIUM


def test_no_dangling_for_healthy_host(servers, monkeypatch):
    res = run_scan(servers, build(signed=False), target="www.example.test", monkeypatch=monkeypatch)
    rec = res["dns_records"]
    assert "Dangling CNAME record" not in titles(rec)
    assert rec.data["ipv6"] is True and rec.data["CAA_at"] == "example.test"


def test_wildcard_detected(servers, monkeypatch):
    zones = build(signed=False)
    with zones[0].writer() as txn:
        txn.add("*", 300, dns.rdata.from_text("IN", "A", "192.0.2.50"))
    res = run_scan(servers, zones, monkeypatch=monkeypatch)
    w = res["dns_records"].data["wildcard"]
    assert w["detected"] and w["names"][0]["wildcard"] == "*.example.test"
    assert titles(res["dns_records"])["Wildcard DNS record"] == Severity.INFO


def test_bogus_ds_mismatch(servers, monkeypatch):
    res = run_scan(servers, build(ds_ok=False), monkeypatch=monkeypatch)
    d = res["dns_security"].data["dnssec"]
    assert d["status"] == "bogus" and any(e["code"] == "DS_NO_MATCH" for e in d["errors"])
    assert titles(res["dns_security"])["DNSSEC validation fails (bogus)"] == Severity.HIGH


def test_expired_signatures(servers, monkeypatch):
    res = run_scan(servers, build(expired=True), monkeypatch=monkeypatch)
    d = res["dns_security"].data["dnssec"]
    assert d["status"] == "bogus" and any(e["code"] == "RRSIG_EXPIRED" for e in d["errors"])


def test_island_of_security_is_low_not_medium(servers, monkeypatch):
    zones = build(signed=False)
    fk.sign(zones[0], fk.gen_key())            # signed, but no DS at the parent
    res = run_scan(servers, zones, monkeypatch=monkeypatch)
    d = res["dns_security"].data["dnssec"]
    assert d["status"] == "insecure"
    t = titles(res["dns_security"])
    assert t["DNSSEC signed but not delegated (no DS at parent)"] == Severity.LOW
    assert "DNSSEC validation fails (bogus)" not in t


def test_sha1_ds_digest_warning(servers, monkeypatch):
    res = run_scan(servers, build(deprecated_digest=True), monkeypatch=monkeypatch)
    d = res["dns_security"].data["dnssec"]
    assert d["status"] == "secure"
    assert titles(res["dns_security"])["Weak or deprecated DNSSEC algorithm"] == Severity.LOW


def test_lame_serial_and_open_recursion(servers, monkeypatch):
    zones = build(signed=False)
    lame = servers([zones[1]])                                 # serves only the parent: REFUSED for the child
    ns2 = servers([zones[0]], serial_offset=5, open_recursion=True)
    res = run_scan(servers, zones, ns1=lame, ns2=ns2, monkeypatch=monkeypatch)
    sec = res["dns_security"]
    assert sec.error is None, sec.error
    t = titles(sec)
    assert t["Lame delegation"] == Severity.MEDIUM
    assert t["Nameserver allows recursion (open resolver)"] == Severity.MEDIUM


def test_soa_serial_mismatch(servers, monkeypatch):
    zones = build(signed=False)
    ns2 = servers([zones[0]], serial_offset=3)
    res = run_scan(servers, zones, ns2=ns2, monkeypatch=monkeypatch)
    t = titles(res["dns_security"])
    assert t["SOA serial differs between nameservers"] == Severity.LOW
    assert "Lame delegation" not in t


def test_unreachable_nameservers_are_not_findings(servers, monkeypatch):
    """No nameserver answers at all = the scanner's network blocks UDP/53: no lame/not-responding findings."""
    zones = build(signed=False)
    child, parent, cloud = zones
    resolver = servers([child, parent, cloud], mode="resolver")
    dead = fk.free_udp_port()
    monkeypatch.setattr(dns_security.DnsSecurity, "_ns_addresses", lambda self, n: [("127.0.0.1", dead)])
    monkeypatch.setattr(dns_security, "PROBE_TIMEOUT", 0.5)
    sc = Scanner("example.test", ScanConfig.for_profile("standard"), modules=["dns_security"])
    sc.ctx.resolver.nameservers, sc.ctx.resolver.port = ["127.0.0.1"], resolver.port
    r = sc.run().results[0]
    assert r.error is None, r.error
    t = titles(r)
    assert "Lame delegation" not in t and "Nameserver not responding" not in t
    assert r.data["nameserver_checks"]["unreachable_families"] == [4]


def test_axfr_only_when_authorized_active(servers, monkeypatch):
    zones = build(signed=False)
    ns1 = servers([zones[0]], axfr=True)
    res = run_scan(servers, zones, ns1=ns1, monkeypatch=monkeypatch)       # standard profile
    assert res["dns_security"].data["zone_transfer"] == []
    assert "DNS zone transfer (AXFR) allowed" not in titles(res["dns_security"])

    zones = build(signed=False)
    ns1 = servers([zones[0]], axfr=True)
    res = run_scan(servers, zones, ns1=ns1, profile="active", authorized=True, monkeypatch=monkeypatch)
    sec = res["dns_security"]
    axfr = {a["nameserver"]: a for a in sec.data["zone_transfer"]}
    assert axfr["ns1.example.test"]["result"] == "allowed" and axfr["ns1.example.test"]["records"] > 5
    assert "www.example.test" in axfr["ns1.example.test"]["sample"]
    assert axfr["ns2.example.test"]["result"] == "refused"
    assert titles(sec)["DNS zone transfer (AXFR) allowed"] == Severity.HIGH


def test_axfr_attempt_refused_by_server(servers):
    s = servers([fk.make_zone(CHILD, "example.test.")])
    r = dns_security.axfr_attempt("127.0.0.1", "example.test", port=s.port, timeout=2, lifetime=4)
    assert r["result"] == "refused"


import dns.rdata
