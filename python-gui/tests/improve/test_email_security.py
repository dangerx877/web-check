"""Tests for the e-mail security module (SPF / DMARC / DKIM / MX / MTA-STS / TLS-RPT / BIMI / DANE / STARTTLS).

All DNS answers come from an in-memory fake resolver and all HTTP from a fake ``ctx.request``; the SMTP
probe is tested against a small local SMTP server. Nothing here touches the Internet.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import socket
import socketserver
import ssl
import threading
import time

import httpx
import pytest

from webcheck_pro.core.context import Response, ScanConfig, ScanContext
from webcheck_pro.core.models import Severity
from webcheck_pro.core.target import Target
from webcheck_pro.modules.security import email_security as es
from webcheck_pro.modules.security._email_parsers import (
    is_dmarc_record,
    is_null_mx,
    is_spf_record,
    parse_bimi,
    parse_dkim,
    parse_dmarc,
    parse_mx,
    parse_spf,
    parse_sts_policy,
    parse_sts_txt,
    parse_tags,
    parse_tlsa,
    parse_tlsrpt,
    sts_mx_matches,
    tlsa_matches,
    txt_join,
)
from webcheck_pro.modules.security._smtp_probe import starttls_probe


class FakeDNS:
    """(name, rtype) -> list of answers. TXT answers are given unquoted and returned in dnspython's
    quoted to_text() form. Keys in ``fail`` raise like a SERVFAIL / timeout."""

    def __init__(self, records, fail=()):
        self.records = records
        self.fail = set(fail)
        self.queries = []

    def __call__(self, name, rtype):
        self.queries.append((name, rtype))
        if (name, rtype) in self.fail:
            raise RuntimeError("SERVFAIL")
        vals = self.records.get((name, rtype), [])
        if rtype == "TXT":
            return ['"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"' for v in vals]
        return list(vals)


# --------------------------------------------------------------------------- parsers --
def test_txt_join_decodes_dnspython_escapes():
    assert txt_join('"v=spf1 include:a.example " "-all"') == "v=spf1 include:a.example -all"
    assert txt_join(r'"say \"hi\" \\ ok"') == 'say "hi" \\ ok'
    assert txt_join(r'"caf\195\169"') == "café"
    assert txt_join("v=spf1 -all") == "v=spf1 -all"


def test_version_matching_is_exact():
    assert is_spf_record("v=spf1 -all") and is_spf_record("V=SPF1") and is_spf_record("v=spf1")
    assert not is_spf_record("v=spf10 -all") and not is_spf_record("v=spf1x -all")
    assert not is_spf_record("google-site-verification=abc")
    assert is_dmarc_record("v=DMARC1; p=reject") and is_dmarc_record("v = DMARC1 ;p=none")
    assert not is_dmarc_record("v=DMARC10; p=reject") and not is_dmarc_record("p=reject; v=DMARC1")


def test_parse_spf_syntax_errors_and_warnings():
    r = parse_spf("v=spf1 ip4:1.2.3.4/24 ip6:2001:db8::/32 a mx/24 a:mail.example.com/24//64 -all")
    assert not r["errors"] and r["all"] == "-"
    assert [m["value"] for m in r["mechanisms"] if m["mech"] == "a"] == ["", "mail.example.com"]
    bad = parse_spf("v=spf1 ip4:999.1.1.1 ip:1.2.3.4 ip6:1.2.3.4 include: a/33 redirect=a.example redirect=b.example ~all")
    assert len(bad["errors"]) == 6, bad["errors"]
    typo = parse_spf("v=spf1 include=_spf.example.com -all mx")
    assert any("modifier, not the include mechanism" in w for w in typo["warnings"])
    assert any("after 'all'" in w for w in typo["warnings"])
    assert parse_spf("v=spf1 -all +all")["all"] == "-"          # first 'all' wins
    assert parse_spf("v=spf1 INCLUDE:Example.COM. -ALL")["mechanisms"][0]["value"] == "example.com"
    assert parse_spf("v=spf1 exists:%{i}._spf.example.com -all")["errors"] == []


def test_spf_diamond_includes_counted_twice_without_false_loop():
    dns = FakeDNS({
        ("example.com", "TXT"): ["v=spf1 include:a.example include:b.example -all"],
        ("a.example", "TXT"): ["v=spf1 include:shared.example -all"],
        ("b.example", "TXT"): ["v=spf1 include:shared.example -all"],
        ("shared.example", "TXT"): ["v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.1 a:x.example -all"],
        ("x.example", "A"): ["192.0.2.10"],
    })
    res = es.count_spf_lookups("example.com", dns)
    # example.com 2 + a 1 + b 1 + shared (a:) 1 twice = 6
    assert res["count"] == 6
    assert not any("loop" in e for e in res["errors"])
    assert res["void"] == 0
    assert dns.queries.count(("shared.example", "TXT")) == 1     # cached, not re-queried


def test_spf_void_lookups_permerrors_and_redirect_all():
    dns = FakeDNS({
        ("example.com", "TXT"): [("v=spf1 a:gone1.example mx:gone2.example exists:gone3.example "
                                  "include:nospf.example redirect=_spf.example.com")],
        ("nospf.example", "TXT"): ["some other txt"],
        ("_spf.example.com", "TXT"): ["v=spf1 mx:big.example ~all"],
        ("big.example", "MX"): [f"10 mx{i}.big.example." for i in range(11)],
    })
    res = es.count_spf_lookups("example.com", dns)
    assert res["count"] == 6            # a, mx, exists, include, redirect, mx
    assert res["void"] == 3             # gone1 (A+AAAA), gone2 (MX), gone3 (A+AAAA); nospf has TXT
    assert res["all"] == "~"            # effective all comes from the redirect target
    assert any("nospf.example: no SPF record" in e for e in res["permerrors"])
    assert any("11 MX records" in e for e in res["permerrors"])


def test_spf_macros_not_expanded_and_cap():
    dns = FakeDNS({("example.com", "TXT"): ["v=spf1 include:%{d}.spf.example exists:%{i}.x.example -all"]})
    res = es.count_spf_lookups("example.com", dns)
    assert res["count"] == 2 and res["macros"]
    chain = {(f"c{i}.example", "TXT"): [f"v=spf1 include:c{i + 1}.example -all"] for i in range(60)}
    res = es.count_spf_lookups("c0.example", FakeDNS(chain))
    assert res["count"] <= 31
    assert any("nesting" in e or "stopped" in e for e in res["errors"])


def test_parse_dmarc_rules():
    d = parse_dmarc("v=DMARC1; p=reject; rua=mailto:dmarc@example.com,mailto:x@rep.example!10m; pct=100")
    assert d["policy"] == "reject" and d["sp"] == "reject" and d["np"] == "reject" and not d["errors"]
    assert [u["domain"] for u in d["rua"]] == ["example.com", "rep.example"]
    bad = parse_dmarc("v=DMARC1; p=reject; rua=dmarc@example.com; pct=150; adkim=x; t=maybe")
    assert len(bad["errors"]) == 4, bad["errors"]
    assert any("lacks the 'mailto:'" in e for e in bad["errors"])
    assert parse_dmarc("v=DMARC1; rua=mailto:a@example.com")["policy"] == "none"   # RFC 7489 §6.6.3
    assert parse_dmarc("v=DMARC1; p=bogus")["policy"] is None
    t = parse_dmarc("v=DMARC1; p=reject; t=y; sp=quarantine; np=none")
    assert t["test_mode"] and t["sp"] == "quarantine" and t["np"] == "none"
    assert es.dmarc_enforced(parse_dmarc("v=DMARC1; p=quarantine"))
    assert not es.dmarc_enforced(parse_dmarc("v=DMARC1; p=quarantine; pct=99"))


def test_spoofability_verdicts():
    assert es.spoofability("-", {"p": "reject"}) == "protected"
    assert es.spoofability("~", None) == "spoofable"
    assert es.spoofability("-", {"p": "quarantine", "pct": "50"}) == "partially protected"
    assert es.spoofability("-", {"p": "reject", "t": "y"}) == "partially protected"
    assert es.spoofability("+", {"p": "reject"}).startswith("spoofable")
    assert es.spoofability("-", None).startswith("weak")
    assert es.spoofability("-", {"p": "none"}).startswith("weak")


def _rsa_pub_b64(bits: int) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    n = (1 << (bits - 1)) | 1 | (12345 << 8)        # any odd modulus of the right size (never used to verify)
    key = rsa.RSAPublicNumbers(65537, n).public_key()
    return base64.b64encode(key.public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def test_parse_dkim():
    assert parse_dkim(f"v=DKIM1; k=rsa; p={_rsa_pub_b64(2048)}")["bits"] == 2048
    assert parse_dkim(f"p={_rsa_pub_b64(512)}")["bits"] == 512
    assert parse_dkim("v=DKIM1; p=")["revoked"]
    assert parse_dkim("v=DKIM1; k=ed25519; p=" + base64.b64encode(b"\x01" * 32).decode())["bits"] == 256
    assert parse_dkim("v=DKIM1; p=!!notbase64")["error"]
    assert parse_dkim("v=spf1 -all") is None                       # wildcard TXT is not a DKIM key
    assert parse_dkim("v=DKIM2; p=abc") is None
    assert parse_dkim("v=DKIM1; t=y:s; p=")["testing"]


def test_mx_and_null_mx():
    mx = parse_mx(["20 b.example.com.", "10 a.example.com.", "junk"])
    assert mx == [(10, "a.example.com"), (20, "b.example.com")]
    assert is_null_mx(parse_mx(["0 ."])) and not is_null_mx(mx)


def test_mta_sts_parsing_and_matching():
    assert not parse_sts_txt("v=STSv1; id=20240101T000000")["errors"]
    assert parse_sts_txt("v=STSv1; id=bad-id!")["errors"]
    pol = parse_sts_policy("version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.mx.example.net\r\n"
                           "max_age: 604800\r\n")
    assert not pol["errors"] and pol["mode"] == "enforce" and pol["max_age"] == 604800
    assert len(pol["mx"]) == 2
    bad = parse_sts_policy("version: STSv2\nmode: strict\nmax_age: 99999999999\n")
    assert len(bad["errors"]) == 3
    assert parse_sts_policy("version: STSv1\nmode: enforce\nmax_age: 86400\n")["errors"]   # no mx
    assert sts_mx_matches("a.mx.example.net", "*.mx.example.net")
    assert not sts_mx_matches("a.b.mx.example.net", "*.mx.example.net")
    assert not sts_mx_matches("mx.example.net", "*.mx.example.net")
    assert sts_mx_matches("Mail.Example.com.", "mail.example.com")


def test_tlsrpt_bimi_tlsa_parsing():
    assert not parse_tlsrpt("v=TLSRPTv1; rua=mailto:tls@example.com")["errors"]
    assert parse_tlsrpt("v=TLSRPTv1; rua=tls@example.com")["errors"]
    b = parse_bimi("v=BIMI1; l=https://example.com/logo.svg")
    assert not b["errors"] and b["warnings"]
    assert parse_bimi("v=BIMI1; l=http://example.com/logo.svg")["errors"]
    assert parse_bimi("v=BIMI1; l=;")["declined"]
    ok = parse_tlsa("3 1 1 " + "ab" * 32)
    assert ok["usage"] == 3 and not ok["errors"]
    assert parse_tlsa("3 1 1 abcd")["errors"]
    assert parse_tlsa("3 1 1 " + "zz" * 32)["errors"]
    assert parse_tlsa("garbage")["errors"]


# --------------------------------------------------------------------------- certificates --
def _self_signed(tmp_path, cn="localhost"):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_pem, key_pem = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return str(cert_pem), str(key_pem), cert.public_bytes(serialization.Encoding.DER), spki


def test_tlsa_matches_leaf_certificate(tmp_path):
    _, _, der, spki = _self_signed(tmp_path)
    assert tlsa_matches(parse_tlsa("3 1 1 " + hashlib.sha256(spki).hexdigest()), der) is True
    assert tlsa_matches(parse_tlsa("3 0 2 " + hashlib.sha512(der).hexdigest()), der) is True
    assert tlsa_matches(parse_tlsa("3 1 1 " + "00" * 32), der) is False
    assert tlsa_matches(parse_tlsa("2 1 1 " + "00" * 32), der) is None


# --------------------------------------------------------------------------- SMTP probe --
class _SMTPHandler(socketserver.StreamRequestHandler):
    starttls = True
    certfile = keyfile = None
    flood = False

    def handle(self):
        if self.flood:
            self.wfile.write(b"220-" + b"x" * 100 + b"\r\n")
            for _ in range(500):
                try:
                    self.wfile.write(b"220-more\r\n")
                except OSError:
                    return
            return
        self.wfile.write(b"220 test.local ESMTP\r\n")
        for _ in range(10):
            line = self.rfile.readline(1024).strip().upper()
            if not line:
                return
            if line.startswith(b"EHLO"):
                ext = b"250-STARTTLS\r\n" if self.starttls else b""
                self.wfile.write(b"250-test.local\r\n" + ext + b"250 8BITMIME\r\n")
            elif line == b"STARTTLS":
                self.wfile.write(b"220 go ahead\r\n")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(self.certfile, self.keyfile)
                try:
                    tls = ctx.wrap_socket(self.connection, server_side=True)
                    tls.recv(100)
                    tls.close()
                except (ssl.SSLError, OSError):
                    pass
                return
            elif line == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"502 no\r\n")


@pytest.fixture
def smtp_server(tmp_path):
    cert, key, der, _spki = _self_signed(tmp_path)
    servers = []

    def start(**attrs):
        handler = type("H", (_SMTPHandler,), {"certfile": cert, "keyfile": key, **attrs})
        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv.server_address[1]

    yield start, cert, der
    for s in servers:
        s.shutdown()
        s.server_close()


def test_starttls_probe_self_signed_and_trusted(smtp_server):
    start, cert, der = smtp_server
    port = start()
    r = starttls_probe("127.0.0.1", "localhost", port, timeout=5)
    assert r["connected"] and r["starttls"] is True
    assert r["cert_verified"] is False and r["verify_error"]
    assert r["tls_version"] in ("TLSv1.2", "TLSv1.3") and r["error"] is None
    assert r["cert_der"] == der
    ok = starttls_probe("127.0.0.1", "localhost", port, timeout=5, cafile=cert)
    assert ok["cert_verified"] is True and ok["tls_version"]


def test_starttls_probe_no_starttls_and_hostile_server(smtp_server):
    start, _, _ = smtp_server
    r = starttls_probe("127.0.0.1", "localhost", start(starttls=False), timeout=5)
    assert r["connected"] and r["starttls"] is False and r["tls_version"] is None
    flood = starttls_probe("127.0.0.1", "localhost", start(flood=True), timeout=5)
    assert not flood["connected"] and "too long" in flood["error"]
    with socket.socket() as s:                      # closed port
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
    assert starttls_probe("127.0.0.1", "localhost", closed, timeout=2)["error"]


# --------------------------------------------------------------------------- module --
KEY2048 = _rsa_pub_b64(2048)


def _run(records, fail=(), profile="standard", http=None, **cfg):
    ctx = ScanContext(Target.parse("https://www.example.com/"), ScanConfig.for_profile(profile, **cfg))
    ctx.dns = FakeDNS(records, fail)
    calls = []

    def fake_request(method, url, **kw):
        calls.append(url)
        if http and url in http:
            status, ctype, body = http[url]
            return Response(url=url, status=status, headers=httpx.Headers({"content-type": ctype}), text=body,
                            content=body.encode(), elapsed_ms=1.0)
        raise httpx.ConnectError("no route")
    ctx.request = fake_request
    mod = es.EmailSecurity(ctx)
    data = mod.run()
    ctx.close()
    return data, {f.title: f for f in mod.findings}, calls


GOOD = {
    ("example.com", "MX"): ["10 mx1.example.com.", "20 mx2.example.com."],
    ("mx1.example.com", "A"): ["192.0.2.1"],
    ("mx2.example.com", "A"): ["192.0.2.2"],
    ("example.com", "TXT"): ["v=spf1 mx include:_spf.provider.example -all", "google-site-verification=x"],
    ("example.com", "A"): ["192.0.2.80"],
    ("_spf.provider.example", "TXT"): ["v=spf1 ip4:198.51.100.0/24 -all"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com,mailto:x@reports.example"],
    ("example.com._report._dmarc.reports.example", "TXT"): ["v=DMARC1"],
    ("selector1._domainkey.example.com", "TXT"): [f"v=DKIM1; k=rsa; p={KEY2048}"],
    ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=2024a"],
    ("_smtp._tls.example.com", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@example.com"],
}
POLICY_URL = "https://mta-sts.example.com/.well-known/mta-sts.txt"
GOOD_POLICY = {POLICY_URL: (200, "text/plain", "version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: 604800\n")}


def test_module_well_configured_domain_has_no_findings_above_info():
    data, findings, calls = _run(GOOD, http=GOOD_POLICY)
    assert data["spoofable"] == "protected"
    assert all(f.severity <= Severity.INFO for f in findings.values()), list(findings)
    assert data["spf_lookups"] == 2 and data["spf_effective_all"] == "-"
    assert "selector1" in data["dkim_selectors_found"] and data["dkim_keys"]["selector1"]["bits"] == 2048
    assert data["mta_sts"]["policy"]["mode"] == "enforce"
    assert data["dmarc_external_destinations"] == ["reports.example"]
    assert calls == [POLICY_URL]
    json.dumps(data)                                    # stored in reports / the database
    assert "STARTTLS" in data["starttls_note"]          # not an active scan


def test_module_dns_failure_is_not_reported_as_missing_record():
    data, findings, _ = _run(GOOD, fail={("_dmarc.example.com", "TXT"), ("example.com", "TXT")}, http=GOOD_POLICY)
    assert "No DMARC record" not in findings and "No SPF record" not in findings
    assert any("_dmarc.example.com" in e for e in data["lookup_errors"])


def test_module_weak_domain_findings():
    recs = {
        ("example.com", "MX"): ["10 mx1.example.com.", "20 mx-old.example.com."],
        ("mx1.example.com", "A"): ["192.0.2.1"],
        ("example.com", "TXT"): ["v=spf1 ptr include:missing.example " + " ".join(
            f"include:i{i}.example" for i in range(10)) + " ip4:10.0.0.0/8 ?all"],
        **{(f"i{i}.example", "TXT"): ["v=spf1 ip4:192.0.2.1 -all"] for i in range(10)},
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none; rua=dmarc@example.com"],
        ("default._domainkey.example.com", "TXT"): [f"v=DKIM1; p={_rsa_pub_b64(512)}"],
        ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=1"],
        ("default._bimi.example.com", "TXT"): ["v=BIMI1; l=https://example.com/l.svg"],
        ("_25._tcp.mx1.example.com", "TLSA"): ["3 1 1 abcd"],
    }
    http = {POLICY_URL: (200, "text/plain", "version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: 604800\n")}
    data, f, _ = _run(recs, http=http)
    assert f["SPF exceeds 10 DNS lookups"].severity == Severity.MEDIUM
    assert "missing.example: no SPF record" in f["SPF evaluation ends in a permanent error"].evidence
    assert f["SPF policy is neutral or has no 'all' mechanism"].severity == Severity.MEDIUM
    assert f["SPF authorises very large IP ranges"].severity == Severity.HIGH
    assert "SPF uses the deprecated ptr mechanism" in f
    assert f["DMARC policy not enforced (p=none)"].severity == Severity.MEDIUM
    assert "DMARC record has syntax errors" in f
    assert f["DKIM key shorter than 1024 bits"].severity == Severity.MEDIUM
    assert f["MX host does not resolve"].evidence == "mx-old.example.com"
    assert f["MX hosts not covered by the MTA-STS policy"].severity == Severity.MEDIUM
    assert f["Malformed TLSA record for an MX host"].severity == Severity.MEDIUM
    assert "BIMI record will not be honoured" in f
    assert data["spoofable"] == "spoofable"


def test_module_plus_all_and_multiple_records():
    recs = {("example.com", "TXT"): ["v=spf1 +all", "v=spf1 -all"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject", "v=DMARC1; p=none"]}
    data, f, _ = _run(recs)
    assert f["SPF allows any sender (+all)"].severity == Severity.HIGH
    assert "Multiple SPF records" in f and "Multiple DMARC records" in f
    assert "SPF evaluation ends in a permanent error" not in f      # not double-reported
    assert data["spoofable"].startswith("spoofable")


def test_module_null_mx_parked_domain():
    recs = {("example.com", "MX"): ["0 ."], ("example.com", "TXT"): ["v=spf1 -all"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]}
    data, f, calls = _run(recs, profile="active", authorized=True)
    assert data["null_mx"] and data["spoofable"] == "protected"
    assert not f, list(f)
    assert "starttls" not in data and data["dane"] == []
    assert calls == []


def test_module_no_spf_with_enforced_dmarc_is_low_and_redirect_followed():
    data, f, _ = _run({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine"]})
    assert f["No SPF record"].severity == Severity.LOW
    recs = {("example.com", "TXT"): ["v=spf1 redirect=_spf.example.net"],
            ("_spf.example.net", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"]}
    data, f, _ = _run(recs)
    assert data["spf_effective_all"] == "-" and "SPF policy is neutral or has no 'all' mechanism" not in f
    assert data["spoofable"].startswith("weak")


def test_module_unauthorised_external_dmarc_reports():
    recs = {("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:x@vendor.example"]}
    _, f, _ = _run(recs)
    assert f["DMARC reports go to an unauthorised external domain"].severity == Severity.INFO


def test_module_mta_sts_unreachable_and_passive_profile():
    recs = {("example.com", "MX"): ["10 mx1.example.com."], ("mx1.example.com", "A"): ["192.0.2.1"],
            ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=1"]}
    _, f, _ = _run(recs)
    assert f["MTA-STS record without a reachable policy"].severity == Severity.LOW
    data, f, calls = _run(recs, profile="passive")
    assert calls == [] and "needs the 'standard' profile" in data["mta_sts"]["note"]


def test_module_starttls_only_when_authorised(monkeypatch):
    seen = []

    def fake_probe(ip, host, port, timeout, cafile=None):
        seen.append((ip, host))
        return {"host": host, "ip": ip, "connected": True, "starttls": False, "tls_version": None,
                "cert_verified": None, "cert_der": b"", "error": None}
    monkeypatch.setattr(es, "starttls_probe", fake_probe)
    monkeypatch.setattr(es.EmailSecurity, "_smtp_target_ip", lambda self, host: "192.0.2.1")
    recs = {("example.com", "MX"): ["10 mx1.example.com."], ("mx1.example.com", "A"): ["192.0.2.1"]}
    data, f, _ = _run(recs, profile="active", authorized=False)
    assert seen == [] and "authorised active" in data["starttls_note"]
    data, f, _ = _run(recs, profile="standard", authorized=True)
    assert seen == []
    data, f, _ = _run(recs, profile="active", authorized=True)
    assert seen == [("192.0.2.1", "mx1.example.com")]
    json.dumps(data)
    assert f["MX host does not offer STARTTLS"].severity == Severity.MEDIUM


def test_smtp_target_ip_respects_scope(monkeypatch):
    ctx = ScanContext(Target.parse("https://example.com/"), ScanConfig.for_profile("active", authorized=True))
    mod = es.EmailSecurity(ctx)
    monkeypatch.setattr(es.socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 25))])
    monkeypatch.setattr(ctx, "check_scope", lambda url: None)
    assert mod._smtp_target_ip("mx.example.com") is None            # private address from a public target
    monkeypatch.setattr(es.socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 25, 0, 0)),
                                         (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.25", 25))])
    # 2001:db8::/32 is documentation space (non-public) -> refused as a whole
    assert mod._smtp_target_ip("mx.example.com") is None
    monkeypatch.setattr(es.socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 25))])
    assert mod._smtp_target_ip("mx.example.com") == "8.8.8.8"
    ctx.close()


# --------------------------------------------------------------------------- hardening --
@pytest.mark.parametrize("make", [
    lambda n: "v=spf1 " + "a" * n,
    lambda n: "v=spf1 " + "include:" * n,
    lambda n: "v=spf1 " + "a:" + "/" * n,
    lambda n: "v=DMARC1; rua=" + "mailto:" * n,
    lambda n: '"' + "\\" * n,
    lambda n: "version: STSv1\n" + "mx:" * n,
])
def test_parsers_scale_linearly(make):
    def cost(n):
        s = make(n)
        t0 = time.perf_counter()
        txt_join(s)
        parse_spf(s)
        parse_dmarc(s)
        parse_tags(s)
        parse_sts_policy(s)
        return time.perf_counter() - t0
    small, big = cost(2000), cost(8000)
    assert big < max(0.05, small * 20), (small, big)
