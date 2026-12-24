"""03-tls: ssl_certificate hostname matching, expiry windows, chain checks, trust-store fallback."""

from __future__ import annotations

import datetime as dt
import importlib.util
import ssl
import sys
from pathlib import Path

import pytest

from webcheck_pro.core.context import ScanConfig
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import Severity
from webcheck_pro.modules import _util
from webcheck_pro.modules.recon import ssl_certificate as sc

_spec = importlib.util.spec_from_file_location("tls_fixtures", Path(__file__).parent / "tls" / "tls_fixtures.py")
fx = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("tls_fixtures", fx)
_spec.loader.exec_module(fx)
UTC = dt.UTC
HAS_SERVED_CHAIN = hasattr(ssl.SSLSocket, "get_unverified_chain")


@pytest.mark.parametrize("pattern,host,ok", [
    ("example.com", "EXAMPLE.com.", True),
    ("*.example.com", "www.example.com", True),
    ("*.example.com", "example.com", False),            # wildcard never covers the parent
    ("*.example.com", "a.b.example.com", False),        # exactly one label
    ("w*.example.com", "www.example.com", False),       # partial wildcards not honoured
    ("www.*.com", "www.example.com", False),
    ("*.com", "example.com", False),
    ("bücher.example", "xn--bcher-kva.example", True),  # IDN U-label vs A-label
    ("*.xn--bcher-kva.example", "shop.bücher.example", True),
    ("", "example.com", False),
])
def test_name_matches(pattern, host, ok):
    assert sc.name_matches(pattern, host) is ok


def test_hostname_coverage_ip_and_cn_only():
    assert sc.hostname_coverage("127.0.0.1", ["localhost"], ["127.0.0.1"])["matched_by"] == "127.0.0.1"
    assert sc.hostname_coverage("::1", [], ["0:0:0:0:0:0:0:1"])["matches"]
    cov = sc.hostname_coverage("www.example.com", ["example.org"], [], "www.example.com")
    assert not cov["matches"] and cov["cn_only"]


def _info(lifetime_days, remaining_days, **kw):
    now = dt.datetime.now(UTC)
    base = {"not_before": (now - dt.timedelta(days=lifetime_days - remaining_days)).isoformat(),
            "not_after": (now + dt.timedelta(days=remaining_days)).isoformat(), "expired": False,
            "key_type": "EC (secp256r1)", "key_size": 256, "signature_hash": "sha256", "self_signed": False}
    base.update(kw)
    return base


@pytest.mark.parametrize("lifetime,remaining,expected", [
    (6, 3, None),                 # Let's Encrypt short-lived certificate mid-life: no false positive
    (6, 1.5, Severity.LOW),
    (6, 0.5, Severity.MEDIUM),
    (90, 45, None),
    (90, 20, Severity.LOW),
    (90, 5, Severity.MEDIUM),
    (398, 25, Severity.LOW),
    (398, 10, Severity.MEDIUM),
    (398, 100, None),
])
def test_expiry_scales_with_lifetime(lifetime, remaining, expected):
    out = [(t, s) for t, s, *_ in sc.assess_cert(_info(lifetime, remaining), None) if "expires" in t]
    assert (out[0][1] if out else None) == expected, out


def test_key_strength_rules():
    t = {x[0]: x[1] for x in sc.assess_cert(_info(90, 60, key_type="EC (secp192r1)", key_size=192), None)}
    assert t["Weak elliptic-curve key"] == Severity.MEDIUM
    t = {x[0]: x[1] for x in sc.assess_cert(_info(90, 60, key_type="DSA", key_size=2048), None)}
    assert t["Obsolete DSA certificate key"] == Severity.MEDIUM
    assert not sc.assess_cert(_info(90, 60), None)


def test_hostname_mismatch_lists_sans_and_incomplete_chain_wording():
    t = sc.assess_cert(_info(90, 60, sans=["a.example", "*.b.example"], subject="CN=a.example"),
                       "hostname mismatch", host="c.example")
    assert t[0][1] == Severity.HIGH and "a.example, *.b.example" in t[0][2]
    t = sc.assess_cert(_info(90, 60), "untrusted (unable to get local issuer)", incomplete_chain=True)
    assert t[0][0].startswith("Incomplete TLS certificate chain") and t[0][1] == Severity.MEDIUM


def test_chain_order():
    leaf = {"subject": "CN=leaf", "issuer": "CN=int", "self_signed": False}
    inter = {"subject": "CN=int", "issuer": "CN=root", "self_signed": False}
    root = {"subject": "CN=root", "issuer": "CN=root", "self_signed": True}
    assert sc.chain_order([leaf, inter, root])["ordered"]
    assert sc.chain_order([leaf, inter])["ordered"]
    bad = sc.chain_order([leaf, root, inter])
    assert not bad["ordered"] and bad["issues"]
    assert not sc.chain_order([leaf, inter, inter])["ordered"]
    assert sc.chain_order([])["checked"] is False


def test_expiry_thresholds_defaults():
    assert sc.expiry_thresholds(None) == (30.0, 14.0)
    assert sc.expiry_thresholds(398) == (30.0, 14.0)
    assert sc.expiry_thresholds(6) == (2.0, 1.0)


# ------------------------------------------------------------------------------ live local servers --
@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("certpki")
    root, root_key = fx.make_ca("WCP Test Root")
    inter, inter_key = fx.make_ca("WCP Test Intermediate", root, root_key, path_len=0)
    leaf, leaf_key = fx.make_leaf(inter, inter_key, must_staple=True)
    bundle = tmp / "roots.pem"
    bundle.write_bytes(fx.pem(root))
    full = fx.write_chain(tmp, "full", [leaf, inter], leaf_key)
    only = fx.write_chain(tmp, "leafonly", [leaf], leaf_key)
    return {"bundle": str(bundle), "full": full, "leafonly": only}


def _scan(url):
    rep = Scanner(url, ScanConfig.for_profile("standard", verify_tls=False, timeout=5),
                  modules=["ssl_certificate"]).run()
    return rep.results[0]


def test_trust_falls_back_to_mozilla_bundle(pki, monkeypatch):
    """The OS store does not know the root; the (here: patched) certifi bundle does -> trusted, no finding."""
    monkeypatch.setattr(sc, "_certifi_bundle", lambda: pki["bundle"])
    srv = fx.TLSServer(*pki["full"])
    try:
        r = _scan(srv.url)
        assert r.ok, r.error
        assert r.data["trusted"] is True and r.data["trust_store"].startswith("certifi")
        assert "local system store" in r.data["trust_note"]
        assert r.data["must_staple"] is True and r.data["hostname_coverage"]["matched_by"] == "127.0.0.1"
        assert not [f for f in r.findings if f.severity >= Severity.MEDIUM]
        if HAS_SERVED_CHAIN:
            assert len(r.data["served_chain"]) == 2 and r.data["chain_order"]["ordered"]
    finally:
        srv.close()


def test_untrusted_without_fallback(pki, monkeypatch):
    monkeypatch.setattr(sc, "_certifi_bundle", lambda: None)
    srv = fx.TLSServer(*pki["full"])
    try:
        r = _scan(srv.url)
        assert r.data["trusted"] is False
        assert any(f.severity == Severity.HIGH and "not trusted" in f.title for f in r.findings)
    finally:
        srv.close()


@pytest.mark.skipif(not HAS_SERVED_CHAIN, reason="served chain needs Python 3.13+")
def test_leaf_only_server_reported_as_incomplete_chain(pki, monkeypatch):
    monkeypatch.setattr(sc, "_certifi_bundle", lambda: pki["bundle"])
    srv = fx.TLSServer(*pki["leafonly"])
    try:
        r = _scan(srv.url)
        assert r.data["incomplete_chain"] is True
        t = {f.title: f.severity for f in r.findings}
        assert t["Incomplete TLS certificate chain (intermediate missing)"] == Severity.MEDIUM
        assert not any(k.startswith("TLS certificate not trusted") for k in t)
    finally:
        srv.close()


def test_parse_x509_still_compatible(pki):
    der = Path(pki["full"][0]).read_bytes()
    from cryptography import x509
    info = _util.parse_x509(x509.load_pem_x509_certificate(der).public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER))
    assert info["key_type"].startswith("EC") and not info["self_signed"]
