"""03-tls: raw ClientHello probe and the tls_config module against local TLS servers."""

from __future__ import annotations

import importlib.util
import socket
import ssl
import struct
import sys
from pathlib import Path

import pytest

from webcheck_pro.core.context import ScanConfig
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import Severity
from webcheck_pro.modules.security import _tls_hello as hello
from webcheck_pro.modules.security import tls_config

_spec = importlib.util.spec_from_file_location("tls_fixtures", Path(__file__).parent / "tls" / "tls_fixtures.py")
fx = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("tls_fixtures", fx)
_spec.loader.exec_module(fx)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("tlspki")
    root, root_key = fx.make_ca("Test Root")
    leaf, leaf_key = fx.make_leaf(root, root_key, rsa_bits=2048)
    cert, key = fx.write_chain(tmp, "leaf", [leaf], leaf_key)
    return {"cert": cert, "key": key, "root": root}


def run_tls_config(url):
    rep = Scanner(url, ScanConfig.for_profile("standard", timeout=5), modules=["tls_config"]).run()
    return rep.results[0]


def titles(r):
    return {f.title: f.severity for f in r.findings}


# ------------------------------------------------------------------------------- ClientHello wire --
def test_client_hello_structure_and_sni():
    rec = hello.build_client_hello(hello.TLS12, [0xC02F, 0x002F], "example.test")
    assert rec[0] == 0x16 and struct.unpack("!H", rec[1:3])[0] == hello.TLS10
    assert struct.unpack("!H", rec[3:5])[0] == len(rec) - 5
    hs = rec[5:]
    assert hs[0] == 1 and int.from_bytes(hs[1:4], "big") == len(hs) - 4
    assert struct.unpack("!H", hs[4:6])[0] == hello.TLS12
    assert b"example.test" in rec
    suites_len = struct.unpack("!H", hs[4 + 2 + 32 + 1:4 + 2 + 32 + 3])[0]
    suites = hs[4 + 2 + 32 + 3:4 + 2 + 32 + 3 + suites_len]
    codes = [struct.unpack("!H", suites[i:i + 2])[0] for i in range(0, len(suites), 2)]
    assert codes == [0xC02F, 0x002F, 0x00FF]          # + renegotiation SCSV
    # RFC 7685 padding: hello bodies in the 256..511 byte range are padded to 512
    assert not 256 <= len(hs) < 512


def test_sslv3_hello_has_no_extensions_and_no_sni():
    rec = hello.build_client_hello(hello.SSL3, [0x000A], "example.test")
    assert struct.unpack("!H", rec[1:3])[0] == hello.SSL3 and b"example.test" not in rec
    assert rec.endswith(b"\x01\x00")                  # ends with the compression methods


def test_client_hello_rejects_empty_suite_list():
    with pytest.raises(ValueError):
        hello.build_client_hello(hello.TLS12, [], None)


def test_parse_server_reply_hostile_inputs_never_raise():
    for data in (b"", b"\x16", b"\x15\x03\x03\x00\x02\x02\x28", b"\x17\x03\x03\x00\x00",
                 b"\x16\x03\x03\x00\x04\x02\x00\x00\x50", b"\x16\x03\x03\xff\xff" + b"\x02\x00\x00\x30",
                 fx.server_hello(hello.TLS12, 0xC02F)[:-3]):
        r = hello.parse_server_reply(data)
        assert r["accepted"] is False
    rng = __import__("random").Random(3)
    for _ in range(500):
        hello.parse_server_reply(bytes(rng.randrange(256) for _ in range(rng.randrange(80))))
    assert hello.parse_server_reply(b"\x15\x03\x03\x00\x02\x02\x28")["alert"] == 40
    r = hello.parse_server_reply(fx.server_hello(hello.TLS12, 0xC02F))
    assert r["code"] == 0xC02F and r["cipher"] == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"


def test_suite_tables_are_consistent():
    assert len(hello.SUITE_NAMES) >= 90
    for label, table in hello.WEAK_CLASSES.items():
        assert table and set(table) <= set(hello.SUITE_NAMES), label
    assert not set(hello.FS_SUITES) & set(hello.KRSA_SUITES)
    assert all("CBC" in n for n in hello.CBC_SUITES.values())
    assert all("_DHE_" in n for n in hello.DHE_SUITES.values())
    assert all("RC4" in n for n in hello.WEAK_CLASSES["RC4"].values())
    assert all("3DES" in n for n in hello.WEAK_CLASSES["3DES (SWEET32)"].values())


def test_probe_never_reports_a_suite_that_was_not_offered():
    srv = fx.RawServer(fx.server_hello(hello.TLS12, 0x0005))   # answers RC4-SHA whatever we offer
    try:
        r = hello.probe("127.0.0.1", srv.port, None, hello.TLS12, hello.NULL_SUITES, 2)
        assert r["accepted"] is False and "not offered" in r["error"]
        r = hello.probe("127.0.0.1", srv.port, None, hello.TLS12, hello.RC4_SUITES, 2)
        assert r["accepted"] is True
    finally:
        srv.close()


def test_probe_lower_version_answer_is_not_support():
    srv = fx.RawServer(fx.server_hello(hello.TLS10, 0x002F, 0x0301))
    try:
        r = hello.probe("127.0.0.1", srv.port, None, hello.TLS11, hello.ALL_SUITES, 2)
        assert r["accepted"] is False and "TLSv1.0" in r["error"]
    finally:
        srv.close()


def test_probe_closed_port_and_garbage():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert hello.probe("127.0.0.1", port, None, hello.TLS12, hello.ALL_SUITES, 1)["accepted"] is False
    srv = fx.RawServer(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    try:
        r = hello.probe("127.0.0.1", srv.port, None, hello.TLS12, hello.ALL_SUITES, 2)
        assert r["accepted"] is False and r["error"]
    finally:
        srv.close()


# ------------------------------------------------------------------------------------ module runs --
def test_modern_server_tls13_only(pki):
    srv = fx.TLSServer(pki["cert"], pki["key"], min_version=ssl.TLSVersion.TLSv1_3)
    try:
        r = run_tls_config(srv.url)
        assert r.error is None, r.error
        p = r.data["protocols"]
        assert [k for k, v in p.items() if v.get("supported")] == ["TLSv1.3"]
        assert all(v.get("accepted") is False for v in r.data["weak_ciphers"].values())
        assert r.data["forward_secrecy"]["forward_secrecy"] is True
        assert r.data["profile"]["level"] == "modern"
        assert not r.findings
    finally:
        srv.close()


def test_intermediate_server(pki):
    srv = fx.TLSServer(pki["cert"], pki["key"], min_version=ssl.TLSVersion.TLSv1_2,
                       ciphers="ECDHE+AESGCM:ECDHE+CHACHA20")
    try:
        r = run_tls_config(srv.url)
        assert r.error is None, r.error
        assert r.data["profile"]["level"] == "intermediate", r.data["profile"]
        assert r.data["tls12_suites"] == {"static_rsa": False, "cbc": False, "dhe": False}
        assert r.data["http2"] is False and r.data["certificate_verified"] is False
        assert not r.findings
    finally:
        srv.close()


def test_legacy_server_detected_regardless_of_local_openssl(pki):
    srv = fx.TLSServer(pki["cert"], pki["key"], min_version=ssl.TLSVersion.TLSv1,
                       ciphers="ALL:eNULL:@SECLEVEL=0")
    try:
        r = run_tls_config(srv.url)
        assert r.error is None, r.error
        p = r.data["protocols"]
        assert p["TLSv1.0"]["supported"] is True and p["TLSv1.1"]["supported"] is True
        assert p["SSLv3"]["supported"] is False
        w = r.data["weak_ciphers"]
        assert w["NULL"]["accepted"] is True and w["anonymous (aNULL)"]["accepted"] is True
        assert w["RC4"]["accepted"] is False          # OpenSSL 3 servers have no RC4
        t = titles(r)
        assert t["Deprecated TLS protocol enabled: TLSv1.0, TLSv1.1"] == Severity.MEDIUM
        insecure = [k for k in t if k.startswith("Insecure cipher suites accepted")]
        assert insecure and t[insecure[0]] == Severity.HIGH and "NULL" in insecure[0]
        assert r.data["profile"]["level"] == "outside"
        assert any("static RSA" in x for x in r.data["profile"]["reasons"])
    finally:
        srv.close()


def test_static_rsa_only_server_has_no_forward_secrecy(pki):
    srv = fx.TLSServer(pki["cert"], pki["key"], min_version=ssl.TLSVersion.TLSv1_2,
                       max_version=ssl.TLSVersion.TLSv1_2, ciphers="AES128-GCM-SHA256")
    try:
        r = run_tls_config(srv.url)
        assert r.error is None, r.error
        fs = r.data["forward_secrecy"]
        assert fs["forward_secrecy"] is False and fs["static_rsa_accepted"] is True
        t = titles(r)
        assert t["No forward secrecy"] == Severity.LOW
        assert t["TLS 1.3 not supported"] == Severity.INFO
        assert not any(k.startswith("TLS 1.2 cipher suites outside") for k in t)   # covered by the LOW finding
    finally:
        srv.close()


def test_cbc_and_static_rsa_reported_as_info_only(pki):
    srv = fx.TLSServer(pki["cert"], pki["key"], min_version=ssl.TLSVersion.TLSv1_2,
                       ciphers="ECDHE+AESGCM:AES128-SHA")
    try:
        r = run_tls_config(srv.url)
        t = titles(r)
        assert t.get("TLS 1.2 cipher suites outside the TLSRef/Mozilla intermediate profile") == Severity.INFO
        assert r.data["forward_secrecy"]["forward_secrecy"] is True
        assert "No forward secrecy" not in t
    finally:
        srv.close()


def _ipv6_available() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        s = socket.socket(socket.AF_INET6)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_available(), reason="no IPv6 loopback")
def test_ipv6_literal_target(pki):
    srv = fx.TLSServer(pki["cert"], pki["key"], host="::1")
    try:
        r = run_tls_config(srv.url)
        assert r.error is None, r.error
        assert r.data["ip"] == "::1" and r.data["protocols"]["TLSv1.3"]["supported"] is True
    finally:
        srv.close()


def test_pick_address_skips_unreachable(monkeypatch):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.2", port)),
             (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
    monkeypatch.setattr(tls_config.socket, "getaddrinfo", lambda *a, **k: infos)
    real = tls_config.socket.create_connection

    def fake(addr, timeout=None):
        if addr[0] == "127.0.0.2":
            raise ConnectionRefusedError
        return real(addr, timeout=timeout)
    monkeypatch.setattr(tls_config.socket, "create_connection", fake)
    try:
        ip, addrs = tls_config.pick_address("dual.example.test", port, 1)
        assert ip == "127.0.0.1" and addrs == ["127.0.0.2", "127.0.0.1"]
    finally:
        s.close()


def test_stdlib_contexts_never_offer_legacy_versions():
    with pytest.raises(ValueError):
        tls_config.make_ctx("TLSv1")
    assert tls_config.make_ctx().minimum_version >= ssl.TLSVersion.TLSv1_2


def test_forward_secrecy_names():
    assert tls_config.has_forward_secrecy("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2")
    assert tls_config.has_forward_secrecy("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLSv1.2")
    assert not tls_config.has_forward_secrecy("AES128-GCM-SHA256", "TLSv1.2")
    assert not tls_config.has_forward_secrecy("ADH-AES128-SHA", "TLSv1.2")
    assert not tls_config.has_forward_secrecy("TLS_DH_anon_WITH_AES_128_CBC_SHA", "TLSv1.2")
    assert tls_config.has_forward_secrecy("TLS_AES_128_GCM_SHA256", "TLSv1.3")


def test_profile_inconclusive_is_not_a_failure():
    prot = {"SSLv3": {"supported": False}, "TLSv1.0": {"supported": False}, "TLSv1.1": {"supported": False},
            "TLSv1.2": {"supported": True}, "TLSv1.3": {"supported": True}}
    p = tls_config.tlsref_profile(prot, {"RC4": {"accepted": False}}, {"static_rsa": None, "cbc": False, "dhe": False})
    assert p["level"] == "intermediate" and p["inconclusive"] == ["static_rsa"]


