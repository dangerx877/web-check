"""STARTTLS probe: never negotiates TLS < 1.2, yet still reports a mail server that offers nothing newer."""

from __future__ import annotations

import socket
import ssl

from webcheck_pro.modules.security import _smtp_probe as sp


def _err(reason: str) -> ssl.SSLError:
    e = ssl.SSLError(1, f"[SSL: {reason}] {reason.lower()}")
    e.reason = reason
    return e


def test_is_legacy_only_recognises_protocol_version_failures():
    for reason in ("UNSUPPORTED_PROTOCOL", "TLSV1_ALERT_PROTOCOL_VERSION", "WRONG_VERSION_NUMBER",
                   "NO_PROTOCOLS_AVAILABLE"):
        assert sp.is_legacy_only(_err(reason)), reason
    for reason in ("SSLV3_ALERT_HANDSHAKE_FAILURE", "CERTIFICATE_VERIFY_FAILED", "UNEXPECTED_EOF_WHILE_READING"):
        assert not sp.is_legacy_only(_err(reason)), reason


def test_legacy_only_server_is_reported_without_a_downgraded_retry(monkeypatch):
    calls = []

    def fake_session(ip, host, port, timeout, verify, cafile):
        calls.append(verify)
        raise _err("UNSUPPORTED_PROTOCOL")
    monkeypatch.setattr(sp, "_session", fake_session)
    r = sp.starttls_probe("192.0.2.1", "mx.example", 25, timeout=1)
    assert r["legacy_tls_only"] is True and r["tls_version"] == "TLS < 1.2" and r["starttls"] is True
    assert calls == [True]                      # no second, weaker attempt


def test_every_probe_context_requires_tls12(monkeypatch):
    made = []
    real = ssl.SSLContext.wrap_socket

    def spy(self, sock, *a, **kw):
        made.append(self.minimum_version)
        raise ssl.SSLError("stop")
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", spy)
    for verify in (True, False):
        with socket.socket() as s:            # never connected: the spy stops before any I/O
            try:
                sp._tls_handshake(s, "mx.example", verify, None, 1)
            except ssl.SSLError:
                pass
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", real)
    assert len(made) == 2 and all(v >= ssl.TLSVersion.TLSv1_2 for v in made)
