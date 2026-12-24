"""Minimal, bounded SMTP STARTTLS probe (EHLO -> STARTTLS -> TLS handshake -> QUIT).

Only used by ``email_security`` when the scan is authorised for active checks. It sends no mail and no
MAIL FROM / RCPT TO: the exchange is the same one every sending MTA performs. Replies are read with a
line-length and line-count cap so a hostile server cannot exhaust memory, and every socket operation
has a timeout.
"""

from __future__ import annotations

import hashlib
import socket
import ssl
from typing import Any

MAX_LINE = 1024
MAX_LINES = 64
EHLO_NAME = "webcheck-pro.invalid"


class SMTPProbeError(Exception):
    pass


def _read_reply(f) -> tuple[int, list[str]]:
    lines: list[str] = []
    for _ in range(MAX_LINES):
        raw = f.readline(MAX_LINE + 1)
        if not raw:
            raise SMTPProbeError("connection closed")
        line = raw.decode("latin-1").rstrip("\r\n")
        if len(line) < 3 or not line[:3].isdigit():
            raise SMTPProbeError(f"malformed reply {line[:60]!r}")
        lines.append(line[4:][:200])
        if line[3:4] != "-":
            return int(line[:3]), lines
    raise SMTPProbeError("reply too long")


def _command(sock, f, cmd: str) -> tuple[int, list[str]]:
    sock.sendall(cmd.encode("ascii") + b"\r\n")
    return _read_reply(f)


def _tls_handshake(sock: socket.socket, host: str, verify: bool, cafile: str | None,
                   timeout: float) -> ssl.SSLSocket:
    """TLS 1.2+ only, also for the unverified retry: a server that offers nothing newer is recognised from
    the protocol-version failure (see is_legacy_only), so we never need to negotiate an obsolete version."""
    if verify:
        ctx = ssl.create_default_context(cafile=cafile)
    else:
        # observation only (no data is sent over it): accept any certificate so its details are reported
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # nosec B504
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    sock.settimeout(timeout)
    return ctx.wrap_socket(sock, server_hostname=host)


_LEGACY_MARKERS = ("UNSUPPORTED_PROTOCOL", "PROTOCOL_VERSION", "WRONG_VERSION_NUMBER", "NO_PROTOCOLS_AVAILABLE",
                   "VERSION_TOO_LOW", "TLSV1_ALERT_PROTOCOL_VERSION")


def is_legacy_only(exc: ssl.SSLError) -> bool:
    """True when a TLS 1.2+ handshake failed because the server only speaks an older protocol version."""
    text = f"{getattr(exc, 'reason', '') or ''} {exc}".upper()
    return any(m in text for m in _LEGACY_MARKERS)


def _session(ip: str, host: str, port: int, timeout: float, verify: bool, cafile: str | None) -> dict[str, Any]:
    res: dict[str, Any] = {"banner": "", "starttls": False}
    sock = socket.create_connection((ip, port), timeout=timeout)
    try:
        f = sock.makefile("rb")
        code, lines = _read_reply(f)
        res["banner"] = (lines[0] if lines else "")[:200]
        if code != 220:
            raise SMTPProbeError(f"server greeting {code}")
        code, lines = _command(sock, f, f"EHLO {EHLO_NAME}")
        if code != 250:
            raise SMTPProbeError(f"EHLO refused ({code})")
        res["starttls"] = any(ln.upper().split(" ", 1)[0] == "STARTTLS" for ln in lines[1:])
        if not res["starttls"]:
            _command(sock, f, "QUIT")
            return res
        code, _ = _command(sock, f, "STARTTLS")
        if code != 220:
            res["starttls_error"] = f"STARTTLS refused ({code})"
            return res
        tls = _tls_handshake(sock, host, verify, cafile, timeout)
        sock = tls
        res["tls_version"] = tls.version()
        res["cipher"] = (tls.cipher() or ("",))[0]
        der = tls.getpeercert(binary_form=True) or b""
        res["cert_der"] = der
        res["cert_sha256"] = hashlib.sha256(der).hexdigest() if der else ""
        try:
            tls.sendall(b"QUIT\r\n")
        except OSError:
            pass
        return res
    finally:
        try:
            sock.close()
        except OSError:
            pass


def starttls_probe(ip: str, host: str, port: int = 25, timeout: float = 8.0,
                   cafile: str | None = None) -> dict[str, Any]:
    """Probe one MX. Returns {connected, banner, starttls, tls_version, cipher, cert_verified,
    verify_error, cert_der, cert_sha256, error}. A failed certificate check is retried once without
    verification so the TLS version is still reported."""
    out: dict[str, Any] = {"host": host, "ip": ip, "port": port, "connected": False, "starttls": None,
                           "tls_version": None, "cipher": None, "cert_verified": None, "verify_error": None,
                           "cert_der": b"", "cert_sha256": "", "error": None}
    try:
        res = _session(ip, host, port, timeout, True, cafile)
        out.update(res, connected=True)
        if res.get("tls_version"):
            out["cert_verified"] = True
        return out
    except ssl.SSLCertVerificationError as e:
        out.update(connected=True, starttls=True, cert_verified=False,
                   verify_error=str(e.verify_message or e)[:200])
    except ssl.SSLError as e:
        out.update(connected=True, starttls=True, error=f"TLS handshake failed: {e.reason or e}"[:200])
        if is_legacy_only(e):
            # no TLS 1.2+ on offer: report it without negotiating the obsolete version
            out.update(tls_version="TLS < 1.2", legacy_tls_only=True)
            return out
    except (OSError, SMTPProbeError, UnicodeError) as e:
        out["error"] = f"{type(e).__name__}: {e}"[:200]
        return out
    try:
        res = _session(ip, host, port, timeout, False, None)
        out.update({k: v for k, v in res.items() if k in ("banner", "starttls", "tls_version", "cipher",
                                                          "cert_der", "cert_sha256")})
        if out["tls_version"]:
            out["error"] = None
    except (OSError, ssl.SSLError, SMTPProbeError, UnicodeError) as e:
        out["error"] = out["error"] or f"{type(e).__name__}: {e}"[:200]
    return out
