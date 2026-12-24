"""Raw TLS ClientHello probe (SSLv3 .. TLS 1.2) for *detection only*.

Why this exists: Python's ``ssl`` module is bound to the local OpenSSL build. OpenSSL 3.x no longer
implements SSLv3, RC4, single DES, 3DES (default provider), or EXPORT suites, and several Linux
distributions refuse TLS 1.0/1.1 through crypto policies. A scanner that only uses ``ssl`` therefore
reports those as "not testable" — a silent false negative for exactly the weaknesses that matter.
testssl.sh ("sockets" mode) and sslyze solve this by writing the ClientHello themselves; this module
does the same, in the smallest possible form:

* it sends ONE ClientHello offering a chosen protocol version and a chosen list of cipher-suite codes,
* reads the server's first answer (ServerHello or alert),
* and closes the connection. The handshake is never completed, no key exchange happens, and no
  application data is ever sent, so offering deprecated versions or broken suites here cannot weaken
  any real connection. Nothing in this file is used for anything other than this probe.

A result is only ever reported as "accepted" when the server answers with a well-formed ServerHello
that selects exactly the requested version and one of the offered suites; anything else (alerts,
resets, garbage, a different version) counts as "not accepted", so the probe cannot create false
positives.

Cipher-suite codes come from the IANA "TLS Cipher Suites" registry (RFC 5246 appendix A.5, RFC 4492,
RFC 5288, RFC 5289, RFC 7905, RFC 6655, RFC 2712/4346 for the EXPORT suites). They are facts from a
public registry; the table was cross-checked against an independent implementation during review.
"""

from __future__ import annotations

import os
import socket
import struct
from collections.abc import Iterable

SSL3, TLS10, TLS11, TLS12 = 0x0300, 0x0301, 0x0302, 0x0303
VERSION_NAMES = {SSL3: "SSLv3", TLS10: "TLSv1.0", TLS11: "TLSv1.1", TLS12: "TLSv1.2", 0x0304: "TLSv1.3"}

# --------------------------------------------------------------------------------------------------
# IANA cipher-suite registry subset: code -> name. Grouped by the class the scanner reports.
# --------------------------------------------------------------------------------------------------
NULL_SUITES = {
    0x0001: "TLS_RSA_WITH_NULL_MD5", 0x0002: "TLS_RSA_WITH_NULL_SHA", 0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0xC001: "TLS_ECDH_ECDSA_WITH_NULL_SHA", 0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
    0xC00B: "TLS_ECDH_RSA_WITH_NULL_SHA", 0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
    0xC015: "TLS_ECDH_anon_WITH_NULL_SHA",
}
EXPORT_SUITES = {
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", 0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", 0x000B: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x000E: "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA", 0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", 0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
    0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
}
ANON_SUITES = {
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5", 0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", 0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA", 0x006C: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
    0x006D: "TLS_DH_anon_WITH_AES_256_CBC_SHA256", 0x00A6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
    0x00A7: "TLS_DH_anon_WITH_AES_256_GCM_SHA384", 0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
    0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", 0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
    0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
}
RC4_SUITES = {
    0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0xC002: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", 0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC00C: "TLS_ECDH_RSA_WITH_RC4_128_SHA", 0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
}
DES_SUITES = {   # single DES (56-bit)
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA", 0x000C: "TLS_DH_DSS_WITH_DES_CBC_SHA",
    0x000F: "TLS_DH_RSA_WITH_DES_CBC_SHA", 0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
}
TDES_SUITES = {  # 3DES: 64-bit block, SWEET32 (CVE-2016-2183)
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x000D: "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
    0x0010: "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA", 0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", 0xC003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", 0xC00D: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
}
# forward-secret (ephemeral ECDHE/DHE, authenticated), AEAD
FS_AEAD_ECDHE = {
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", 0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
}
FS_AEAD_DHE = {
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x00A2: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", 0x00A3: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM", 0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
}
FS_CBC_ECDHE = {
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
}
FS_CBC_DHE = {
    0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", 0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x0040: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", 0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006A: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", 0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x0045: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", 0x0088: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
}
# static RSA key exchange: no forward secrecy (strong bulk ciphers only; RC4/DES/3DES are listed above)
KRSA_SUITES = {
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", 0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
    0x0096: "TLS_RSA_WITH_SEED_CBC_SHA", 0x0007: "TLS_RSA_WITH_IDEA_CBC_SHA",
    0xC09C: "TLS_RSA_WITH_AES_128_CCM", 0xC09D: "TLS_RSA_WITH_AES_256_CCM",
}

SUITE_NAMES: dict[int, str] = {}
for _table in (NULL_SUITES, EXPORT_SUITES, ANON_SUITES, RC4_SUITES, DES_SUITES, TDES_SUITES, FS_AEAD_ECDHE,
               FS_AEAD_DHE, FS_CBC_ECDHE, FS_CBC_DHE, KRSA_SUITES):
    SUITE_NAMES.update(_table)

# Classes used for reporting. Severity mapping lives in tls_config.
WEAK_CLASSES: dict[str, dict[int, str]] = {
    "NULL": NULL_SUITES,
    "EXPORT": EXPORT_SUITES,
    "anonymous (aNULL)": ANON_SUITES,
    "RC4": {**RC4_SUITES, 0x0018: ANON_SUITES[0x0018], 0xC016: ANON_SUITES[0xC016], 0x0003: EXPORT_SUITES[0x0003],
            0x0017: EXPORT_SUITES[0x0017]},
    "DES (56-bit)": DES_SUITES,
    "3DES (SWEET32)": TDES_SUITES,
}
FS_SUITES = {**FS_AEAD_ECDHE, **FS_AEAD_DHE, **FS_CBC_ECDHE, **FS_CBC_DHE}
CBC_SUITES = {**FS_CBC_ECDHE, **FS_CBC_DHE, **{k: v for k, v in KRSA_SUITES.items() if "CBC" in v}}
DHE_SUITES = {**FS_AEAD_DHE, **FS_CBC_DHE}
# Everything (minus nothing): used when probing whether a protocol version is enabled at all.
ALL_SUITES = dict(SUITE_NAMES)

_SCSV_RENEGOTIATION = 0x00FF
_GROUPS = (0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101)        # x25519, P-256/384/521, ffdhe2048/3072
_SIG_ALGS = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201)
_MAX_READ = 16_384 + 5


class ProbeResult(dict):
    """{accepted: bool, version: str|None, cipher: str|None, code: int|None, alert: int|None, error: str|None}"""


def _ext(etype: int, body: bytes) -> bytes:
    return struct.pack("!HH", etype, len(body)) + body


def build_client_hello(version: int, suites: Iterable[int], server_name: str | None = None) -> bytes:
    """Serialize one ClientHello record. SSLv3 hellos carry no extensions (SSLv3 predates them)."""
    codes = [c for c in dict.fromkeys(suites) if 0 <= c <= 0xFFFF and c != _SCSV_RENEGOTIATION]
    if not codes:
        raise ValueError("no cipher suites to offer")
    codes.append(_SCSV_RENEGOTIATION)        # RFC 5746: lets strict servers accept a hello without the extension
    body = struct.pack("!H", version) + os.urandom(32) + b"\x00"          # version, random, empty session id
    body += struct.pack("!H", 2 * len(codes)) + b"".join(struct.pack("!H", c) for c in codes)
    body += b"\x01\x00"                                                    # compression: null only
    if version >= TLS10:
        exts = b""
        if server_name:
            name = server_name.encode("ascii", "ignore")[:253]
            entry = b"\x00" + struct.pack("!H", len(name)) + name
            exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
        groups = b"".join(struct.pack("!H", g) for g in _GROUPS)
        exts += _ext(0x000A, struct.pack("!H", len(groups)) + groups)       # supported_groups
        exts += _ext(0x000B, b"\x01\x00")                                    # ec_point_formats: uncompressed
        if version >= TLS12:
            sigs = b"".join(struct.pack("!H", s) for s in _SIG_ALGS)
            exts += _ext(0x000D, struct.pack("!H", len(sigs)) + sigs)       # signature_algorithms
        exts += _ext(0x0017, b"")                                            # extended_master_secret
        # RFC 7685 padding: some middleboxes (notably older F5 BIG-IP) hang on hellos of 256-511 bytes
        hello_len = 4 + len(body) + 2 + len(exts)
        if 256 <= hello_len < 512:
            exts += _ext(0x0015, b"\x00" * max(0, 512 - hello_len - 4))
        body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    record_version = SSL3 if version == SSL3 else TLS10
    return b"\x16" + struct.pack("!HH", record_version, len(hs)) + hs


def parse_server_reply(data: bytes) -> ProbeResult:
    """Interpret the first bytes the server sent back. Never raises on hostile input."""
    res = ProbeResult(accepted=False, version=None, cipher=None, code=None, alert=None, error=None)
    if len(data) < 5:
        res["error"] = "no answer" if not data else "short answer"
        return res
    ctype, _rver, rlen = struct.unpack("!BHH", data[:5])
    payload = data[5:5 + rlen]
    if ctype == 21:                                                       # alert
        if len(payload) >= 2:
            res["alert"] = payload[1]
        res["error"] = f"alert {res['alert']}" if res["alert"] is not None else "alert"
        return res
    if ctype != 22:
        res["error"] = f"unexpected record type {ctype}"
        return res
    if len(payload) < 4 or payload[0] != 2:                                # handshake: ServerHello
        res["error"] = "no ServerHello"
        return res
    hlen = int.from_bytes(payload[1:4], "big")
    sh = payload[4:4 + hlen]
    if len(sh) < 2 + 32 + 1:
        res["error"] = "truncated ServerHello"
        return res
    version = struct.unpack("!H", sh[:2])[0]
    sid_len = sh[34]
    off = 35 + sid_len
    if len(sh) < off + 3:
        res["error"] = "truncated ServerHello"
        return res
    code = struct.unpack("!H", sh[off:off + 2])[0]
    res.update(version=VERSION_NAMES.get(version, hex(version)), code=code,
               cipher=SUITE_NAMES.get(code, f"0x{code:04X}"))
    res["_version_code"] = version
    return res


def _recv_first_record(sock: socket.socket) -> bytes:
    buf = b""
    while len(buf) < 5:
        chunk = sock.recv(_MAX_READ - len(buf))
        if not chunk:
            return buf
        buf += chunk
    need = 5 + struct.unpack("!H", buf[3:5])[0]
    while len(buf) < min(need, _MAX_READ):
        chunk = sock.recv(_MAX_READ - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def probe(ip: str, port: int, server_name: str | None, version: int, suites: Iterable[int],
          timeout: float = 6.0) -> ProbeResult:
    """Offer ``suites`` at ``version``; ``accepted`` is True only if the server selects that version and one of
    the offered suites. Network failures are returned as ``error`` (never raised)."""
    offered = set(suites)
    hello = build_client_hello(version, offered, server_name)
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            data = _recv_first_record(sock)
    except TimeoutError:
        return ProbeResult(accepted=False, version=None, cipher=None, code=None, alert=None, error="timeout")
    except OSError as e:
        return ProbeResult(accepted=False, version=None, cipher=None, code=None, alert=None,
                           error=f"{type(e).__name__}")
    res = parse_server_reply(data)
    vcode = res.pop("_version_code", None)
    if res["code"] is not None:
        if vcode != version:
            res["error"] = f"server answered with {res['version']}"
        elif res["code"] not in offered:
            res["error"] = f"server selected a suite that was not offered ({res['cipher']})"
        else:
            res["accepted"] = True
    return res
