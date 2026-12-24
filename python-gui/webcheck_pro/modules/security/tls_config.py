"""TLS configuration: protocol versions, weak cipher classes, forward secrecy, TLSRef/Mozilla profile, ALPN.

Scope of the deliberately insecure parts
----------------------------------------
To *detect* SSLv3 / TLS 1.0 / TLS 1.1 and broken cipher suites, this module has to offer them. It does so
only through ``_tls_hello.probe`` — a raw ClientHello that is answered by a ServerHello or an alert and then
closed, so no handshake is ever completed and no data is exchanged over a deprecated protocol. The stdlib
``ssl`` contexts below are only used for TLS 1.2 / TLS 1.3 handshakes (version support, ALPN, certificate
summary), never for anything weaker. Nothing here is reused for other connections.

Method (as in testssl.sh "sockets" mode and sslyze): one probe per protocol version and per cipher class;
a class counts as accepted only when the server selects a suite of that class.
Severity per class follows testssl.sh's grouping: NULL / EXPORT / anonymous are the worst (no
confidentiality or no authentication), RC4 and single DES are broken, 3DES (SWEET32) is legacy.

Profile check: TLSRef "Server Side TLS" guidelines 6.0 (the continuation of Mozilla's guidelines),
https://data.tlsref.org/guidelines/6.0.json — modern = TLS 1.3 only; intermediate = TLS 1.2 + 1.3 with
ECDHE + AEAD suites only. The rules are re-implemented here (no data file is copied).
"""

from __future__ import annotations

import socket
import ssl
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules.security import _tls_hello as hello

REFS = ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        "https://docs.tlsref.org/server-side-tls.html", "https://cwe.mitre.org/data/definitions/326.html"]

# label -> raw ClientHello version code (legacy versions are only ever probed with the raw hello)
LEGACY_PROTOCOLS = [("SSLv3", hello.SSL3), ("TLSv1.0", hello.TLS10), ("TLSv1.1", hello.TLS11)]
PROTOCOL_LABELS = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
_RAW_VERSION = {"SSLv3": hello.SSL3, "TLSv1.0": hello.TLS10, "TLSv1.1": hello.TLS11, "TLSv1.2": hello.TLS12}

WEAK_SEVERITY = {
    "NULL": Severity.HIGH, "EXPORT": Severity.HIGH, "anonymous (aNULL)": Severity.HIGH,
    "RC4": Severity.MEDIUM, "DES (56-bit)": Severity.MEDIUM, "3DES (SWEET32)": Severity.LOW,
}
_WEAK_TEXT = {
    Severity.HIGH: ("Insecure cipher suites accepted",
                    "The server negotiates suites without encryption (NULL), with 40/56-bit export keys (FREAK / "
                    "Logjam) or without server authentication (anonymous key exchange, trivially intercepted)."),
    Severity.MEDIUM: ("Broken cipher suites accepted",
                      "RC4 (RFC 7465 prohibits it) or single DES (56-bit) can be broken by a network attacker."),
    Severity.LOW: ("Legacy 3DES cipher suites accepted",
                   "3DES has a 64-bit block size and is vulnerable to SWEET32 (CVE-2016-2183) on long sessions."),
}


class NotTestable(Exception):
    pass


def _base_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2   # legacy versions are only probed by _tls_hello's raw hello
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE       # configuration probe; trust is evaluated separately with verify on
    return ctx


def make_ctx(version: str | None = None) -> ssl.SSLContext:
    """Client context for a TLS 1.2 or TLS 1.3 handshake only (``version`` = "TLSv1_2" / "TLSv1_3" / None)."""
    if version not in (None, "TLSv1_2", "TLSv1_3"):
        raise ValueError("stdlib contexts are only used for TLS 1.2 and TLS 1.3; legacy versions use _tls_hello")
    ctx = _base_ctx()
    try:
        if version:
            v = getattr(ssl.TLSVersion, version)
            ctx.minimum_version = v
            ctx.maximum_version = v
        else:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except (ssl.SSLError, ValueError, AttributeError) as e:
        raise NotTestable(f"local OpenSSL refuses {version}: {e}") from None
    return ctx


_LOCAL_ERRORS = ("NO_PROTOCOLS_AVAILABLE", "no protocols available", "NO_CIPHERS_AVAILABLE", "no ciphers available")


def handshake(host: str, ip: str, port: int, ctx: ssl.SSLContext, timeout: float) -> dict[str, Any]:
    """One TLS handshake to ``ip`` with SNI/verification name ``host``.

    Python never sends an IP literal as SNI but still uses it for IP-SAN verification, so ``host`` is passed
    unchanged for names and IP literals alike. Returns {ok, version, cipher, alpn, der, error, verify_*}."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                c = s.cipher()
                return {"ok": True, "version": s.version(), "cipher": c[0] if c else None,
                        "bits": c[2] if c else None, "alpn": s.selected_alpn_protocol(),
                        "der": s.getpeercert(binary_form=True)}
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "verify_error": e.verify_message or str(e), "verify_code": e.verify_code,
                "error": str(e)}
    except ssl.SSLError as e:
        msg = f"{e.reason or ''} {e}"
        if any(x in msg for x in _LOCAL_ERRORS) and "alert" not in msg.lower():
            raise NotTestable(f"local OpenSSL: {e.reason or e}") from None
        return {"ok": False, "error": e.reason or str(e)}
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, EOFError) as e:
        return {"ok": False, "error": type(e).__name__}
    except OSError as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


def has_forward_secrecy(cipher: str | None, version: str | None) -> bool:
    """True for TLS 1.3 or an ephemeral (EC)DHE suite; OpenSSL or IANA names."""
    if version == "TLSv1.3":
        return True
    if not cipher:
        return False
    if "anon" in cipher or cipher.startswith(("ADH-", "AECDH-")):
        return False
    return cipher.startswith(("ECDHE-", "DHE-", "EDH-", "TLS_ECDHE_", "TLS_DHE_"))


def pick_address(host: str, port: int, timeout: float = 3.0, limit: int = 6) -> tuple[str | None, list[str]]:
    """Resolve ``host`` and return the first address (IPv4 or IPv6, resolver order) accepting TCP on ``port``."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as e:
        raise RuntimeError(f"cannot resolve {host}: {e}") from None
    addrs = list(dict.fromkeys(str(i[4][0]) for i in infos))[:limit]
    for ip in addrs:
        try:
            socket.create_connection((ip, port), timeout=timeout).close()
            return ip, addrs
        except OSError:
            continue
    return None, addrs


def tlsref_profile(protocols: dict, weak: dict, extra: dict) -> dict[str, Any]:
    """Classify against TLSRef Server Side TLS 6.0: "modern", "intermediate" or "outside" (+ reasons).

    ``extra`` holds the TLS 1.2 probe results: static_rsa / cbc / dhe accepted (True/False/None)."""
    sup = {k for k, v in protocols.items() if v.get("supported")}
    reasons: list[str] = []
    unknown: list[str] = []
    for p in ("SSLv3", "TLSv1.0", "TLSv1.1"):
        if p in sup:
            reasons.append(f"{p} enabled")
    for label, v in weak.items():
        if v.get("accepted"):
            reasons.append(f"{label} suites accepted")
    if "TLSv1.3" not in sup:
        reasons.append("TLS 1.3 not enabled")
    if "TLSv1.2" in sup:
        for key, text in (("static_rsa", "static RSA key exchange (no forward secrecy)"),
                          ("cbc", "CBC-mode (non-AEAD) suites"), ("dhe", "finite-field DHE suites")):
            if extra.get(key):
                reasons.append(f"TLS 1.2 accepts {text}")
            elif extra.get(key) is None:
                unknown.append(key)
    if reasons:
        level = "outside"
    elif sup == {"TLSv1.3"}:
        level = "modern"
    else:
        level = "intermediate"
    return {"guideline": "TLSRef Server Side TLS 6.0", "level": level, "reasons": reasons,
            "inconclusive": unknown, "reference": "https://data.tlsref.org/guidelines/6.0.json"}


@register
class TlsConfig(BaseModule):
    name = "tls_config"
    label = "TLS Configuration"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Probes SSLv3/TLS 1.0-1.3 support individually, weak cipher classes (NULL/EXPORT/anonymous/RC4/"
                   "DES/3DES), forward secrecy, the TLSRef (Mozilla) profile, certificate verification and ALPN.")
    order = 15

    def run(self):
        t = self.ctx.target
        port = t.port if t.scheme == "https" else 443
        timeout = min(self.ctx.config.timeout, 6.0)
        ip, addrs = pick_address(t.host, port, timeout=min(timeout, 3.0))
        if ip is None:
            if t.scheme != "https":
                raise Skip("plain-HTTP target and port 443 is not reachable")
            raise RuntimeError(f"no address of {t.host} accepts TCP on port {port} ({', '.join(addrs) or 'none'})")
        sni = None if _is_ip(t.host) else t.host

        protocols = self._protocols(t.host, sni, ip, port, timeout)
        supported = [k for k in PROTOCOL_LABELS if protocols[k].get("supported")]
        if not supported:
            raise RuntimeError(f"no TLS handshake succeeded on {t.host}:{port} ({ip})")
        legacy = [k for k in ("TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3") if k in supported]

        weak = self._weak_classes(sni, ip, port, timeout, legacy)
        extra = self._tls12_classes(sni, ip, port, timeout, legacy)
        tls13 = "TLSv1.3" in supported
        fs_suites = extra.get("fs")
        if tls13 or fs_suites:
            fs: bool | None = True
        elif fs_suites is False:
            fs = False
        else:
            fs = None
        fs_info = {"forward_secrecy": fs, "tls13": tls13, "fs_suites_accepted": fs_suites,
                   "fs_cipher": extra.get("fs_cipher"), "static_rsa_accepted": extra.get("static_rsa"),
                   "static_rsa_cipher": extra.get("static_rsa_cipher")}
        try:
            d12 = handshake(t.host, ip, port, make_ctx("TLSv1_2"), timeout)
            if d12["ok"]:
                fs_info["tls12_default_cipher"] = d12.get("cipher")
                fs_info["tls12_default_fs"] = has_forward_secrecy(d12.get("cipher"), d12.get("version"))
        except NotTestable as e:
            fs_info["note"] = str(e)
        profile = tlsref_profile(protocols, weak, extra)

        # certificate trust (data only: findings are owned by the TLS Certificate module, ssl_certificate)
        from webcheck_pro.modules.recon.ssl_certificate import verify_with_fallback
        ver = verify_with_fallback(t.host, ip, port, timeout)
        actx = make_ctx()
        actx.set_alpn_protocols(["h2", "http/1.1"])
        alpn = handshake(t.host, ip, port, actx, timeout)
        cert = _cert_summary(alpn.get("der"))

        self._findings(t, port, ip, protocols, weak, fs, fs_info, extra, profile)
        return {"host": t.host, "port": port, "ip": ip, "addresses": addrs, "local_openssl": ssl.OPENSSL_VERSION,
                "protocols": protocols, "weak_ciphers": weak, "forward_secrecy": fs_info,
                "tls12_suites": {k: extra.get(k) for k in ("static_rsa", "cbc", "dhe")},
                "profile": profile,
                "certificate_verified": ver["trusted"], "verify_error": ver.get("verify_error"),
                "trust_store": ver.get("trust_store"),
                "alpn": alpn.get("alpn"), "http2": alpn.get("alpn") == "h2", "certificate": cert,
                "note": "Certificate trust, key and signature findings are reported by the TLS Certificate "
                        "module (ssl_certificate)."}

    # ------------------------------------------------------------------------------------------ probes --
    def _protocols(self, host, sni, ip, port, timeout) -> dict[str, Any]:
        protocols: dict[str, Any] = {}
        for label, code in LEGACY_PROTOCOLS:
            self.ctx.check_cancelled()
            r = hello.probe(ip, port, sni, code, hello.ALL_SUITES, timeout)
            protocols[label] = {"supported": r["accepted"], "cipher": r["cipher"] if r["accepted"] else None,
                                "error": None if r["accepted"] else r["error"], "method": "raw ClientHello"}
        for label, attr in (("TLSv1.2", "TLSv1_2"), ("TLSv1.3", "TLSv1_3")):
            self.ctx.check_cancelled()
            try:
                res = handshake(host, ip, port, make_ctx(attr), timeout)
                ok = bool(res["ok"] and res.get("version") == label)
                protocols[label] = {"supported": ok, "cipher": res.get("cipher") if ok else None,
                                    "error": None if ok else res.get("error"), "method": "OpenSSL handshake"}
            except NotTestable as e:
                protocols[label] = {"supported": None, "not_testable": str(e)}
        if not protocols["TLSv1.2"].get("supported"):
            # the local OpenSSL may refuse what the server would accept (e.g. only non-default suites)
            r = hello.probe(ip, port, sni, hello.TLS12, hello.ALL_SUITES, timeout)
            if r["accepted"]:
                protocols["TLSv1.2"] = {"supported": True, "cipher": r["cipher"], "error": None,
                                        "method": "raw ClientHello"}
        return protocols

    def _probe_class(self, sni, ip, port, timeout, legacy, suites) -> dict[str, Any]:
        """Offer ``suites`` at the highest legacy version, then (if refused) at the lowest one."""
        if not legacy:
            return {"accepted": False, "not_applicable": "server supports TLS 1.3 only"}
        tried = [legacy[0]] + ([legacy[-1]] if len(legacy) > 1 else [])
        results = []
        for label in tried:
            self.ctx.check_cancelled()
            r = hello.probe(ip, port, sni, _RAW_VERSION[label], suites, timeout)
            if r["accepted"]:
                return {"accepted": True, "cipher": r["cipher"], "version": r["version"]}
            results.append({"accepted": _refused_or_unknown(r), "error": r["error"], "version": label})
        # refused if any attempt was clearly refused; inconclusive (None) only if every attempt timed out
        return next((x for x in results if x["accepted"] is False), results[-1])

    def _weak_classes(self, sni, ip, port, timeout, legacy) -> dict[str, Any]:
        return {label: self._probe_class(sni, ip, port, timeout, legacy, suites)
                for label, suites in hello.WEAK_CLASSES.items()}

    def _tls12_classes(self, sni, ip, port, timeout, legacy) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if not legacy:
            return {"fs": None, "static_rsa": False, "cbc": False, "dhe": False}
        top = legacy[0]
        for key, suites in (("fs", hello.FS_SUITES), ("static_rsa", hello.KRSA_SUITES),
                            ("cbc", hello.CBC_SUITES), ("dhe", hello.DHE_SUITES)):
            self.ctx.check_cancelled()
            r = hello.probe(ip, port, sni, _RAW_VERSION[top], suites, timeout)
            out[key] = True if r["accepted"] else _refused_or_unknown(r)
            if r["accepted"]:
                out[f"{key}_cipher"] = r["cipher"]
        return out

    # ---------------------------------------------------------------------------------------- findings --
    def _findings(self, t, port, ip, protocols, weak, fs, fs_info, extra, profile):
        old = [p for p in ("SSLv3", "TLSv1.0", "TLSv1.1") if protocols.get(p, {}).get("supported")]
        if old:
            self.add(f"Deprecated TLS protocol enabled: {', '.join(old)}",
                     Severity.HIGH if "SSLv3" in old else Severity.MEDIUM,
                     "These protocol versions are deprecated (RFC 8996) and vulnerable to attacks such as "
                     "POODLE (SSLv3) and BEAST; current browsers refuse them.",
                     evidence="; ".join(f"{p}: ServerHello selected {protocols[p].get('cipher')}" for p in old)
                              + f" ({t.host}:{port}, {ip})",
                     recommendation="Disable everything below TLS 1.2; enable TLS 1.3.",
                     references=REFS + ["https://datatracker.ietf.org/doc/html/rfc8996"])
        if protocols.get("TLSv1.3", {}).get("supported") is False:
            self.add("TLS 1.3 not supported", Severity.INFO, "TLS 1.3 offers faster, safer handshakes.",
                     evidence=f"TLSv1.3 handshake failed: {protocols['TLSv1.3'].get('error')}",
                     recommendation="Enable TLS 1.3.", references=REFS)
        by_sev: dict[Severity, list[str]] = {}
        for label, v in weak.items():
            if v.get("accepted"):
                by_sev.setdefault(WEAK_SEVERITY[label], []).append(label)
        for sev in sorted(by_sev, reverse=True):
            title, desc = _WEAK_TEXT[sev]
            labels = by_sev[sev]
            self.add(f"{title}: {', '.join(labels)}", sev, desc,
                     evidence="; ".join(f"{k}: {weak[k]['cipher']} ({weak[k]['version']})" for k in labels),
                     recommendation="Offer only ECDHE + AEAD suites (AES-GCM, ChaCha20-Poly1305) on TLS 1.2 and "
                                    "enable TLS 1.3 (TLSRef/Mozilla 'intermediate' configuration).",
                     references=REFS + ["https://cwe.mitre.org/data/definitions/327.html"])
        if fs is False:
            self.add("No forward secrecy", Severity.LOW,
                     "Without (EC)DHE key exchange, recorded traffic can be decrypted later if the private key leaks.",
                     evidence="TLS 1.3: not supported; ECDHE/DHE suites: refused; negotiated suite: "
                              f"{fs_info.get('tls12_default_cipher') or fs_info.get('static_rsa_cipher') or 'n/a'}",
                     recommendation="Prefer ECDHE suites and enable TLS 1.3.", references=REFS)
        softer = [r for r in profile["reasons"] if r.startswith("TLS 1.2 accepts")]
        if softer and fs is not False:
            self.add("TLS 1.2 cipher suites outside the TLSRef/Mozilla intermediate profile", Severity.INFO,
                     "The server also accepts TLS 1.2 suites that current guidelines drop: static RSA key exchange "
                     "has no forward secrecy, CBC modes have a long padding-oracle history (Lucky13), and "
                     "finite-field DHE is slow and often configured with weak groups.",
                     evidence="; ".join(softer + [f"{k}: {extra[k + '_cipher']}" for k in ("static_rsa", "cbc", "dhe")
                                                  if extra.get(k + "_cipher")]),
                     recommendation="Restrict TLS 1.2 to ECDHE-ECDSA/ECDHE-RSA with AES-GCM or ChaCha20-Poly1305.",
                     references=REFS)


def _refused_or_unknown(r: dict) -> bool | None:
    """A probe that was not accepted: False when the server answered (alert, reset, close, other suite),
    None when nothing could be learned (timeout)."""
    return None if r.get("error") == "timeout" else False


def _cert_summary(der: bytes | None) -> dict[str, Any]:
    if not der:
        return {}
    try:
        from cryptography import x509
        c = x509.load_der_x509_certificate(der)
        pk = c.public_key()
        return {"subject": c.subject.rfc4514_string()[:300], "issuer": c.issuer.rfc4514_string()[:300],
                "key_type": type(pk).__name__.lstrip("_").replace("PublicKey", ""),
                "key_bits": getattr(pk, "key_size", None),
                "signature_hash": c.signature_hash_algorithm.name if c.signature_hash_algorithm else None}
    except Exception as e:  # noqa: BLE001 - informational
        return {"parse_error": str(e)[:200]}
