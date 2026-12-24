"""TLS configuration: protocol versions, weak cipher classes, forward secrecy, verification, ALPN.

Uses stdlib ssl contexts pinned to one protocol version / one cipher class per handshake. What the local
OpenSSL cannot offer is reported as "not testable" rather than "not supported".
"""

from __future__ import annotations

import socket
import ssl
import warnings
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register

REFS = ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        "https://ssl-config.mozilla.org/", "https://cwe.mitre.org/data/definitions/326.html"]

PROTOCOLS = [
    ("SSLv3", "SSLv3"), ("TLSv1.0", "TLSv1"), ("TLSv1.1", "TLSv1_1"), ("TLSv1.2", "TLSv1_2"), ("TLSv1.3", "TLSv1_3"),
]
WEAK_CIPHERS = [("RC4", "RC4"), ("3DES", "3DES"), ("NULL", "eNULL"), ("EXPORT", "EXP"), ("anonymous (aNULL)", "aNULL")]
_LOCAL_ERRORS = ("NO_PROTOCOLS_AVAILABLE", "no protocols available", "NO_CIPHERS_AVAILABLE", "no ciphers available",
                 "NO_SUITABLE", "unsupported protocol version" )


class NotTestable(Exception):
    pass


def _base_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def make_ctx(version: str | None = None, ciphers: str | None = None, max_tls12: bool = False) -> ssl.SSLContext:
    """Build a client context pinned to one version and/or cipher string; raise NotTestable if impossible."""
    ctx = _base_ctx()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)   # TLSv1/1.1 enums are deprecated on purpose
            _configure(ctx, version, ciphers, max_tls12)
    except NotTestable:
        raise
    except (ssl.SSLError, ValueError) as e:
        raise NotTestable(f"local OpenSSL refuses: {e}") from None
    return ctx


def _configure(ctx, version, ciphers, max_tls12):
    if version:
        v = getattr(ssl.TLSVersion, version, None)
        if v is None or (version == "SSLv3" and not ssl.HAS_SSLv3):
            raise NotTestable(f"{version} not supported by local OpenSSL ({ssl.OPENSSL_VERSION})")
        ctx.minimum_version = v
        ctx.maximum_version = v
    elif max_tls12:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if ciphers:
        ctx.set_ciphers(ciphers + ":@SECLEVEL=0")
    elif version in ("TLSv1", "TLSv1_1"):
        ctx.set_ciphers("ALL:@SECLEVEL=0")


def handshake(host: str, ip: str, port: int, ctx: ssl.SSLContext, timeout: float) -> dict[str, Any]:
    """One TLS handshake. Returns {ok, version, cipher, alpn, error} ; raises NotTestable on local errors."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=None if _is_ip(host) else host) as s:
                c = s.cipher()
                return {"ok": True, "version": s.version(), "cipher": c[0] if c else None,
                        "bits": c[2] if c else None, "alpn": s.selected_alpn_protocol(),
                        "der": s.getpeercert(binary_form=True)}
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "verify_error": e.verify_message or str(e), "error": str(e)}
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
    if version == "TLSv1.3":
        return True
    return bool(cipher) and any(k in cipher for k in ("ECDHE", "DHE"))


@register
class TlsConfig(BaseModule):
    name = "tls_config"
    label = "TLS Configuration"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Probes SSLv3/TLS 1.0-1.3 support individually, weak cipher classes (RC4/3DES/NULL/EXPORT/aNULL), "
                   "forward secrecy, certificate verification and ALPN.")
    order = 15

    def run(self):
        t = self.ctx.target
        port = t.port if t.scheme == "https" else 443
        timeout = min(self.ctx.config.timeout, 6.0)
        try:
            infos = socket.getaddrinfo(t.host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise RuntimeError(f"cannot resolve {t.host}: {e}") from None
        ip = infos[0][4][0]
        if t.scheme != "https":
            try:
                socket.create_connection((ip, 443), timeout=2.0).close()
            except OSError:
                raise Skip("plain-HTTP target and port 443 is not reachable") from None

        protocols: dict[str, Any] = {}
        for label, attr in PROTOCOLS:
            self.ctx.check_cancelled()
            try:
                res = handshake(t.host, ip, port, make_ctx(attr), timeout)
                protocols[label] = {"supported": res["ok"], "cipher": res.get("cipher"),
                                    "error": None if res["ok"] else res.get("error")}
            except NotTestable as e:
                protocols[label] = {"supported": None, "not_testable": str(e)}
        supported = [k for k, v in protocols.items() if v.get("supported")]
        if not supported:
            raise RuntimeError(f"no TLS handshake succeeded on {t.host}:{port}")

        weak: dict[str, Any] = {}
        for label, cs in WEAK_CIPHERS:
            self.ctx.check_cancelled()
            try:
                res = handshake(t.host, ip, port, make_ctx(ciphers=cs, max_tls12=True), timeout)
                weak[label] = {"accepted": res["ok"], "cipher": res.get("cipher"), "version": res.get("version")}
            except NotTestable as e:
                weak[label] = {"accepted": None, "not_testable": str(e)}

        # forward secrecy: default TLS<=1.2 negotiation + forced non-FS (kRSA) probe
        fs_info: dict[str, Any] = {}
        try:
            d12 = handshake(t.host, ip, port, make_ctx(max_tls12=True), timeout)
            fs_info["tls12_default_cipher"] = d12.get("cipher")
            fs_info["tls12_default_fs"] = has_forward_secrecy(d12.get("cipher"), d12.get("version")) if d12["ok"] else None
        except NotTestable as e:
            fs_info["tls12_default_cipher"] = None
            fs_info["note"] = str(e)
        try:
            ec = handshake(t.host, ip, port, make_ctx(ciphers="ECDHE:DHE", max_tls12=True), timeout)
            fs_info["fs_suites_accepted"] = ec["ok"]
        except NotTestable:
            fs_info["fs_suites_accepted"] = None
        fs = "TLSv1.3" in supported or bool(fs_info.get("fs_suites_accepted"))
        fs_info["forward_secrecy"] = fs

        # verification + ALPN
        vctx = ssl.create_default_context()
        vctx.set_alpn_protocols(["h2", "http/1.1"])
        if _is_ip(t.host):
            vctx.check_hostname = False
        ver = handshake(t.host, ip, port, vctx, timeout)
        actx = _base_ctx()
        actx.set_alpn_protocols(["h2", "http/1.1"])
        alpn = handshake(t.host, ip, port, actx, timeout)
        cert = {}
        if alpn.get("der"):
            try:
                from cryptography import x509
                c = x509.load_der_x509_certificate(alpn["der"])
                pk = c.public_key()
                cert = {"subject": c.subject.rfc4514_string()[:300], "issuer": c.issuer.rfc4514_string()[:300],
                        "key_type": type(pk).__name__.replace("_", ""), "key_bits": getattr(pk, "key_size", None),
                        "signature_hash": c.signature_hash_algorithm.name if c.signature_hash_algorithm else None}
            except Exception as e:  # noqa: BLE001
                cert = {"parse_error": str(e)[:200]}

        self._findings(t, port, protocols, weak, fs, fs_info, ver, cert)
        return {"host": t.host, "port": port, "ip": ip, "local_openssl": ssl.OPENSSL_VERSION,
                "protocols": protocols, "weak_ciphers": weak, "forward_secrecy": fs_info,
                "certificate_verified": ver["ok"], "verify_error": ver.get("verify_error") or (
                    None if ver["ok"] else ver.get("error")),
                "alpn": alpn.get("alpn"), "http2": alpn.get("alpn") == "h2", "certificate": cert}

    def _findings(self, t, port, protocols, weak, fs, fs_info, ver, cert):
        old = [p for p in ("SSLv3", "TLSv1.0", "TLSv1.1") if protocols.get(p, {}).get("supported")]
        if old:
            self.add(f"Deprecated TLS protocol enabled: {', '.join(old)}",
                     Severity.HIGH if "SSLv3" in old else Severity.MEDIUM,
                     "These protocol versions are deprecated (RFC 8996) and vulnerable to attacks such as POODLE/BEAST.",
                     evidence="; ".join(f"{p} handshake OK ({protocols[p].get('cipher')})" for p in old),
                     recommendation="Disable everything below TLS 1.2; enable TLS 1.3.",
                     references=REFS + ["https://datatracker.ietf.org/doc/html/rfc8996"])
        if not protocols.get("TLSv1.3", {}).get("supported") and protocols.get("TLSv1.3", {}).get("supported") is False:
            self.add("TLS 1.3 not supported", Severity.INFO, "TLS 1.3 offers faster, safer handshakes.",
                     evidence=f"TLSv1.3 handshake failed: {protocols['TLSv1.3'].get('error')}",
                     recommendation="Enable TLS 1.3.", references=REFS)
        bad = [k for k, v in weak.items() if v.get("accepted")]
        if bad:
            self.add(f"Weak cipher suites accepted: {', '.join(bad)}", Severity.MEDIUM,
                     "The server negotiates broken or obsolete ciphers (RC4/3DES/NULL/EXPORT/anonymous).",
                     evidence="; ".join(f"{k}: {weak[k]['cipher']} ({weak[k]['version']})" for k in bad),
                     recommendation="Restrict to AEAD suites with ECDHE (see Mozilla 'intermediate' configuration).",
                     references=REFS + ["https://cwe.mitre.org/data/definitions/327.html"])
        if not fs:
            self.add("No forward secrecy", Severity.LOW,
                     "Without (EC)DHE key exchange, recorded traffic can be decrypted later if the private key leaks.",
                     evidence=f"Default TLS1.2 cipher: {fs_info.get('tls12_default_cipher')}; ECDHE/DHE suites accepted: "
                              f"{fs_info.get('fs_suites_accepted')}; TLS 1.3: no",
                     recommendation="Prefer ECDHE suites and enable TLS 1.3.", references=REFS)
        if not ver["ok"] and ver.get("verify_error"):
            self.add("TLS certificate verification failed", Severity.HIGH,
                     "Browsers will show a security warning; users trained to click through are exposed to MITM.",
                     evidence=f"{t.host}:{port}: {ver['verify_error']}",
                     recommendation="Install a certificate from a trusted CA that matches the hostname, with the full "
                                    "intermediate chain, and renew before expiry.",
                     references=REFS + ["https://cwe.mitre.org/data/definitions/295.html"])
        if cert.get("key_type", "").startswith("RSA") and (cert.get("key_bits") or 4096) < 2048:
            self.add("Weak RSA certificate key", Severity.MEDIUM, f"RSA key of {cert['key_bits']} bits.",
                     evidence=cert.get("subject", ""), recommendation="Use RSA >= 2048 bits or ECDSA P-256.",
                     references=REFS)
        if (cert.get("signature_hash") or "").lower() in ("sha1", "md5"):
            self.add("Certificate signed with a weak hash", Severity.MEDIUM,
                     f"Signature hash: {cert['signature_hash']}.", evidence=cert.get("subject", ""),
                     recommendation="Reissue the certificate with SHA-256.", references=REFS)
