"""TLS certificate: chain validation, leaf details, negotiated protocol/cipher."""

from __future__ import annotations

import socket
import ssl

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import parse_x509

CONNECT_TIMEOUT = 8.0

# OpenSSL X509_V_ERR_* codes -> short reason
_VERIFY_REASONS = {
    9: "not yet valid", 10: "expired", 18: "self-signed", 19: "self-signed certificate in chain",
    20: "untrusted (unable to get local issuer)", 21: "untrusted (unable to verify leaf)",
    23: "revoked", 62: "hostname mismatch", 64: "IP address mismatch",
}
REFS = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security",
        "https://cwe.mitre.org/data/definitions/295.html"]


def verify_reason(err: ssl.SSLCertVerificationError | Exception) -> str:
    code = getattr(err, "verify_code", None)
    msg = getattr(err, "verify_message", None) or str(err)
    return _VERIFY_REASONS.get(code, msg or "verification failed")


def tls_handshake(host: str, port: int, verify: bool, timeout: float = CONNECT_TIMEOUT) -> dict:
    """Connect and return {'der', 'version', 'cipher', 'chain'}; raises ssl/socket errors."""
    if verify:
        c = ssl.create_default_context()
    else:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    # Certificate reading only; offering deprecated TLS 1.0/1.1 is the job of security/tls_config.
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.set_alpn_protocols(["h2", "http/1.1"])
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with c.wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
            chain = []
            getter = getattr(s, "get_verified_chain", None) if verify else getattr(s, "get_unverified_chain", None)
            if getter:
                try:
                    from cryptography import x509
                    for item in (getter() or [])[:10]:
                        raw_der = item if isinstance(item, bytes) else item.public_bytes(ssl._ssl.ENCODING_DER)  # noqa: SLF001
                        cert = x509.load_der_x509_certificate(raw_der)
                        chain.append({"subject": cert.subject.rfc4514_string(),
                                      "issuer": cert.issuer.rfc4514_string(),
                                      "not_after": cert.not_valid_after_utc.isoformat()})
                except Exception:  # noqa: BLE001 - chain is informational
                    chain = []
            cipher = s.cipher()
            return {"der": der, "version": s.version(), "cipher": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher else None, "alpn": s.selected_alpn_protocol(),
                    "chain": chain}


def assess_cert(info: dict, verify_error: str | None) -> list[tuple]:
    out = []
    if verify_error:
        out.append((f"TLS certificate not trusted: {verify_error}", Severity.HIGH,
                    "Browsers will show a security warning and connections are open to interception. "
                    f"Validation failed because the certificate is {verify_error}.",
                    f"Subject: {info.get('subject')}; issuer: {info.get('issuer')}; valid until {info.get('not_after')}",
                    "Install a certificate from a trusted CA that covers this hostname, with the full chain."))
    days = info.get("days_remaining")
    if days is not None and not info.get("expired"):
        if days < 14:
            out.append((f"TLS certificate expires in {days} days", Severity.MEDIUM,
                        "The certificate expires very soon; visitors will get errors once it does.",
                        f"notAfter: {info.get('not_after')}", "Renew the certificate (automate with ACME)."))
        elif days < 30:
            out.append((f"TLS certificate expires in {days} days", Severity.LOW,
                        "The certificate expires within 30 days.", f"notAfter: {info.get('not_after')}",
                        "Renew the certificate soon; automate renewal with ACME."))
    if info.get("key_type") == "RSA" and (info.get("key_size") or 0) < 2048:
        out.append(("Weak RSA key", Severity.MEDIUM, "RSA keys shorter than 2048 bits are considered breakable.",
                    f"RSA {info.get('key_size')} bits", "Re-issue the certificate with RSA >= 2048 or ECDSA P-256."))
    if (info.get("signature_hash") or "").lower() in ("sha1", "md5", "md2") and not info.get("self_signed"):
        out.append(("Weak certificate signature algorithm", Severity.MEDIUM,
                    "The certificate is signed with a deprecated hash (collision attacks are practical).",
                    f"Signature: {info.get('signature_algorithm')}", "Re-issue the certificate with SHA-256."))
    return out


@register
class SslCertificate(BaseModule):
    name = "ssl_certificate"
    label = "TLS Certificate"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Certificate subject, issuer, SANs, validity, key, signature, SCTs, OCSP/CRL and negotiated TLS."
    order = 40

    def run(self):
        t = self.ctx.target
        if t.scheme == "https":
            port = t.port
        elif t.is_ip or t.is_private:
            raise Skip("plain-HTTP target on an IP/local host: no TLS endpoint to inspect")
        else:
            port = 443
        self.ctx.check_cancelled()
        verify_error = None
        try:
            hs = tls_handshake(t.host, port, verify=True)
        except ssl.SSLCertVerificationError as e:
            verify_error = verify_reason(e)
            hs = tls_handshake(t.host, port, verify=False)
        except (ConnectionRefusedError, socket.timeout, TimeoutError, socket.gaierror) as e:
            if t.scheme == "http":
                raise Skip(f"HTTPS (port 443) not reachable: {type(e).__name__}") from None
            raise RuntimeError(f"could not connect to {t.host}:{port}: {type(e).__name__}: {e}") from None
        except ssl.SSLError as e:
            if t.scheme == "http":
                raise Skip(f"no TLS service on port 443 ({e.reason or e})") from None
            raise RuntimeError(f"TLS handshake failed: {e.reason or e}") from None
        except OSError as e:
            if t.scheme == "http":
                raise Skip(f"HTTPS (port 443) not reachable: {e}") from None
            raise RuntimeError(f"could not connect to {t.host}:{port}: {e}") from None
        if not hs.get("der"):
            raise RuntimeError("server did not present a certificate")
        info = parse_x509(hs["der"])
        if verify_error is None and info["expired"]:
            verify_error = "expired"
        for title, sev, desc, ev, rec in assess_cert(info, verify_error):
            self.add(title, sev, desc, evidence=ev, recommendation=rec, references=REFS)
        info.update({
            "host": t.host, "port": port, "trusted": verify_error is None, "verify_error": verify_error,
            "tls_version": hs["version"], "cipher": hs["cipher"], "cipher_bits": hs["cipher_bits"],
            "alpn": hs["alpn"], "chain": hs["chain"],
        })
        return info
