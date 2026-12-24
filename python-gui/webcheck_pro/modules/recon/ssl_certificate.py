"""TLS certificate: chain validation, hostname coverage, leaf details, served-chain order, negotiated TLS.

Accuracy notes (compared with testssl.sh / sslyze):

* Trust is first evaluated against the operating-system store (what Chrome, Edge and Safari use on that
  machine). When that fails only because no local issuer was found, the check is repeated against the
  Mozilla CA bundle shipped with ``certifi`` (a dependency of httpx, so always present). A Python install
  with an empty or outdated store (python.org macOS builds before "Install Certificates", minimal
  containers) therefore no longer reports every site as untrusted.
* An unverifiable chain where the server sent only its leaf is reported as an *incomplete chain*
  (missing intermediate) instead of a generic "untrusted certificate": browsers often repair it, many
  other clients do not. The served chain is only visible on Python 3.13+.
* Expiry warnings scale with the certificate lifetime, so short-lived ACME certificates (Let's Encrypt
  6-day and 45/90-day profiles) are not flagged during their normal life.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import parse_x509

CONNECT_TIMEOUT = 8.0

# OpenSSL X509_V_ERR_* codes -> short reason
_VERIFY_REASONS = {
    2: "untrusted (unable to get issuer certificate)",
    9: "not yet valid", 10: "expired", 18: "self-signed", 19: "self-signed certificate in chain",
    20: "untrusted (unable to get local issuer)", 21: "untrusted (unable to verify leaf)",
    23: "revoked", 24: "an invalid CA certificate in the chain", 26: "unsuitable for TLS server use",
    62: "hostname mismatch", 64: "IP address mismatch",
}
# codes where a different trust store can change the verdict
_ISSUER_NOT_FOUND = (2, 19, 20, 21)
REFS = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security",
        "https://cwe.mitre.org/data/definitions/295.html"]
_TLS_FEATURE_OID = "1.3.6.1.5.5.7.1.24"     # RFC 7633 TLS Feature ("must-staple" when it lists status_request)


def verify_reason(err: ssl.SSLCertVerificationError | Exception) -> str:
    code = getattr(err, "verify_code", None)
    msg = getattr(err, "verify_message", None) or str(err)
    return _VERIFY_REASONS.get(code, msg or "verification failed")


def _certifi_bundle() -> str | None:
    try:
        import certifi
        return certifi.where()
    except Exception:  # noqa: BLE001 - optional fallback store
        return None


def _context(verify: bool, cafile: str | None = None) -> ssl.SSLContext:
    if verify:
        c = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    else:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    # Certificate reading only; offering deprecated TLS 1.0/1.1 is the job of security/tls_config.
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.set_alpn_protocols(["h2", "http/1.1"])
    return c


def _der_list(items) -> list[bytes]:
    out = []
    for item in (items or [])[:10]:
        if isinstance(item, (bytes, bytearray)):
            out.append(bytes(item))
        else:   # Python 3.13 returns _ssl.Certificate objects
            out.append(item.public_bytes(ssl._ssl.ENCODING_DER))
    return out


def _chain_summary(ders: list[bytes]) -> list[dict]:
    from cryptography import x509
    chain = []
    for d in ders:
        cert = x509.load_der_x509_certificate(d)
        chain.append({"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
                      "not_after": cert.not_valid_after_utc.isoformat(),
                      "self_signed": cert.subject == cert.issuer})
    return chain


def tls_handshake(host: str, port: int, verify: bool, timeout: float = CONNECT_TIMEOUT, *,
                  cafile: str | None = None, address: str | None = None) -> dict:
    """Connect (to ``address`` or ``host``) and return {'der', 'version', 'cipher', 'chain', 'served_chain'};
    raises ssl/socket errors. ``chain`` is the verified chain (verify=True), ``served_chain`` what the
    server sent (both need Python 3.13+, else empty)."""
    c = _context(verify, cafile)
    with socket.create_connection((address or host, port), timeout=timeout) as raw:
        with c.wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
            chain: list[dict] = []
            served: list[dict] = []
            try:
                if verify and hasattr(s, "get_verified_chain"):
                    chain = _chain_summary(_der_list(s.get_verified_chain()))
                if hasattr(s, "get_unverified_chain"):
                    served = _chain_summary(_der_list(s.get_unverified_chain()))
            except Exception:  # noqa: BLE001 - chain is informational
                pass
            cipher = s.cipher()
            return {"der": der, "version": s.version(), "cipher": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher else None, "alpn": s.selected_alpn_protocol(),
                    "chain": chain, "served_chain": served}


def verify_with_fallback(host: str, address: str | None, port: int, timeout: float = CONNECT_TIMEOUT) -> dict:
    """Verify the server certificate: OS trust store first, then the certifi Mozilla bundle when the only
    problem was a missing local issuer. Returns {trusted, verify_error, verify_code, trust_store, hs}."""
    first: ssl.SSLCertVerificationError | None = None
    try:
        hs = tls_handshake(host, port, True, timeout, address=address)
        return {"trusted": True, "verify_error": None, "verify_code": None, "trust_store": "system", "hs": hs}
    except ssl.SSLCertVerificationError as e:
        first = e
    except (ssl.SSLError, OSError) as e:
        return {"trusted": False, "verify_error": None, "verify_code": None, "trust_store": None,
                "error": f"{type(e).__name__}: {getattr(e, 'reason', None) or e}"[:200], "hs": None}
    bundle = _certifi_bundle()
    if first.verify_code in _ISSUER_NOT_FOUND and bundle:
        try:
            hs = tls_handshake(host, port, True, timeout, cafile=bundle, address=address)
            return {"trusted": True, "verify_error": None, "verify_code": None,
                    "trust_store": "certifi (Mozilla CA bundle)", "hs": hs,
                    "note": f"not trusted by the local system store ({verify_reason(first)}); trusted by the Mozilla "
                            "CA bundle — the local store is likely incomplete or outdated"}
        except ssl.SSLCertVerificationError as e2:
            first = e2 if e2.verify_code not in _ISSUER_NOT_FOUND else first
        except (ssl.SSLError, OSError):
            pass
    return {"trusted": False, "verify_error": verify_reason(first), "verify_code": first.verify_code,
            "trust_store": None, "hs": None}


# ------------------------------------------------------------------------------- hostname matching --
def _idna(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def name_matches(pattern: str, host: str) -> bool:
    """RFC 6125 / CA/B Forum matching of one DNS SAN against a hostname (both may be IDN or A-labels).

    A wildcard is only honoured as the complete left-most label, covers exactly one label, never the bare
    parent domain, and is not honoured directly below a public-suffix-like single label (``*.com``)."""
    p, h = _idna(pattern), _idna(host)
    if not p or not h:
        return False
    if "*" not in p:
        return p == h
    labels = p.split(".")
    if labels[0] != "*" or "*" in ".".join(labels[1:]) or len(labels) < 3:
        return False
    hl = h.split(".")
    return len(hl) == len(labels) and hl[1:] == labels[1:] and bool(hl[0])


def hostname_coverage(host: str, sans: list[str], ip_sans: list[str], common_name: str = "") -> dict[str, Any]:
    """Which SAN covers ``host`` (None when nothing does). CN is reported but, as in browsers, never used."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        hit = next((s for s in ip_sans if _ip_eq(s, ip)), None)
    else:
        hit = next((s for s in sans if name_matches(s, host)), None)
    return {"matches": hit is not None, "matched_by": hit,
            "cn_only": hit is None and bool(common_name) and ip is None and name_matches(common_name, host)}


def _ip_eq(s: str, ip) -> bool:
    try:
        return ipaddress.ip_address(s) == ip
    except ValueError:
        return False


# --------------------------------------------------------------------------------------- analysis --
def _parse_iso(s: str | None) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(s) if s else None
    except ValueError:
        return None


def expiry_thresholds(lifetime_days: float | None) -> tuple[float, float]:
    """(low, medium) remaining-days thresholds. 30/14 days for long-lived certificates, scaled down to a third /
    a sixth of the lifetime for short-lived ACME certificates (a 90-day cert renews with 30 days left)."""
    if not lifetime_days or lifetime_days <= 0:
        return 30.0, 14.0
    return min(30.0, lifetime_days / 3), min(14.0, lifetime_days / 6)


def chain_order(served: list[dict]) -> dict[str, Any]:
    """Check the chain the server sent: each certificate should be issued by the next (RFC 5246 7.4.2)."""
    if len(served) < 2:
        return {"checked": bool(served), "ordered": True, "issues": []}
    issues = []
    subjects = [c["subject"] for c in served]
    if len(set(subjects)) != len(subjects):
        issues.append("duplicate certificate(s) in the served chain")
    for i in range(len(served) - 1):
        if served[i]["issuer"] != served[i + 1]["subject"]:
            if not served[i]["self_signed"]:
                issues.append(f"certificate #{i + 1} is not followed by its issuer")
            break
    if any(c["self_signed"] for c in served[:-1]):
        issues.append("a self-signed certificate is not at the end of the chain")
    return {"checked": True, "ordered": not issues, "issues": issues,
            "includes_root": served[-1]["self_signed"]}


def assess_cert(info: dict, verify_error: str | None, *, host: str | None = None,
                coverage: dict | None = None, incomplete_chain: bool = False,
                now: dt.datetime | None = None) -> list[tuple]:
    out = []
    if incomplete_chain:
        out.append(("Incomplete TLS certificate chain (intermediate missing)", Severity.MEDIUM,
                    "The server sends only its own certificate. Browsers often repair this (cached intermediates, "
                    "AIA fetching), but many clients — command-line tools, mobile apps, API clients — fail with a "
                    "trust error.",
                    f"Subject: {info.get('subject')}; issuer: {info.get('issuer')}; served chain length 1; "
                    f"CA issuers URL: {', '.join(info.get('ca_issuers') or []) or 'none'}",
                    "Configure the full chain (leaf + intermediates, e.g. fullchain.pem) on the server."))
    elif verify_error:
        detail = ""
        if verify_error == "hostname mismatch" and host:
            names = ", ".join((info.get("sans") or [])[:20]) or "none"
            detail = f" The certificate covers: {names}."
            if coverage and coverage.get("cn_only"):
                detail += " The hostname appears only in the Common Name, which browsers ignore (RFC 6125)."
        elif verify_error.startswith("untrusted"):
            detail = " This is often caused by a missing intermediate certificate or a private CA."
        out.append((f"TLS certificate not trusted: {verify_error}", Severity.HIGH,
                    "Browsers will show a security warning and connections are open to interception. "
                    f"Validation failed because the certificate is {verify_error}.{detail}",
                    f"Host: {host or '?'}; subject: {info.get('subject')}; issuer: {info.get('issuer')}; "
                    f"valid until {info.get('not_after')}",
                    "Install a certificate from a trusted CA that covers this hostname, with the full chain."))
    now = now or dt.datetime.now(dt.UTC)
    na, nb = _parse_iso(info.get("not_after")), _parse_iso(info.get("not_before"))
    if na and not info.get("expired") and na > now:
        remaining = (na - now).total_seconds() / 86400
        lifetime = (na - nb).total_seconds() / 86400 if nb else None
        low, medium = expiry_thresholds(lifetime)
        days = int(remaining)
        when = f"{days} days" if days >= 1 else f"{int(remaining * 24)} hours"
        life = f" (lifetime {lifetime:.0f} days)" if lifetime else ""
        if remaining < medium:
            out.append((f"TLS certificate expires in {when}", Severity.MEDIUM,
                        "The certificate expires very soon and has not been renewed; visitors will get errors once "
                        "it does.", f"notAfter: {info.get('not_after')}{life}",
                        "Renew the certificate now and check the ACME/renewal automation."))
        elif remaining < low:
            out.append((f"TLS certificate expires in {when}", Severity.LOW,
                        "The certificate is in the last part of its lifetime and should already have been renewed.",
                        f"notAfter: {info.get('not_after')}{life}",
                        "Renew the certificate soon; automate renewal with ACME (ideally with ARI, RFC 9773)."))
    kt, ks = info.get("key_type") or "", info.get("key_size") or 0
    if kt == "RSA" and ks and ks < 2048:
        out.append(("Weak RSA key", Severity.MEDIUM, "RSA keys shorter than 2048 bits are considered breakable.",
                    f"RSA {ks} bits", "Re-issue the certificate with RSA >= 2048 or ECDSA P-256."))
    elif kt.startswith("EC") and ks and ks < 256:
        out.append(("Weak elliptic-curve key", Severity.MEDIUM,
                    "Curves smaller than 256 bits are below current minimums (NIST SP 800-57, CA/B Forum).",
                    f"{kt} {ks} bits", "Re-issue the certificate with ECDSA P-256 or P-384."))
    elif kt == "DSA":
        out.append(("Obsolete DSA certificate key", Severity.MEDIUM,
                    "DSA certificates are no longer accepted by browsers or the CA/B Forum.",
                    f"DSA {ks} bits", "Re-issue the certificate with ECDSA P-256 or RSA >= 2048."))
    if (info.get("signature_hash") or "").lower() in ("sha1", "md5", "md2") and not info.get("self_signed"):
        out.append(("Weak certificate signature algorithm", Severity.MEDIUM,
                    "The certificate is signed with a deprecated hash (collision attacks are practical).",
                    f"Signature: {info.get('signature_algorithm')}", "Re-issue the certificate with SHA-256."))
    return out


def _must_staple(der: bytes) -> bool:
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        for ext in cert.extensions:
            if ext.oid.dotted_string == _TLS_FEATURE_OID:
                feats = getattr(ext.value, "__iter__", None) and list(ext.value)
                return any(getattr(f, "value", f) == 5 for f in (feats or []))   # status_request
    except Exception:  # noqa: BLE001 - informational
        return False
    return False


@register
class SslCertificate(BaseModule):
    name = "ssl_certificate"
    label = "TLS Certificate"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = ("Certificate subject, issuer, SANs and hostname coverage, validity, key, signature, served "
                   "chain, SCTs, OCSP/CRL, must-staple and negotiated TLS.")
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
        timeout = min(float(self.ctx.config.timeout or CONNECT_TIMEOUT), CONNECT_TIMEOUT)
        res = verify_with_fallback(t.host, None, port, timeout)
        verify_error, code = res["verify_error"], res.get("verify_code")
        hs = res.get("hs")
        try:
            if hs is None:
                if res.get("error"):
                    raise _HandshakeError(res["error"])
                hs = tls_handshake(t.host, port, verify=False, timeout=timeout)
        except (_HandshakeError, ssl.SSLError, OSError) as e:
            msg = str(e)
            if "UNSUPPORTED_PROTOCOL" in msg or "PROTOCOL_VERSION" in msg.upper():
                msg = "server does not offer TLS 1.2 or newer (see the TLS Configuration module)"
            if t.scheme == "http":
                raise Skip(f"HTTPS (port 443) not usable: {msg}") from None
            raise RuntimeError(f"TLS connection to {t.host}:{port} failed: {msg}") from None
        if not hs.get("der"):
            raise RuntimeError("server did not present a certificate")
        info = parse_x509(hs["der"])
        if verify_error is None and info["expired"]:
            verify_error = "expired"
        coverage = hostname_coverage(t.host, info.get("sans") or [], info.get("ip_sans") or [],
                                     info.get("common_name") or "")
        served = hs.get("served_chain") or []
        incomplete = bool(code in (2, 20, 21) and len(served) == 1 and not info.get("self_signed"))
        for title, sev, desc, ev, rec in assess_cert(info, verify_error, host=t.host, coverage=coverage,
                                                     incomplete_chain=incomplete):
            self.add(title, sev, desc, evidence=ev, recommendation=rec, references=REFS)
        order = chain_order(served)
        if order["checked"] and not order["ordered"]:
            self.add("TLS certificate chain is misordered", Severity.INFO,
                     "Clients tolerate most ordering problems, but strict TLS 1.2 stacks expect the leaf followed by "
                     "each issuer in turn.", evidence="; ".join(order["issues"]),
                     recommendation="Serve leaf, then intermediates in issuing order; omit duplicates.",
                     references=REFS + ["https://datatracker.ietf.org/doc/html/rfc5246#section-7.4.2"])
        na, nb = _parse_iso(info.get("not_after")), _parse_iso(info.get("not_before"))
        info.update({
            "host": t.host, "port": port, "trusted": verify_error is None, "verify_error": verify_error,
            "verify_code": code, "trust_store": res.get("trust_store"), "trust_note": res.get("note"),
            "incomplete_chain": incomplete, "hostname_coverage": coverage,
            "lifetime_days": round((na - nb).total_seconds() / 86400, 1) if na and nb else None,
            "must_staple": _must_staple(hs["der"]),
            "ocsp_stapling": None,   # not observable with the stdlib ssl module
            "tls_version": hs["version"], "cipher": hs["cipher"], "cipher_bits": hs["cipher_bits"],
            "alpn": hs["alpn"], "chain": hs["chain"], "served_chain": served, "chain_order": order,
        })
        return info


class _HandshakeError(Exception):
    pass
