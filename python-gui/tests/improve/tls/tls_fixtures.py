"""Local certificate authority + TLS test servers for the 03-tls tests (no network access needed)."""

from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
import threading
import warnings
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

UTC = dt.timezone.utc


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn: str, issuer=None, issuer_key=None, path_len=None):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(UTC)
    b = (x509.CertificateBuilder().subject_name(_name(cn))
         .issuer_name(issuer.subject if issuer is not None else _name(cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=True, path_length=path_len), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                      content_commitment=False, key_encipherment=False, data_encipherment=False,
                                      key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    if issuer is not None:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                            critical=False)
    cert = b.sign(issuer_key or key, hashes.SHA256())
    return cert, key


def make_leaf(issuer, issuer_key, dns=("localhost",), ips=("127.0.0.1",), days=90, rsa_bits=None,
              must_staple=False, lifetime_start_days=1):
    key = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits) if rsa_bits else \
        ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(UTC)
    sans = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    b = (x509.CertificateBuilder().subject_name(_name(dns[0] if dns else "leaf"))
         .issuer_name(issuer.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=lifetime_start_days))
         .not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.SubjectAlternativeName(sans), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                        critical=False))
    if must_staple:
        b = b.add_extension(x509.TLSFeature([x509.TLSFeatureType.status_request]), critical=False)
    return b.sign(issuer_key, hashes.SHA256()), key


def pem(*certs) -> bytes:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def write_chain(tmp: Path, name: str, certs, key) -> tuple[str, str]:
    c, k = tmp / f"{name}.crt", tmp / f"{name}.key"
    c.write_bytes(pem(*certs))
    k.write_bytes(key_pem(key))
    return str(c), str(k)


class TLSServer:
    """Minimal TLS server: completes the handshake, answers one HTTP request, closes."""

    def __init__(self, certfile, keyfile, *, min_version=None, max_version=None, ciphers=None, host="127.0.0.1"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            if min_version is not None:
                ctx.minimum_version = min_version
            if max_version is not None:
                ctx.maximum_version = max_version
        if ciphers:
            ctx.set_ciphers(ciphers)
        self.ctx = ctx
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(fam, socket.SOCK_STREAM)
        self.sock.bind((host, 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.host = host
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop:
            try:
                cs, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(cs,), daemon=True).start()

    def _handle(self, cs):
        try:
            cs.settimeout(3)
            with self.ctx.wrap_socket(cs, server_side=True) as t:
                try:
                    t.recv(4096)
                    t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                except (OSError, ssl.SSLError):
                    pass
        except (OSError, ssl.SSLError):
            try:
                cs.close()
            except OSError:
                pass

    @property
    def url(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        return f"https://{h}:{self.port}"

    def close(self):
        self._stop = True
        self.sock.close()


class RawServer:
    """Answers every connection with fixed bytes (crafted ServerHello / alert / garbage)."""

    def __init__(self, reply: bytes):
        self.reply = reply
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                cs, _ = self.sock.accept()
            except OSError:
                return
            try:
                cs.settimeout(2)
                cs.recv(65536)
                cs.sendall(self.reply)
            except OSError:
                pass
            finally:
                cs.close()

    def close(self):
        self.sock.close()


def server_hello(version: int, suite: int, record_version: int = 0x0303) -> bytes:
    body = version.to_bytes(2, "big") + b"\x11" * 32 + b"\x00" + suite.to_bytes(2, "big") + b"\x00"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16" + record_version.to_bytes(2, "big") + len(hs).to_bytes(2, "big") + hs
