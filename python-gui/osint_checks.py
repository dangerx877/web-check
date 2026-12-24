"""
Website OSINT checks - pure standard library, no third-party packages.

Each check takes a `Target` and returns a dict (JSON-serialisable).
Raise an exception to signal failure; the GUI shows the error in that tab.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
import re
import secrets
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

TIMEOUT = 8
USER_AGENT = "Mozilla/5.0 (compatible; PyWebCheck/1.0)"
WHOIS_MAX_BYTES = 512 * 1024
MAX_SCAN_CHARS = 1_000_000       # regex scans of page bodies are capped (and the patterns kept linear)
# Role mailboxes only (people-data policy: no harvesting of individuals' addresses).
ROLE_MAILBOXES = {"info", "contact", "hello", "support", "help", "sales", "press", "media", "security", "abuse",
                  "privacy", "dpo", "gdpr", "legal", "admin", "webmaster", "hostmaster", "postmaster", "noc",
                  "office", "enquiries", "inquiries", "service", "customerservice", "billing", "marketing",
                  "careers", "jobs", "hr", "compliance", "psirt", "cert", "soc", "dmarc", "noreply", "no-reply"}


# --------------------------------------------------------------------------- #
# Target parsing
# --------------------------------------------------------------------------- #
@dataclass
class Target:
    raw: str
    url: str
    scheme: str
    host: str
    port: int

    @classmethod
    def parse(cls, text: str) -> Target:
        text = text.strip()
        if not text:
            raise ValueError("Please enter a URL or domain")
        if "://" not in text:
            text = "https://" + text
        if any(c.isspace() or ord(c) < 0x20 for c in text):
            raise ValueError("The target must not contain spaces or control characters")
        p = urllib.parse.urlsplit(text)
        scheme = p.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("Only http:// and https:// targets are supported")
        if not p.hostname:
            raise ValueError(f"Could not parse a hostname from {text!r}")
        host = p.hostname.lower().rstrip(".")
        try:
            port = p.port or (443 if scheme == "https" else 80)
        except ValueError:
            raise ValueError("Invalid port") from None
        # rebuild the netloc: drops user:password@ (never sent anywhere) and keeps IPv6 brackets
        netloc = f"[{host}]" if ":" in host else host
        if p.port:
            netloc += f":{p.port}"
        url = urllib.parse.urlunsplit((scheme, netloc, p.path or "/", p.query, ""))
        return cls(raw=text, url=url, scheme=scheme, host=host, port=port)

    @property
    def origin(self) -> str:
        """scheme://host[:port] with IPv6 brackets and the default port omitted."""
        netloc = f"[{self.host}]" if ":" in self.host else self.host
        if self.port != (443 if self.scheme == "https" else 80):
            netloc += f":{self.port}"
        return f"{self.scheme}://{netloc}"

    @property
    def registrable_domain(self) -> str:
        """Best-effort apex domain (no public-suffix list; handles common 2-level TLDs)."""
        parts = self.host.split(".")
        if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"} and len(parts[-1]) == 2:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _http_get(url: str, method: str = "GET", max_bytes: int = 2_000_000):
    """Return (final_url, status, headers(list of tuples), body_text, elapsed_ms, redirects)."""
    redirects: list[str] = []

    class _Redirect(urllib.request.HTTPRedirectHandler):
        max_redirections = 8

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirects.append(f"{code} -> {newurl}")
            check_redirect_target(url, newurl)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(_Redirect)
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    start = time.perf_counter()
    try:
        resp = opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:  # 4xx/5xx still carry useful info
        resp = e
    try:
        elapsed = (time.perf_counter() - start) * 1000
        body = b""
        if method != "HEAD":
            body = resp.read(max_bytes)
        return (
            resp.geturl(),
            resp.status if hasattr(resp, "status") else resp.code,
            list(resp.headers.items()),
            decode_body(body, resp.headers.get_content_charset()),
            round(elapsed, 1),
            redirects,
        )
    finally:
        resp.close()


def decode_body(body: bytes, charset: str | None) -> str:
    """Decode with the declared charset; an unknown / bogus charset (server-controlled) falls back to UTF-8."""
    try:
        return body.decode(charset or "utf-8", errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _non_public(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(a, ipaddress.IPv6Address):
        a = a.ipv4_mapped or a.sixtofour or a
    return not a.is_global or a.is_multicast


def _resolve_all(host: str) -> list[str]:
    try:
        return sorted({str(i[4][0]) for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        return []


def check_redirect_target(start_url: str, newurl: str, resolve=None) -> None:
    """Refuse a redirect to a non-http(s) scheme, or from a public target into private / loopback /
    link-local address space (SSRF via redirect). Raises urllib.error.URLError."""
    resolve = resolve or _resolve_all
    p = urllib.parse.urlsplit(newurl)
    if p.scheme.lower() not in ("http", "https"):
        raise urllib.error.URLError(f"refusing redirect to {p.scheme or 'relative'!r} URL")
    start_host = (urllib.parse.urlsplit(start_url).hostname or "").lower()
    host = (p.hostname or "").lower()
    if not host or host == start_host:
        return
    start_ips = resolve(start_host)
    if start_ips and all(_non_public(i) for i in start_ips):
        return          # the target itself is private (lab use): allow redirects within private space
    bad = [i for i in resolve(host) if _non_public(i)]
    if bad:
        raise urllib.error.URLError(f"refusing redirect from a public site to {host} ({bad[0]}): non-public address")


def _ip_for(host: str) -> str:
    return socket.gethostbyname(host)


# --------------------------------------------------------------------------- #
# Minimal DNS resolver (UDP) - lets us fetch MX / TXT / NS / SOA / CAA without
# third-party packages.
# --------------------------------------------------------------------------- #
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
_QTYPE_NAMES = {v: k for k, v in QTYPES.items()}


def _system_nameservers() -> list[str]:
    servers: list[str] = []
    if sys.platform == "win32":
        servers += _windows_nameservers()
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1].split("%", 1)[0])
    except OSError:
        pass
    # Public fallbacks (last resort when no system resolver could be found)
    return list(dict.fromkeys(servers + ["1.1.1.1", "8.8.8.8"]))


def _windows_nameservers() -> list[str]:
    """Resolvers configured on Windows (static or DHCP), read from the registry (no subprocess)."""
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []
    out: list[str] = []
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
    keys = [base] + [base + "\\Interfaces\\" + n for n in _reg_subkeys(winreg, base + "\\Interfaces")]
    for k in keys:
        for value in ("NameServer", "DhcpNameServer"):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, k) as h:
                    v, _t = winreg.QueryValueEx(h, value)
            except OSError:
                continue
            out += [x for x in str(v).replace(",", " ").split() if x]
    return out


def _reg_subkeys(winreg, path: str) -> list[str]:
    names = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as h:
            for i in range(256):
                try:
                    names.append(winreg.EnumKey(h, i))
                except OSError:
                    break
    except OSError:
        pass
    return names


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels, jumped, end = [], False, offset
    for _ in range(128):  # loop guard
        length = data[offset]
        if length & 0xC0 == 0xC0:  # compression pointer
            ptr = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                end = offset + 2
            offset, jumped = ptr, True
            continue
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), end


def _parse_rdata(rtype: int, data: bytes, off: int, rdlen: int):
    rd = data[off:off + rdlen]
    if rtype == 1:
        return socket.inet_ntoa(rd)
    if rtype == 28:
        return socket.inet_ntop(socket.AF_INET6, rd)
    if rtype in (2, 5):
        return _read_name(data, off)[0]
    if rtype == 15:
        pref = struct.unpack("!H", rd[:2])[0]
        return f"{pref} {_read_name(data, off + 2)[0]}"
    if rtype == 16:
        out, i = [], 0
        while i < len(rd):
            ln = rd[i]
            out.append(rd[i + 1:i + 1 + ln].decode("utf-8", errors="replace"))
            i += 1 + ln
        return "".join(out)
    if rtype == 6:
        mname, o = _read_name(data, off)
        rname, o = _read_name(data, o)
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", data[o:o + 20])
        return f"{mname} {rname} serial={serial} refresh={refresh} retry={retry} expire={expire} min={minimum}"
    if rtype == 257:
        flags, tlen = rd[0], rd[1]
        tag = rd[2:2 + tlen].decode(errors="replace")
        return f"{flags} {tag} \"{rd[2 + tlen:].decode(errors='replace')}\""
    return rd.hex()


def dns_query(name: str, qtype: str, server: str | None = None) -> list:
    qt = QTYPES[qtype]
    tid = secrets.randbelow(0x10000)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)  # RD flag set
    qname = encode_qname(name)
    packet = header + qname + struct.pack("!HH", qt, 1)

    servers = [server] if server else _system_nameservers()
    last_err: Exception | None = None
    for srv in servers:
        try:
            with socket.socket(socket.AF_INET6 if ":" in srv else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(packet, (srv, 53))
                data, _ = s.recvfrom(4096)
            if struct.unpack("!H", data[:2])[0] != tid:
                continue
            flags = struct.unpack("!H", data[2:4])[0]
            if flags & 0x0200:  # truncated - retry over TCP
                data = _dns_tcp(packet, srv)
            rcode = flags & 0x000F
            if rcode == 3:
                return []  # NXDOMAIN
            if rcode != 0:  # SERVFAIL / REFUSED / ...: ask the next server instead of reporting "no records"
                last_err = RuntimeError(f"{srv} answered rcode {rcode}")
                continue
            qd, an = struct.unpack("!HH", data[4:8])
            off = 12
            for _ in range(qd):
                _, off = _read_name(data, off)
                off += 4
            answers = []
            for _ in range(an):
                _, off = _read_name(data, off)
                rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                if rtype == qt:
                    answers.append(_parse_rdata(rtype, data, off, rdlen))
                off += rdlen
            return answers
        except Exception as e:  # try next server
            last_err = e
    raise RuntimeError(f"DNS query failed: {last_err}")


def encode_qname(name: str) -> bytes:
    """DNS wire-format name: IDNA (punycode) labels, 1..63 bytes each, 255 bytes in total."""
    out = b""
    for label in name.strip().rstrip(".").split("."):
        if not label:
            raise ValueError(f"empty label in {name!r}")
        try:
            raw = label.encode("ascii") if label.isascii() else label.encode("idna")
        except UnicodeError as e:
            raise ValueError(f"invalid DNS label {label!r}: {e}") from None
        if not 1 <= len(raw) <= 63:
            raise ValueError(f"DNS label too long: {label[:20]!r}...")
        out += bytes([len(raw)]) + raw
    if len(out) + 1 > 255:
        raise ValueError("DNS name too long")
    return out + b"\x00"


def _dns_tcp(packet: bytes, server: str) -> bytes:
    with socket.create_connection((server, 53), timeout=4) as s:
        s.sendall(struct.pack("!H", len(packet)) + packet)
        ln = struct.unpack("!H", s.recv(2))[0]
        buf = b""
        while len(buf) < ln:
            chunk = s.recv(ln - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #
def check_dns(t: Target) -> dict:
    out = {}
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"):
        try:
            out[rtype] = dns_query(t.host if rtype not in ("NS", "SOA", "MX", "CAA") else t.registrable_domain, rtype)
        except Exception as e:
            out[rtype] = f"error: {e}"
    # System resolver as a cross-check (works even if UDP/53 is blocked)
    try:
        out["system_resolver"] = sorted({ai[4][0] for ai in socket.getaddrinfo(t.host, None)})
    except socket.gaierror as e:
        out["system_resolver"] = f"error: {e}"
    return out


def is_spf_record(txt: str) -> bool:
    """RFC 7208 §4.5: the record is exactly "v=spf1" or starts with "v=spf1 " ("v=spf10" is not SPF)."""
    t = txt.strip().lower()
    return t == "v=spf1" or t.startswith("v=spf1 ")


def has_version_tag(txt: str, version: str) -> bool:
    """Tag-value records (DMARC RFC 7489 §6.4, MTA-STS RFC 8461 §3.1, BIMI): the first tag must be exactly
    v=<version> (case-insensitive here, whitespace around '=' and ';' tolerated)."""
    first = txt.strip().split(";", 1)[0]
    k, eq, v = first.partition("=")
    return bool(eq) and k.strip().lower() == "v" and v.strip().lower() == version.lower()


def check_email_security(t: Target) -> dict:
    d = t.registrable_domain
    txt = dns_query(d, "TXT")
    spf = [r for r in txt if is_spf_record(r)]
    dmarc = [r for r in dns_query(f"_dmarc.{d}", "TXT") if has_version_tag(r, "DMARC1")]
    bimi = [r for r in dns_query(f"default._bimi.{d}", "TXT") if has_version_tag(r, "BIMI1")]
    mta_sts = [r for r in dns_query(f"_mta-sts.{d}", "TXT") if has_version_tag(r, "STSv1")]
    verifications = [r for r in txt if "verification" in r.lower() or "site-verification" in r.lower()]
    return {
        "domain": d,
        "SPF": spf or "not found",
        "DMARC": dmarc or "not found",
        "BIMI": bimi or "not found",
        "MTA-STS": mta_sts or "not found",
        "site_verification_records": verifications,
    }


def _whois_raw(server: str, query: str) -> str:
    with socket.create_connection((server, 43), timeout=TIMEOUT) as s:
        s.sendall((query + "\r\n").encode())
        chunks, total, deadline = [], 0, time.monotonic() + 3 * TIMEOUT
        while total < WHOIS_MAX_BYTES and time.monotonic() < deadline:
            c = s.recv(4096)
            if not c:
                break
            chunks.append(c)
            total += len(c)
    return b"".join(chunks)[:WHOIS_MAX_BYTES].decode("utf-8", errors="replace")


def check_whois(t: Target) -> dict:
    domain = t.registrable_domain
    iana = _whois_raw("whois.iana.org", domain)
    m = re.search(r"^(?:refer|whois):\s*(\S+)", iana, re.MULTILINE | re.IGNORECASE)
    server = m.group(1) if m else None
    raw = _whois_raw(server, domain) if server else iana
    # Follow thin-registry referral (e.g. .com -> registrar whois)
    m2 = re.search(r"Registrar WHOIS Server:\s*(\S+)", raw, re.IGNORECASE)
    if m2 and m2.group(1).lower() not in (server or "").lower():
        try:
            raw = _whois_raw(m2.group(1), domain) + "\n\n--- registry ---\n" + raw
            server = m2.group(1)
        except OSError:
            pass

    def grab(*keys):
        for k in keys:
            mm = re.search(rf"^[ \t]*{k}[ \t]*:[ \t]*(.+)$", raw, re.MULTILINE | re.IGNORECASE)
            if mm:
                return mm.group(1).strip()
        return None

    return {
        "domain": domain,
        "whois_server": server,
        "registrar": grab("Registrar", "registrar", "Sponsoring Registrar"),
        "created": grab("Creation Date", "created", "Registered on", "Registration Time"),
        "updated": grab("Updated Date", "last-modified", "changed", "Last updated"),
        "expires": grab("Registry Expiry Date", "Registrar Registration Expiration Date", "Expiry Date", "expires", "paid-till"),
        "name_servers": sorted(set(re.findall(r"^[ \t]*Name Server:[ \t]*(\S+)", raw, re.MULTILINE | re.IGNORECASE))) or None,
        "status": sorted(set(s.split()[0] for s in re.findall(r"^[ \t]*(?:Domain )?Status:[ \t]*(.+)$", raw, re.MULTILINE | re.IGNORECASE))) or None,
        "raw": raw.strip()[:6000],
    }


def check_ssl(t: Target) -> dict:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    port = t.port if t.scheme == "https" else 443
    verified, verify_error = True, None
    try:
        with socket.create_connection((t.host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=t.host) as s:
                cert, version, cipher = s.getpeercert(), s.version(), s.cipher()
    except ssl.SSLCertVerificationError as e:
        verified, verify_error = False, str(e)
        ctx = ssl._create_unverified_context()  # nosec B323 - inspect the cert that failed verification
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((t.host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=t.host) as s:
                der, version, cipher = s.getpeercert(binary_form=True), s.version(), s.cipher()
        return {"verified": False, "error": verify_error, "tls_version": version,
                "cipher": cipher[0] if cipher else None, "der_bytes": len(der or b"")}

    def flat(x):
        return {k: v for rdn in x for (k, v) in rdn}

    # ssl.cert_time_to_seconds is locale-independent (strptime's %b breaks under a non-English LC_TIME,
    # which Tk/Qt may set)
    not_after = _dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), _dt.UTC)
    not_before = _dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), _dt.UTC)
    days_left = (not_after - _dt.datetime.now(_dt.UTC)).days
    return {
        "verified": verified,
        "subject": flat(cert.get("subject", ())),
        "issuer": flat(cert.get("issuer", ())),
        "valid_from": not_before.isoformat(),
        "valid_until": not_after.isoformat(),
        "days_remaining": days_left,
        "serial": cert.get("serialNumber"),
        "subject_alt_names": [v for (_k, v) in cert.get("subjectAltName", ())],
        "ocsp": cert.get("OCSP"),
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher else None,
    }


def check_http(t: Target) -> dict:
    final, status, headers, body, ms, redirects = _http_get(t.url)
    return {
        "requested_url": t.url,
        "final_url": final,
        "status": status,
        "response_time_ms": ms,
        "redirect_chain": redirects or "none",
        "content_length_bytes": len(body.encode()),
        "headers": {k: v for k, v in headers},
    }


SECURITY_HEADERS = {
    "Strict-Transport-Security": "Forces HTTPS (HSTS)",
    "Content-Security-Policy": "Restricts sources of scripts/styles",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "Prevents MIME sniffing",
    "Referrer-Policy": "Controls Referer leakage",
    "Permissions-Policy": "Restricts browser features",
    "Cross-Origin-Opener-Policy": "Isolates browsing context",
    "Cross-Origin-Resource-Policy": "Restricts cross-origin reads",
}


def check_security_headers(t: Target) -> dict:
    _f, _s, headers, _b, _ms, _r = _http_get(t.url)
    lower = {k.lower(): v for k, v in headers}
    present, missing = {}, {}
    for h, desc in SECURITY_HEADERS.items():
        if h.lower() in lower:
            present[h] = lower[h.lower()]
        else:
            missing[h] = desc
    leaks = {h: lower[h] for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator") if h in lower}
    score = round(100 * len(present) / len(SECURITY_HEADERS))
    return {"score": f"{score}/100", "present": present, "missing": missing, "info_disclosure_headers": leaks or "none"}


def check_cookies(t: Target) -> dict:
    _f, _s, headers, _b, _ms, _r = _http_get(t.url)
    cookies = []
    for k, v in headers:
        if k.lower() != "set-cookie":
            continue
        parts = [p.strip() for p in v.split(";")]
        name = parts[0].split("=", 1)[0]
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
        cookies.append({
            "name": name,
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite", "not set"),
            "domain": attrs.get("domain"),
            "path": attrs.get("path"),
            "expires": attrs.get("expires") or attrs.get("max-age"),
        })
    return {"count": len(cookies), "cookies": cookies}


def _fetch_text(url: str, limit: int = 20000) -> tuple[int, str]:
    _f, status, _h, body, _ms, _r = _http_get(url, max_bytes=limit)
    return status, body


def check_crawl_files(t: Target) -> dict:
    base = t.origin
    out = {}
    for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/humans.txt", "/ads.txt"):
        try:
            status, body = _fetch_text(base + path)
            looks_html = body.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
            if status == 200 and body.strip() and not (looks_html and path != "/sitemap.xml"):
                out[path] = body[:3000]
            else:
                out[path] = f"not found (HTTP {status})"
        except Exception as e:
            out[path] = f"error: {e}"
    robots = out.get("/robots.txt", "")
    if isinstance(robots, str) and not robots.startswith(("not found", "error")):
        out["robots_disallowed_paths"] = re.findall(r"^[ \t]*Disallow:[ \t]*(\S+)", robots, re.MULTILINE | re.IGNORECASE)
        out["robots_sitemaps"] = re.findall(r"^[ \t]*Sitemap:[ \t]*(\S+)", robots, re.MULTILINE | re.IGNORECASE)
    return out


_TAG_RE = re.compile(r"<(meta|a|html|title)\b([^<>]{0,4000})>", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]{0,60})\s*=\s*(?:"([^"]{0,4000})"|'([^']{0,4000})'|([^\s"'=<>`]{1,4000}))""")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8})")
_SOCIAL_HOSTS = ("twitter.com", "x.com", "facebook.com", "linkedin.com", "instagram.com", "github.com",
                 "youtube.com", "tiktok.com", "mastodon.social", "reddit.com")


def _attrs(blob: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _ATTR_RE.finditer(blob):
        k = m.group(1).lower()
        if k not in out:
            out[k] = html.unescape(next(g for g in m.groups()[1:] if g is not None))
    return out


def host_in_domain(host: str, domain: str) -> bool:
    """True if host is domain or a subdomain of it ("evilexample.com" is not in "example.com")."""
    host, domain = host.lower().rstrip("."), domain.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def parse_page(body: str, base_url: str, domain: str) -> dict:
    """Linear-time page summary (no backtracking regexes over attacker-controlled HTML)."""
    body = body[:MAX_SCAN_CHARS]
    metas: dict[str, str] = {}
    links: list[str] = []
    lang = None
    title = None
    title_seen = False
    for m in _TAG_RE.finditer(body):
        tag, a = m.group(1).lower(), _attrs(m.group(2))
        if tag == "meta":
            key = (a.get("name") or a.get("property") or "").lower()
            if key and "content" in a and key not in metas:
                metas[key] = a["content"][:1000]
        elif tag == "a":
            href = a.get("href", "").split("#", 1)[0].strip()
            if href and len(links) < 5000:
                links.append(href)
        elif tag == "html" and lang is None:
            lang = a.get("lang")
        elif tag == "title" and not title_seen:
            title_seen = True       # search for the end tag once: repeated <title> must not rescan the body
            end = body.find("</title", m.end())
            if end == -1:
                end = body.lower().find("</title", m.end())
            if end != -1:
                title = html.unescape(body[m.end():end].strip())[:500]
    host = urllib.parse.urlsplit(base_url).hostname or ""
    internal, external = set(), set()
    for href in links:
        try:
            absu = urllib.parse.urljoin(base_url, href)
            h = urllib.parse.urlsplit(absu).hostname
        except ValueError:
            continue
        if not h or urllib.parse.urlsplit(absu).scheme not in ("http", "https"):
            continue
        (internal if host_in_domain(h, domain) or h == host else external).add(absu)
    social = sorted(u for u in external
                    if any(host_in_domain(urllib.parse.urlsplit(u).hostname or "", s) for s in _SOCIAL_HOSTS))
    role_emails = set()
    for m in _EMAIL_RE.finditer(body):
        local, dom = m.group(1).lower(), m.group(2).lower()
        if local in ROLE_MAILBOXES and host_in_domain(dom, domain):
            role_emails.add(f"{local}@{dom}")
    return {"title": title, "meta": metas, "language": lang, "internal": internal, "external": external,
            "social": social, "role_emails": sorted(role_emails)[:25]}


def check_page(t: Target) -> dict:
    final, status, _h, body, _ms, _r = _http_get(t.url)
    p = parse_page(body, final, t.registrable_domain)
    meta = p["meta"]
    return {
        "status": status,
        "title": p["title"],
        "description": meta.get("description"),
        "keywords": meta.get("keywords"),
        "generator": meta.get("generator"),
        "og:title": meta.get("og:title"),
        "og:image": meta.get("og:image"),
        "twitter:site": meta.get("twitter:site"),
        "language": p["language"],
        "internal_links": len(p["internal"]),
        "external_links": len(p["external"]),
        "social_links": p["social"],
        "external_domains": sorted({urllib.parse.urlsplit(u).hostname or "" for u in p["external"]})[:50],
        # people-data policy: only role mailboxes of the site's own domain (security@, info@, ...)
        "role_mailboxes_on_page": p["role_emails"],
    }


TECH_SIGNATURES = {
    # name: (header regexes, html regexes)
    "WordPress": ([], [r"wp-content/", r"wp-includes/"]),
    "Drupal": ([r"x-generator: drupal", r"x-drupal"], [r"Drupal\.settings", r"/sites/default/files"]),
    "Joomla": ([], [r"/media/jui/", r"Joomla!"]),
    "Shopify": ([r"x-shopify", r"x-shopid"], [r"cdn\.shopify\.com"]),
    "Wix": ([r"x-wix"], [r"static\.wixstatic\.com"]),
    "Squarespace": ([], [r"squarespace\.com"]),
    "Ghost": ([], [r'content="Ghost']),
    "Next.js": ([r"x-powered-by: next\.js"], [r"__NEXT_DATA__", r"/_next/"]),
    "Nuxt": ([], [r"__NUXT__", r"/_nuxt/"]),
    "Gatsby": ([], [r"___gatsby"]),
    "React": ([], [r"data-reactroot", r"react(?:\.production)?\.min\.js"]),
    "Vue.js": ([], [r"data-v-[0-9a-f]{8}", r"vue(?:\.min)?\.js"]),
    "Angular": ([], [r"ng-version=", r"ng-app"]),
    "Svelte": ([], [r"svelte-[a-z0-9]{6}"]),
    "jQuery": ([], [r"jquery[.-][0-9.]*(?:\.min)?\.js"]),
    "Bootstrap": ([], [r"bootstrap(?:\.min)?\.(?:css|js)"]),
    "Tailwind CSS": ([], [r"tailwind"]),
    "Google Analytics": ([], [r"google-analytics\.com", r"gtag\(", r"googletagmanager\.com/gtag"]),
    "Google Tag Manager": ([], [r"googletagmanager\.com/gtm\.js"]),
    "Cloudflare": ([r"server: cloudflare", r"cf-ray"], [r"cdnjs\.cloudflare\.com"]),
    "Fastly": ([r"x-served-by: cache-", r"fastly"], []),
    "Akamai": ([r"akamai"], []),
    "Amazon CloudFront": ([r"x-amz-cf-id", r"via: .*cloudfront"], []),
    "Vercel": ([r"x-vercel", r"server: vercel"], []),
    "Netlify": ([r"x-nf-request-id", r"server: netlify"], []),
    "GitHub Pages": ([r"server: github\.com"], []),
    "nginx": ([r"server: nginx"], []),
    "Apache": ([r"server: apache"], []),
    "Microsoft IIS": ([r"server: microsoft-iis"], []),
    "LiteSpeed": ([r"server: litespeed"], []),
    "PHP": ([r"x-powered-by: php", r"set-cookie: phpsessid"], []),
    "ASP.NET": ([r"x-aspnet-version", r"x-powered-by: asp\.net"], [r"__VIEWSTATE"]),
    "Express": ([r"x-powered-by: express"], []),
    "reCAPTCHA": ([], [r"google\.com/recaptcha"]),
    "hCaptcha": ([], [r"hcaptcha\.com"]),
    "Stripe": ([], [r"js\.stripe\.com"]),
    "Font Awesome": ([], [r"font-?awesome"]),
    "Google Fonts": ([], [r"fonts\.googleapis\.com"]),
}


def check_tech(t: Target) -> dict:
    _f, _s, headers, body, _ms, _r = _http_get(t.url)
    hdr_blob = "\n".join(f"{k}: {v}" for k, v in headers).lower()
    body = body[:MAX_SCAN_CHARS]
    found = {}
    for name, (hpats, bpats) in TECH_SIGNATURES.items():
        hits = [p for p in hpats if re.search(p, hdr_blob, re.IGNORECASE)] + [p for p in bpats if re.search(p, body, re.IGNORECASE)]
        if hits:
            found[name] = "matched: " + ", ".join(hits)
    return {"detected": found or "nothing recognised", "note": "Heuristic fingerprinting - may produce false positives/negatives."}


COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 465: "SMTPS", 587: "SMTP Submission", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
}


def check_ports(t: Target) -> dict:
    ip = _ip_for(t.host)

    def probe(port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            return port, s.connect_ex((ip, port)) == 0

    with ThreadPoolExecutor(max_workers=24) as pool:
        results = dict(pool.map(probe, COMMON_PORTS))
    open_ports = {p: COMMON_PORTS[p] for p, ok in sorted(results.items()) if ok}
    return {
        "ip": ip,
        "open": open_ports or "none of the common ports responded",
        "closed_or_filtered": [p for p, ok in sorted(results.items()) if not ok],
        "note": "Only scan hosts you own or are authorised to test.",
    }


def check_ip_info(t: Target) -> dict:
    ip = _ip_for(t.host)
    try:
        rdns = socket.gethostbyaddr(ip)[0]
    except OSError:
        rdns = None
    out = {"ip": ip, "reverse_dns": rdns}
    try:
        # Free, key-less geolocation service (third party). 45 req/min limit.
        _f, _s, _h, body, _ms, _r = _http_get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,asname,hosting,proxy")
        out["geolocation"] = json.loads(body)
    except Exception as e:
        out["geolocation"] = f"lookup failed: {e}"
    return out


def hsts_max_age(value: str) -> int:
    """max-age directive (RFC 6797 §6.1: case-insensitive name, optionally quoted value); 0 if absent/invalid."""
    m = re.search(r'(?:^|;)\s*max-age\s*=\s*"?([0-9]{1,12})"?\s*(?:;|$)', value, re.IGNORECASE)
    return int(m.group(1)) if m else 0


def check_hsts_preload(t: Target) -> dict:
    _f, _s, headers, _b, _ms, _r = _http_get(t.url, method="HEAD")
    hsts = {k.lower(): v for k, v in headers}.get("strict-transport-security")
    if not hsts:
        return {"hsts": "not set", "preload_ready": False}
    max_age = hsts_max_age(hsts)
    sub = "includesubdomains" in hsts.lower()
    pre = "preload" in hsts.lower()
    return {"header": hsts, "max_age_days": max_age // 86400, "includeSubDomains": sub, "preload_directive": pre,
            "preload_ready": max_age >= 31536000 and sub and pre}


def check_wayback(t: Target) -> dict:
    _f, _s, _h, body, _ms, _r = _http_get(
        f"https://archive.org/wayback/available?url={urllib.parse.quote(t.host)}")
    doc = json.loads(body)
    data = (doc.get("archived_snapshots") or {}).get("closest") if isinstance(doc, dict) else None
    first = None
    try:
        _f, _s, _h, cdx, _ms, _r = _http_get(
            f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(t.host)}&limit=1&output=json")
        rows = json.loads(cdx)
        if len(rows) > 1:
            first = rows[1][1]
    except Exception:
        pass
    return {"latest_snapshot": data or "none", "first_capture_timestamp": first}


# Ordered registry used by the GUI: key -> (label, function)
CHECKS = {
    "http": ("HTTP / Headers", check_http),
    "dns": ("DNS Records", check_dns),
    "ssl": ("SSL Certificate", check_ssl),
    "whois": ("WHOIS", check_whois),
    "ip": ("IP / Geolocation", check_ip_info),
    "security_headers": ("Security Headers", check_security_headers),
    "hsts": ("HSTS", check_hsts_preload),
    "email": ("Email Security", check_email_security),
    "cookies": ("Cookies", check_cookies),
    "tech": ("Tech Stack", check_tech),
    "page": ("Page Info", check_page),
    "crawl": ("robots / sitemap", check_crawl_files),
    "wayback": ("Wayback Machine", check_wayback),
    "ports": ("Open Ports", check_ports),
}
