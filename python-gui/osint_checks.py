"""
Website OSINT checks - pure standard library, no third-party packages.

Each check takes a `Target` and returns a dict (JSON-serialisable).
Raise an exception to signal failure; the GUI shows the error in that tab.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
import random
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

TIMEOUT = 8
USER_AGENT = "Mozilla/5.0 (compatible; PyWebCheck/1.0)"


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
    def parse(cls, text: str) -> "Target":
        text = text.strip()
        if not text:
            raise ValueError("Please enter a URL or domain")
        if "://" not in text:
            text = "https://" + text
        p = urllib.parse.urlsplit(text)
        if not p.hostname:
            raise ValueError(f"Could not parse a hostname from {text!r}")
        host = p.hostname.lower().rstrip(".")
        port = p.port or (443 if p.scheme == "https" else 80)
        url = urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))
        return cls(raw=text, url=url, scheme=p.scheme, host=host, port=port)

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
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirects.append(f"{code} -> {newurl}")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(_Redirect)
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    start = time.perf_counter()
    try:
        resp = opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:  # 4xx/5xx still carry useful info
        resp = e
    elapsed = (time.perf_counter() - start) * 1000
    body = b""
    if method != "HEAD":
        body = resp.read(max_bytes)
    charset = resp.headers.get_content_charset() or "utf-8"
    return (
        resp.geturl(),
        resp.status if hasattr(resp, "status") else resp.code,
        list(resp.headers.items()),
        body.decode(charset, errors="replace"),
        round(elapsed, 1),
        redirects,
    )


def _ip_for(host: str) -> str:
    return socket.gethostbyname(host)


# --------------------------------------------------------------------------- #
# Minimal DNS resolver (UDP) - lets us fetch MX / TXT / NS / SOA / CAA without
# third-party packages.
# --------------------------------------------------------------------------- #
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
_QTYPE_NAMES = {v: k for k, v in QTYPES.items()}


def _system_nameservers() -> list[str]:
    servers = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1]:
                    servers.append(parts[1])
    except OSError:
        pass
    # Public fallbacks (also used on Windows, which has no resolv.conf)
    return servers + ["1.1.1.1", "8.8.8.8"]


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
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)  # RD flag set
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\x00"
    packet = header + qname + struct.pack("!HH", qt, 1)

    servers = [server] if server else _system_nameservers()
    last_err: Exception | None = None
    for srv in servers:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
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


def check_email_security(t: Target) -> dict:
    d = t.registrable_domain
    txt = dns_query(d, "TXT")
    spf = [r for r in txt if r.lower().startswith("v=spf1")]
    dmarc = [r for r in dns_query(f"_dmarc.{d}", "TXT") if r.lower().startswith("v=dmarc1")]
    bimi = [r for r in dns_query(f"default._bimi.{d}", "TXT") if r.lower().startswith("v=bimi1")]
    mta_sts = [r for r in dns_query(f"_mta-sts.{d}", "TXT") if r.lower().startswith("v=sts")]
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
        chunks = []
        while True:
            c = s.recv(4096)
            if not c:
                break
            chunks.append(c)
    return b"".join(chunks).decode("utf-8", errors="replace")


def check_whois(t: Target) -> dict:
    domain = t.registrable_domain
    iana = _whois_raw("whois.iana.org", domain)
    m = re.search(r"^(?:refer|whois):\s*(\S+)", iana, re.M | re.I)
    server = m.group(1) if m else None
    raw = _whois_raw(server, domain) if server else iana
    # Follow thin-registry referral (e.g. .com -> registrar whois)
    m2 = re.search(r"Registrar WHOIS Server:\s*(\S+)", raw, re.I)
    if m2 and m2.group(1).lower() not in (server or "").lower():
        try:
            raw = _whois_raw(m2.group(1), domain) + "\n\n--- registry ---\n" + raw
            server = m2.group(1)
        except OSError:
            pass

    def grab(*keys):
        for k in keys:
            mm = re.search(rf"^[ \t]*{k}[ \t]*:[ \t]*(.+)$", raw, re.M | re.I)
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
        "name_servers": sorted(set(re.findall(r"^[ \t]*Name Server:[ \t]*(\S+)", raw, re.M | re.I))) or None,
        "status": sorted(set(s.split()[0] for s in re.findall(r"^[ \t]*(?:Domain )?Status:[ \t]*(.+)$", raw, re.M | re.I))) or None,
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
        ctx = ssl._create_unverified_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((t.host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=t.host) as s:
                der, version, cipher = s.getpeercert(binary_form=True), s.version(), s.cipher()
        return {"verified": False, "error": verify_error, "tls_version": version,
                "cipher": cipher[0] if cipher else None, "der_bytes": len(der or b"")}

    def flat(x):
        return {k: v for rdn in x for (k, v) in rdn}

    not_after = _dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
    not_before = _dt.datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
    days_left = (not_after - _dt.datetime.now(_dt.timezone.utc)).days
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
    base = f"{t.scheme}://{t.host}" + ("" if t.port in (80, 443) else f":{t.port}")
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
        out["robots_disallowed_paths"] = re.findall(r"^[ \t]*Disallow:[ \t]*(\S+)", robots, re.M | re.I)
        out["robots_sitemaps"] = re.findall(r"^[ \t]*Sitemap:[ \t]*(\S+)", robots, re.M | re.I)
    return out


def check_page(t: Target) -> dict:
    final, status, _h, body, _ms, _r = _http_get(t.url)

    def meta(name):
        m = re.search(rf'<meta[^>]+(?:name|property)=["\']{re.escape(name)}["\'][^>]*content=["\']([^"\']*)', body, re.I) \
            or re.search(rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]*(?:name|property)=["\']{re.escape(name)}["\']', body, re.I)
        return html.unescape(m.group(1)) if m else None

    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    links = re.findall(r'<a[^>]+href=["\']([^"\'#]+)', body, re.I)
    host = urllib.parse.urlsplit(final).hostname or t.host
    internal, external = set(), set()
    for href in links:
        absu = urllib.parse.urljoin(final, href)
        h = urllib.parse.urlsplit(absu).hostname
        if not h:
            continue
        (internal if h.endswith(t.registrable_domain) or h == host else external).add(absu)
    social = sorted({u for u in external if re.search(
        r"(twitter|x|facebook|linkedin|instagram|github|youtube|tiktok|mastodon|reddit)\.com", u)})
    return {
        "status": status,
        "title": html.unescape(title.group(1).strip()) if title else None,
        "description": meta("description"),
        "keywords": meta("keywords"),
        "generator": meta("generator"),
        "og:title": meta("og:title"),
        "og:image": meta("og:image"),
        "twitter:site": meta("twitter:site"),
        "language": (re.search(r'<html[^>]+lang=["\']([^"\']+)', body, re.I) or [None, None])[1],
        "internal_links": len(internal),
        "external_links": len(external),
        "social_links": social,
        "external_domains": sorted({urllib.parse.urlsplit(u).hostname for u in external})[:50],
        "emails_on_page": sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", body)))[:25],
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
    found = {}
    for name, (hpats, bpats) in TECH_SIGNATURES.items():
        hits = [p for p in hpats if re.search(p, hdr_blob, re.I)] + [p for p in bpats if re.search(p, body, re.I)]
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


def check_hsts_preload(t: Target) -> dict:
    _f, _s, headers, _b, _ms, _r = _http_get(t.url, method="HEAD")
    hsts = {k.lower(): v for k, v in headers}.get("strict-transport-security")
    if not hsts:
        return {"hsts": "not set", "preload_ready": False}
    max_age = int((re.search(r"max-age=(\d+)", hsts) or [0, 0])[1])
    sub = "includesubdomains" in hsts.lower()
    pre = "preload" in hsts.lower()
    return {"header": hsts, "max_age_days": max_age // 86400, "includeSubDomains": sub, "preload_directive": pre,
            "preload_ready": max_age >= 31536000 and sub and pre}


def check_wayback(t: Target) -> dict:
    _f, _s, _h, body, _ms, _r = _http_get(
        f"https://archive.org/wayback/available?url={urllib.parse.quote(t.host)}")
    data = json.loads(body).get("archived_snapshots", {}).get("closest")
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
