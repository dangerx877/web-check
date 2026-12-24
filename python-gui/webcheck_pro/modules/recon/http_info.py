"""Reference module: HTTP response overview (status, chain, timing, protocol, compression, caching).

Protocol support: the scanner's HTTP client speaks HTTP/1.1, so ``http_version`` alone says nothing about
HTTP/2. HTTP/2 support is read from the TLS ALPN negotiation (one handshake to the target, no HTTP request)
and HTTP/3 from the ``Alt-Svc`` advertisement (RFC 7838 / RFC 9114).
"""

from __future__ import annotations

import re
import socket
import ssl
import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

_SENSITIVE_HEADERS = ("set-cookie", "authorization", "proxy-authorization", "cookie")
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
_ALT_SVC_ENTRY = re.compile(r"""^\s*([!#$%&'*+.^_`|~0-9A-Za-z-]{1,32})\s*=\s*"([^"]{0,300})"(.{0,300})$""")
_CDN_CACHE_HEADERS = ("x-cache", "cf-cache-status", "x-cache-status", "x-proxy-cache", "cdn-cache-control",
                      "x-served-by", "x-vercel-cache", "x-nf-request-id", "akamai-cache-status")


def parse_server_timing(value: str | None, limit: int = 20) -> list[dict]:
    """``Server-Timing: db;dur=53, app;dur=47.2;desc="App"`` -> [{'name','dur','desc'}] (W3C Server Timing)."""
    out: list[dict] = []
    for metric in (value or "")[:4000].split(",")[:limit]:
        parts = [p.strip() for p in metric.split(";")[:10]]
        if not parts or not _TOKEN.match(parts[0] or ""):
            continue
        m: dict = {"name": parts[0], "dur": None, "desc": None}
        for p in parts[1:]:
            k, _, v = p.partition("=")
            k, v = k.strip().lower(), v.strip().strip('"')[:120]
            if k == "dur":
                try:
                    m["dur"] = float(v)
                except ValueError:
                    pass
            elif k == "desc":
                m["desc"] = v
        out.append(m)
    return out


def parse_alt_svc(value: str | None) -> list[dict]:
    """``Alt-Svc: h3=":443"; ma=86400, h3-29=":443"`` -> [{'protocol','authority','max_age'}]."""
    out: list[dict] = []
    v = (value or "").strip()[:2000]
    if not v or v.lower() == "clear":
        return out
    for entry in v.split(",")[:20]:
        m = _ALT_SVC_ENTRY.match(entry)
        if not m:
            continue
        ma = re.search(r"\bma\s*=\s*(\d{1,10})", m.group(3))
        out.append({"protocol": urllib.parse.unquote(m.group(1))[:32], "authority": m.group(2)[:100],
                    "max_age": int(ma.group(1)) if ma else None})
    return out


def analyse_response(headers, body_len: int, max_body: int | None = None) -> dict:
    """Pure summary of protocol-level response features from the headers."""
    get = headers.get
    enc = (get("content-encoding") or "").strip().lower()
    vary = [v.strip().lower() for v in (get("vary") or "").split(",") if v.strip()][:20]
    alt = parse_alt_svc(get("alt-svc"))
    cl = get("content-length")
    declared = int(cl) if cl and cl.strip().isdigit() else None
    cache = {"cache_control": get("cache-control"), "expires": get("expires"), "age": get("age"),
             "etag": bool(get("etag")), "last_modified": get("last-modified"),
             "cdn": {h: get(h)[:100] for h in _CDN_CACHE_HEADERS if get(h)}}
    return {
        "compression": {"content_encoding": enc or None, "compressed": bool(enc and enc != "identity"),
                        "vary_accept_encoding": "accept-encoding" in vary,
                        "note": "scanner advertises only gzip and deflate; br/zstd support is not measured"},
        "http3_advertised": any(a["protocol"].lower().startswith("h3") for a in alt),
        "alt_svc": alt,
        "server_timing": parse_server_timing(get("server-timing")),
        "timing_allow_origin": get("timing-allow-origin"),
        "caching": cache,
        "server": get("server"),
        "via": get("via"),
        "content_length_declared": declared,
        "body_truncated": bool(max_body and body_len >= max_body),
        "keep_alive": (get("connection") or "keep-alive").lower() != "close",
    }


def alpn_probe(host: str, port: int, timeout: float = 6.0) -> str | None:
    """Negotiate ALPN with the server (h2, http/1.1) and return the selected protocol. Sends no HTTP data.
    Certificate verification is off: only the protocol negotiation is read (ssl_certificate judges trust)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # nosec B501
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host if not _is_ip(host) else None) as s:
            return s.selected_alpn_protocol()


def _is_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


@register
class HttpInfo(BaseModule):
    name = "http_info"
    label = "HTTP Overview"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = ("Status code, redirect chain, response time, HTTP/2 (ALPN) and HTTP/3 (Alt-Svc) support, "
                   "compression, caching, Server-Timing and raw headers.")
    order = 10

    def run(self):
        r = self.ctx.main_page()
        if r.status >= 500:
            self.add(f"Server error on main page (HTTP {r.status})", Severity.LOW,
                     "The main page returned a 5xx status, which may indicate instability or misconfiguration.",
                     evidence=f"GET {self.ctx.target.url} -> {r.status}")
        data = {
            "requested_url": self.ctx.target.url,
            "final_url": r.url,
            "status": r.status,
            "http_version": r.http_version,
            "response_time_ms": r.elapsed_ms,
            "redirect_chain": r.history,
            "content_type": r.headers.get("content-type"),
            "body_bytes": len(r.content),
            "headers": _masked_headers(r.headers),
        }
        data.update(analyse_response(r.headers, len(r.content), self.ctx.config.max_body))
        data["http2"] = self._http2(r.url)
        return data

    def _http2(self, url: str) -> dict:
        try:
            p = urllib.parse.urlsplit(url)
            host, port = p.hostname or "", p.port or 443
        except ValueError:
            return {"supported": None, "error": "bad URL"}
        if p.scheme != "https" or not host:
            return {"supported": None, "note": "HTTP/2 is negotiated over TLS (ALPN); final URL is not HTTPS"}
        try:
            self.ctx.check_scope(url)
            proto = alpn_probe(host, port, timeout=min(6.0, float(self.ctx.config.timeout)))
        except Exception as e:  # noqa: BLE001
            return {"supported": None, "error": f"{type(e).__name__}: {e}"[:150]}
        return {"supported": proto == "h2", "alpn": proto}


def _mask_cookie(raw: str) -> str:
    name, sep, rest = raw.partition("=")
    value, semi, attrs = rest.partition(";")
    v = value.strip()
    return f"{name}{sep}{v[:4]}{'…' if len(v) > 4 else ''}{semi}{attrs}" if sep else raw[:4] + "…"


def _masked_headers(headers) -> dict[str, str]:
    """Raw response headers for display/storage with secret values (session cookies) masked.
    Repeated headers (e.g. several Set-Cookie) are joined instead of silently keeping only the last."""
    out: dict[str, str] = {}
    for k, v in headers.multi_items():
        k = k.lower()
        if k in _SENSITIVE_HEADERS:
            v = _mask_cookie(v)
        out[k] = f"{out[k]}\n{v}" if k in out else v
    return out
