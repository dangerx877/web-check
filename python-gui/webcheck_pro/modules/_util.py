"""Shared helpers for WebCheck Pro modules (owned by the recon modules; safe for any module to import).

Everything here is pure / side-effect free unless it takes a ``ctx`` argument.

    parse_html(html)            -> dict   bounded HTML extraction (title, meta, links, scripts, forms, ...)
    main_page_html(ctx)         -> dict   parse_html() of ctx.main_page(), cached per scan
    similarity(a, b)            -> float  0..1 difflib ratio on bounded samples
    looks_like_html(text, ct)   -> bool   is this body HTML? (soft-404 detection for .txt/.xml files)
    is_soft404_text(resp)       -> bool   a text file request that came back as an HTML page / non-200
    host_of(url)                -> str    lower-case hostname of a URL ('' if none)
    is_same_site(host, apex)    -> bool   host == apex or host endswith .apex
    resolve_url(base, href)     -> str    urljoin, '' for javascript:/data: etc.
    fetch_json(ctx, url, ...)   -> Any    GET + json with retry/backoff (third-party APIs)
    parse_json_body(bytes, ct)  -> Any    RFC 8259 JSON decoding of a response body
    retry_after(header, cap)    -> float | None  parsed Retry-After
    require_domain(ctx)         -> None   raise Skip for IP targets
    parse_iso_date(s)           -> datetime | None (UTC aware)
    parse_x509(der)             -> dict   certificate summary via cryptography
"""

from __future__ import annotations

import datetime as dt
import difflib
import json
import re
import time
import urllib.parse
from .._vendor.cpython_html import HTMLParser  # fixed tokenizer on every Python, see _vendor/cpython_html
from typing import Any

from webcheck_pro.core.module import Skip

MAX_HTML = 1_500_000          # characters parsed from any page
MAX_ITEMS = 500               # per list in parse_html output
MAX_INLINE_SCRIPT = 20_000    # characters kept per inline script (for signature matching)


# --------------------------------------------------------------------------- HTML --
class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.lang = ""
        self.metas: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []           # <a href>
        self.link_tags: list[dict[str, str]] = []       # <link rel href>
        self.scripts: list[dict[str, Any]] = []         # {"src", "integrity", "crossorigin"}
        self.inline_scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.iframes: list[str] = []
        self.images: list[str] = []
        self.headings: list[dict[str, str]] = []
        self.comments: list[str] = []
        self.text_parts: list[str] = []
        self._text_len = 0
        self._stack_skip = 0                            # inside <script>/<style>
        self._cur_heading: dict[str, str] | None = None
        self._cur_link: dict[str, str] | None = None
        self._cur_script: list[str] | None = None
        self._cur_form: dict[str, Any] | None = None

    @staticmethod
    def _attrs(attrs) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in attrs[:50]:
            if k and k not in out:
                out[k.lower()] = (v or "")[:2000]
        return out

    def handle_starttag(self, tag, attrs):
        a = self._attrs(attrs)
        t = tag.lower()
        if t == "html" and not self.lang:
            self.lang = a.get("lang", "")[:20]
        elif t == "title" and not self.title:
            self._in_title = True
        elif t == "meta" and len(self.metas) < MAX_ITEMS:
            self.metas.append(a)
        elif t == "a" and len(self.links) < MAX_ITEMS * 4:
            if "href" in a:
                self._cur_link = {"href": a["href"], "text": "", "rel": a.get("rel", "")}
                self.links.append(self._cur_link)
        elif t == "link" and len(self.link_tags) < MAX_ITEMS:
            self.link_tags.append(a)
        elif t == "script":
            self._stack_skip += 1
            if a.get("src"):
                if len(self.scripts) < MAX_ITEMS:
                    self.scripts.append({"src": a["src"], "integrity": a.get("integrity", ""),
                                         "crossorigin": a.get("crossorigin", ""), "type": a.get("type", "")})
            else:
                self._cur_script = []
        elif t == "style":
            self._stack_skip += 1
        elif t == "form" and len(self.forms) < 100:
            self._cur_form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                              "inputs": [], "has_password": False}
            self.forms.append(self._cur_form)
        elif t in ("input", "textarea", "select") and self._cur_form is not None:
            itype = (a.get("type") or ("text" if t == "input" else t)).lower()
            if len(self._cur_form["inputs"]) < 50:
                self._cur_form["inputs"].append({"name": a.get("name", ""), "type": itype})
            if itype == "password":
                self._cur_form["has_password"] = True
        elif t == "iframe" and len(self.iframes) < 100:
            self.iframes.append(a.get("src", ""))
        elif t == "img" and len(self.images) < MAX_ITEMS:
            if a.get("src"):
                self.images.append(a["src"])
        elif t in ("h1", "h2", "h3") and len(self.headings) < 100:
            self._cur_heading = {"tag": t, "text": ""}
            self.headings.append(self._cur_heading)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() in ("script", "style"):
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t in ("script", "style"):
            self._stack_skip = max(0, self._stack_skip - 1)
            if t == "script" and self._cur_script is not None:
                if len(self.inline_scripts) < 200:
                    self.inline_scripts.append("".join(self._cur_script)[:MAX_INLINE_SCRIPT])
                self._cur_script = None
        elif t == "a":
            self._cur_link = None
        elif t == "form":
            self._cur_form = None
        elif t in ("h1", "h2", "h3"):
            self._cur_heading = None

    def handle_data(self, data):
        if self._cur_script is not None:
            if sum(len(x) for x in self._cur_script[-3:]) < MAX_INLINE_SCRIPT:
                self._cur_script.append(data)
            return
        if self._stack_skip:
            return
        if self._in_title and len(self.title) < 1000:
            self.title += data
        if self._cur_link is not None and len(self._cur_link["text"]) < 200:
            self._cur_link["text"] += data
        if self._cur_heading is not None and len(self._cur_heading["text"]) < 300:
            self._cur_heading["text"] += data
        if self._text_len < 300_000:
            self.text_parts.append(data)
            self._text_len += len(data)

    def handle_comment(self, data):
        if len(self.comments) < 200:
            self.comments.append(data[:500])


def _clean(s: str) -> str:
    return " ".join(s.split())


def parse_html(html: str) -> dict[str, Any]:
    """Extract structured data from (hostile) HTML. Bounded in size and item counts; never raises."""
    p = _PageParser()
    try:
        p.feed((html or "")[:MAX_HTML])
        p.close()
    except Exception:  # noqa: BLE001 - html.parser is lenient, but be safe
        pass
    for lk in p.links:
        lk["text"] = _clean(lk["text"])[:200]
    for h in p.headings:
        h["text"] = _clean(h["text"])[:300]
    metas = p.metas
    meta: dict[str, str] = {}
    for m in metas:
        key = (m.get("name") or m.get("property") or m.get("http-equiv") or m.get("itemprop") or "").lower()
        if key and key not in meta and "content" in m:
            meta[key] = m["content"][:1000]
        if "charset" in m and "charset" not in meta:
            meta["charset"] = m["charset"][:40]
    return {
        "title": _clean(p.title)[:500],
        "lang": p.lang,
        "meta": meta,
        "metas": metas,
        "links": p.links,
        "link_tags": p.link_tags,
        "scripts": p.scripts,
        "inline_scripts": p.inline_scripts,
        "forms": p.forms,
        "iframes": p.iframes,
        "images": p.images,
        "headings": p.headings,
        "comments": p.comments,
        "text": _clean(" ".join(p.text_parts))[:300_000],
    }


def main_page_html(ctx) -> dict[str, Any]:
    """parse_html() of the main page, computed once per scan."""
    return ctx.memo("main_page_html", lambda: parse_html(ctx.main_page().text))


# --------------------------------------------------------------------------- URLs --
_NON_HTTP = ("javascript:", "data:", "mailto:", "tel:", "about:", "#", "blob:", "vbscript:")


def resolve_url(base: str, href: str) -> str:
    href = (href or "").strip()
    if not href or href.lower().startswith(_NON_HTTP):
        return ""
    try:
        return urllib.parse.urljoin(base, href)
    except ValueError:
        return ""


def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def is_same_site(host: str, apex: str) -> bool:
    host, apex = host.lower().rstrip("."), apex.lower().rstrip(".")
    return bool(host) and (host == apex or host.endswith("." + apex))


# --------------------------------------------------------------------- similarity --
def similarity(a: str | bytes, b: str | bytes, sample: int = 5000) -> float:
    """difflib ratio of the first `sample` characters (bounded cost). 1.0 = identical."""
    if isinstance(a, bytes):
        a = a.decode("utf-8", "replace")
    if isinstance(b, bytes):
        b = b.decode("utf-8", "replace")
    a, b = (a or "")[:sample], (b or "")[:sample]
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    if sm.real_quick_ratio() < 0.5:
        return sm.real_quick_ratio()
    return sm.ratio()


_HTML_START = re.compile(r"^\s*(?:<!--.{0,200}?-->\s*)?<(?:!doctype\s+html|html|head|body|script|div|meta|title)\b",
                         re.I | re.S)


def looks_like_html(text: str, content_type: str = "") -> bool:
    """True if a body looks like an HTML page (used to reject soft-404s for .txt/.xml/.json files)."""
    if "html" in (content_type or "").lower():
        return True
    return bool(_HTML_START.match((text or "")[:1000]))


def is_soft404_text(resp) -> bool:
    """For a request of a plain-text resource: True if it is missing or a disguised HTML page."""
    if resp is None or resp.status != 200:
        return True
    return looks_like_html(resp.text, resp.headers.get("content-type", ""))


# ------------------------------------------------------------------- third-party --
def fetch_json(ctx, url: str, *, tries: int = 1, backoff: float = 2.0, headers: dict | None = None,
               ok_statuses: tuple[int, ...] = (200,), max_body: int = 5_000_000) -> Any:
    """GET a JSON API with retries on 429/5xx/network errors (exponential backoff; a server's Retry-After
    is honoured up to 30 s). Raises RuntimeError with a clean message. Cancellation and scope refusals
    are never retried."""
    from webcheck_pro.core.context import BlockedRequest, RequestBudgetExceeded, ScanCancelled
    hdrs = {"Accept": "application/json"}
    hdrs.update(headers or {})
    last = ""
    wait: float | None = None
    for attempt in range(max(1, tries)):
        ctx.check_cancelled()
        if attempt:
            _sleep(ctx, wait if wait is not None else backoff * (2 ** (attempt - 1)))
        wait = None
        try:
            # third-party APIs: always verify TLS, even when the user disabled verification for the target
            r = ctx.get(url, headers=hdrs, max_body=max_body, verify=True)
        except ScanCancelled:
            raise
        except (BlockedRequest, RequestBudgetExceeded) as e:
            raise RuntimeError(f"{host_of(url)}: {e}") from None
        except Exception as e:  # noqa: BLE001
            last = f"{type(e).__name__}: {e}"[:200]
            continue
        if r.status in ok_statuses:
            content = getattr(r, "content", None)
            if not isinstance(content, (bytes, bytearray)):      # duck-typed responses: use .text
                content = str(getattr(r, "text", "") or "").encode("utf-8")
            headers = getattr(r, "headers", None) or {}
            return parse_json_body(bytes(content), headers.get("content-type", ""), host_of(url))
        last = f"HTTP {r.status}"
        if r.status not in (429, 500, 502, 503, 504):
            break
        wait = retry_after(r.headers.get("retry-after"), cap=30.0)
    raise RuntimeError(f"{host_of(url)}: {last}")


def parse_json_body(content: bytes, content_type: str = "", source: str = "server") -> Any:
    """Decode a JSON body: UTF-8 per RFC 8259 (BOM tolerated) unless the Content-Type names another
    charset. None for an empty body; RuntimeError for invalid or hostile (deeply nested) JSON."""
    charset = ""
    for part in (content_type or "").split(";")[1:]:
        k, _, v = part.strip().partition("=")
        if k.strip().lower() == "charset":
            charset = v.strip().strip("\"'")
    try:
        text = content.decode(charset or "utf-8-sig", errors="replace")
    except LookupError:
        text = content.decode("utf-8-sig", errors="replace")
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):   # RecursionError: hostile deeply-nested JSON
        raise RuntimeError(f"{source} returned invalid JSON") from None


def retry_after(value: str | None, cap: float = 30.0) -> float | None:
    """Seconds to wait from a Retry-After header (delta-seconds or HTTP-date), capped; None if absent."""
    from webcheck_pro.core.context import _retry_after_seconds
    return _retry_after_seconds(value, cap)


def _sleep(ctx, seconds: float) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        ctx.check_cancelled()
        time.sleep(min(0.2, max(0.0, end - time.monotonic())))


polite_sleep = _sleep


def require_domain(ctx, what: str = "this check") -> None:
    if ctx.target.is_ip:
        raise Skip(f"{what} needs a domain name, target is an IP address")
    if ctx.target.host == "localhost" or "." not in ctx.target.host:
        raise Skip(f"{what} needs a public domain name")


# ------------------------------------------------------------------------ dates --
def parse_iso_date(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    s = str(s).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    for cand in (s, s[:19], s[:10]):
        try:
            d = dt.datetime.fromisoformat(cand)
        except ValueError:
            continue
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    for fmt in ("%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d", "%a %b %d %H:%M:%S %Y"):
        try:
            return dt.datetime.strptime(s[:24], fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


# ------------------------------------------------------------------------- x509 --
def _name_attr(name, oid) -> str:
    try:
        vals = name.get_attributes_for_oid(oid)
        return str(vals[0].value) if vals else ""
    except Exception:  # noqa: BLE001
        return ""


def _spki_oid(cert) -> str:
    """Dotted OID of the certificate's public-key algorithm, best effort."""
    try:
        return str(cert.public_key_algorithm_oid.dotted_string)
    except Exception:  # noqa: BLE001 - older cryptography or undecodable SPKI
        return "unknown"


def parse_x509(der: bytes, now: dt.datetime | None = None) -> dict[str, Any]:
    """Summarise a DER certificate (subject, issuer, SANs, validity, key, signature, SCTs, OCSP/CRL)."""
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    from cryptography.x509.oid import ExtensionOID, NameOID, AuthorityInformationAccessOID

    cert = x509.load_der_x509_certificate(der)
    now = now or dt.datetime.now(dt.timezone.utc)
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc

    def ext(oid):
        try:
            return cert.extensions.get_extension_for_oid(oid).value
        except x509.ExtensionNotFound:
            return None
        except Exception:  # noqa: BLE001 - malformed extension
            return None

    sans: list[str] = []
    ip_sans: list[str] = []
    san = ext(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    if san is not None:
        sans = [str(n) for n in san.get_values_for_type(x509.DNSName)][:500]
        ip_sans = [str(n) for n in san.get_values_for_type(x509.IPAddress)][:50]

    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        key = None                          # unknown curve / key algorithm: keep the rest of the report
    if key is None:
        key_type, key_size = f"unsupported ({_spki_oid(cert)})", None
    elif isinstance(key, rsa.RSAPublicKey):
        key_type, key_size = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_size = f"EC ({key.curve.name})", key.curve.key_size
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_type, key_size = "Ed25519", 256
    elif isinstance(key, ed448.Ed448PublicKey):
        key_type, key_size = "Ed448", 456
    elif isinstance(key, dsa.DSAPublicKey):
        key_type, key_size = "DSA", key.key_size
    else:
        key_type, key_size = type(key).__name__, None

    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    except Exception:  # noqa: BLE001
        sig_hash = None
    try:
        sig_alg = cert.signature_algorithm_oid._name  # noqa: SLF001 - human-readable name
    except Exception:  # noqa: BLE001
        sig_alg = cert.signature_algorithm_oid.dotted_string

    scts = ext(ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS)
    ocsp, ca_issuers, crls = [], [], []
    aia = ext(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
    if aia is not None:
        for d in aia:
            loc = getattr(d.access_location, "value", "")
            if d.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp.append(str(loc))
            elif d.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                ca_issuers.append(str(loc))
    cdp = ext(ExtensionOID.CRL_DISTRIBUTION_POINTS)
    if cdp is not None:
        for dp in cdp:
            for n in dp.full_name or []:
                crls.append(str(getattr(n, "value", n)))
    bc = ext(ExtensionOID.BASIC_CONSTRAINTS)

    self_signed = cert.issuer == cert.subject
    try:
        sha256 = cert.fingerprint(hashes.SHA256()).hex(":")
    except Exception:  # noqa: BLE001
        sha256 = ""

    return {
        "subject": cert.subject.rfc4514_string(),
        "common_name": _name_attr(cert.subject, NameOID.COMMON_NAME),
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_cn": _name_attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "sans": sans,
        "ip_sans": ip_sans,
        "serial": format(cert.serial_number, "X"),
        "version": cert.version.name,
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "days_remaining": (na - now).days,
        "expired": na < now,
        "not_yet_valid": nb > now,
        "key_type": key_type,
        "key_size": key_size,
        "signature_algorithm": sig_alg,
        "signature_hash": sig_hash,
        "sct_count": len(list(scts)) if scts is not None else 0,
        "ocsp_urls": ocsp,
        "ca_issuers": ca_issuers,
        "crl_urls": crls[:10],
        "is_ca": bool(bc.ca) if bc is not None else False,
        "self_signed": self_signed,
        "wildcard": any(s.startswith("*.") for s in sans) or _name_attr(cert.subject, NameOID.COMMON_NAME).startswith("*."),
        "sha256_fingerprint": sha256,
    }
