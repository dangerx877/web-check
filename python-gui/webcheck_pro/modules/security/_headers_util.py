"""Small pure helpers shared by the header / cookie / CORS / mixed-content modules.

* ``header_values``: every value of a header, one entry per header line (like a browser sees them).
* ``registrable_domain`` / ``same_site``: best-effort "site" (eTLD+1) comparison without a full
  Public Suffix List, with the common shared-hosting suffixes treated as public suffixes so that
  ``a.github.io`` and ``b.github.io`` are NOT the same site.
* ``is_potentially_trustworthy_http``: http:// URLs that browsers do not treat as mixed content.
* ``valid_integrity``: whether an ``integrity`` attribute contains metadata browsers can use.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Any

MAX_HEADER_VALUE = 16_384   # never analyse more than this many characters of one header value

# Two-label public suffixes under country codes (co.uk, com.au, ...), as in core.target.
_TWO_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "ltd", "plc", "sch", "nhs", "or", "ne", "go"}
# Common shared-hosting domains from the PSL "private" section: every customer subdomain is its own site.
SHARED_HOSTING_SUFFIXES = frozenset({
    "github.io", "gitlab.io", "herokuapp.com", "herokussl.com", "netlify.app", "netlify.com", "vercel.app",
    "now.sh", "pages.dev", "workers.dev", "cloudfront.net", "azurewebsites.net", "azureedge.net",
    "blob.core.windows.net", "web.core.windows.net", "trafficmanager.net", "cloudapp.net", "appspot.com",
    "firebaseapp.com", "web.app", "blogspot.com", "s3.amazonaws.com", "elasticbeanstalk.com", "amplifyapp.com",
    "onrender.com", "fly.dev", "glitch.me", "repl.co", "wixsite.com", "wordpress.com", "squarespace.com",
    "myshopify.com", "surge.sh", "bitbucket.io", "readthedocs.io", "ngrok.io", "ngrok-free.app",
    "fastly.net", "global.ssl.fastly.net", "akamaihd.net", "rackcdn.com", "googleusercontent.com",
    "storage.googleapis.com", "translate.goog", "r2.dev", "deno.dev", "pythonanywhere.com",
})


def header_values(headers: Any, name: str) -> list[str]:
    """All values of header ``name``, one per header line, each capped at MAX_HEADER_VALUE.

    Works with httpx.Headers (``get_list``), plain dicts and lists of (name, value) pairs."""
    if headers is None:
        return []
    vals: list[str]
    if hasattr(headers, "get_list"):
        vals = list(headers.get_list(name))
    elif isinstance(headers, dict):
        lname = name.lower()
        vals = []
        for k, v in headers.items():
            if str(k).lower() == lname:
                vals.extend(v if isinstance(v, (list, tuple)) else [v])
    else:
        lname = name.lower()
        vals = [v for k, v in headers if str(k).lower() == lname]
    return [str(v)[:MAX_HEADER_VALUE] for v in vals if v is not None]


def split_list(value: str | None) -> list[str]:
    """Split a comma-separated header value (as after HTTP header combining) into trimmed tokens."""
    return [t.strip() for t in (value or "")[:MAX_HEADER_VALUE].split(",") if t.strip()]


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain (eTLD+1) of ``host``; IPs are returned unchanged."""
    host = (host or "").lower().rstrip(".")
    if not host or _is_ip(host):
        return host
    labels = host.split(".")
    for i in range(1, len(labels)):
        suffix = ".".join(labels[i:])
        if suffix in SHARED_HOSTING_SUFFIXES:
            return ".".join(labels[i - 1:])
    if len(labels) >= 3 and labels[-2] in _TWO_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def same_site(url_a: str, url_b: str) -> bool:
    """True when both URLs are on the same registrable domain (scheme ignored, like Observatory)."""
    try:
        ha = urllib.parse.urlsplit(url_a).hostname or ""
        hb = urllib.parse.urlsplit(url_b).hostname or ""
    except ValueError:
        return False
    if not ha or not hb:
        return False
    return registrable_domain(ha) == registrable_domain(hb)


def is_potentially_trustworthy_http(url: str) -> bool:
    """http:// URLs to loopback hosts are 'potentially trustworthy' and never mixed content."""
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


_INTEGRITY_RE = re.compile(r"(sha256|sha384|sha512)-[A-Za-z0-9+/_\-]{20,}={0,2}(\?\S*)?")


def valid_integrity(value: str | None) -> bool:
    """True if at least one token is usable integrity metadata (sha256/384/512 + base64 digest).

    Browsers ignore unknown algorithms (e.g. sha1) and malformed tokens; with no usable token the
    resource is loaded WITHOUT any integrity check."""
    return any(_INTEGRITY_RE.fullmatch(t) for t in (value or "")[:4096].split())
