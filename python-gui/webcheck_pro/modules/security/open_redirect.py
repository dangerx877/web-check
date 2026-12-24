"""Open redirect detection on links that carry redirect-like query parameters.

Passive part (every profile): candidate endpoints are collected from same-origin links and forms on the
main page: parameters with a redirect-like name (OWASP / nuclei lists) or whose value already is a URL
or an absolute path.

Active part (authorised scan with the 'active' profile only): each candidate parameter is replaced by a
harmless canary URL on ``example.org`` (RFC 2606 reserved domain) in three spellings (absolute,
protocol-relative and backslash ``/\\host``, which browsers normalise to ``//host``). Redirects are never
followed, so the canary host is never contacted. A finding needs a 3xx ``Location`` header, a
``Refresh`` header or a ``<meta http-equiv=refresh>`` whose *browser-normalised* target host is the canary
host (https://url.spec.whatwg.org/ strips tab/CR/LF and treats ``\\`` like ``/`` for http(s)).
Payload ideas: nuclei-templates ``open-redirect-generic`` (MIT, ProjectDiscovery).
"""

from __future__ import annotations

import re
import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import main_page_parsed, parse_html, rand_token, resolve, safe_request, same_origin

REDIRECT_PARAMS = {"url", "next", "redirect", "redirect_uri", "redirect_url", "redirecturl", "return",
                   "returnto", "return_to", "returnurl", "return_url", "continue", "dest", "destination", "goto",
                   "r", "u", "target", "out", "view", "to", "forward", "callback_url", "redir", "redirect_to",
                   "rurl", "success_url", "next_url", "returnpath", "checkout_url", "go", "service", "back",
                   "backurl"}
MAX_ENDPOINTS = 5
CANARY_HOST = "example.org"
_C0 = "".join(chr(i) for i in range(0x21))          # C0 controls + space (stripped at both ends)
_META_URL_RE = re.compile(r"""^\s*\d*(?:\.\d*)?\s*[;,]?\s*(?:url\s*=\s*)?['"]?([^'"]{0,2000})""", re.I)


def _url_like(value: str) -> bool:
    v = value.strip().lower()
    return v.startswith(("http://", "https://", "//", "/")) and len(v) < 2000


def find_candidates(page, base: str, limit: int = MAX_ENDPOINTS) -> list[tuple[str, str]]:
    """[(url, param)] for same-origin links with a redirect-like parameter (deduped by path+param)."""
    seen, out = set(), []
    for t in page.tags:
        if t.name not in ("a", "form", "area", "link"):
            continue
        if t.name == "form" and t.attrs.get("method", "get").lower() != "get":
            continue
        ref = t.attrs.get("href") or t.attrs.get("action") or ""
        u = resolve(base, ref)
        if not u.startswith(("http://", "https://")) or not same_origin(u, base):
            continue
        p = urllib.parse.urlsplit(u)
        for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
            if (k.lower() in REDIRECT_PARAMS or _url_like(v)) and (p.path, k) not in seen:
                seen.add((p.path, k))
                out.append((u, k))
        if len(out) >= limit:
            break
    return out[:limit]


def with_param(url: str, param: str, value: str) -> str:
    p = urllib.parse.urlsplit(url)
    q = [(k, value if k == param else v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)]
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(q), ""))


def browser_resolve(base: str, location: str) -> str:
    """Resolve a redirect target the way a browser does (WHATWG URL): strip leading/trailing C0 controls
    and spaces, drop tab/CR/LF anywhere, and treat backslashes as slashes for http(s) URLs."""
    loc = (location or "").strip(_C0)
    loc = loc.replace("\t", "").replace("\r", "").replace("\n", "")
    scheme = urllib.parse.urlsplit(base).scheme.lower()
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", loc)
    target_scheme = m.group(1).lower() if m else scheme
    if target_scheme in ("http", "https"):
        loc = loc.replace("\\", "/")
    return resolve(base, loc)


def redirects_to_host(request_url: str, location: str | None, host: str) -> bool:
    if not location:
        return False
    dest = browser_resolve(request_url, location)
    try:
        return (urllib.parse.urlsplit(dest).hostname or "").lower().rstrip(".") == host
    except ValueError:
        return False


def refresh_target(value: str | None) -> str | None:
    """URL part of a Refresh header / meta refresh content ("0; url=https://x/")."""
    if not value:
        return None
    m = _META_URL_RE.match(value[:2100])
    return m.group(1).strip() if m and m.group(1).strip() else None


def meta_refresh_targets(html: str) -> list[str]:
    page = parse_html((html or "")[:65536])
    return [t for t in (refresh_target(v) for v in page.meta_http_equiv("refresh")) if t]


def payloads(canary: str) -> list[tuple[str, str]]:
    return [("absolute", f"https://{CANARY_HOST}/{canary}"),
            ("protocol-relative", f"//{CANARY_HOST}/{canary}"),
            ("backslash", f"/\\{CANARY_HOST}/{canary}")]


def judge(test_url: str, status: int, headers, body: str) -> tuple[str, str] | None:
    """(mechanism, target) if the response sends the browser to the canary host, else None."""
    loc = headers.get("location")
    if 300 <= status < 400 and redirects_to_host(test_url, loc, CANARY_HOST):
        return "Location header", loc
    ref = refresh_target(headers.get("refresh"))
    if ref and redirects_to_host(test_url, ref, CANARY_HOST):
        return "Refresh header", ref
    if status == 200 and CANARY_HOST in (body or "")[:65536]:
        for t in meta_refresh_targets(body):
            if redirects_to_host(test_url, t, CANARY_HOST):
                return "meta refresh", t
    return None


def active_allowed(config) -> bool:
    return bool(getattr(config, "authorized", False)) and \
        getattr(config, "max_level", Intrusiveness.SAFE) >= Intrusiveness.ACTIVE


@register
class OpenRedirect(BaseModule):
    name = "open_redirect"
    label = "Open Redirect"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Finds links with redirect-like parameters; with an authorised active scan replaces them with "
                   "a harmless example.org canary and checks Location / Refresh / meta refresh.")
    order = 110

    def run(self):
        r, page = main_page_parsed(self.ctx)
        cands = find_candidates(page, r.url)
        data = {"candidates": [{"url": u, "param": p} for u, p in cands], "tests": [],
                "active_checks": active_allowed(self.ctx.config),
                "note": None if cands else "No links with redirect-like parameters found on the main page."}
        if cands and not data["active_checks"]:
            data["note"] = ("Candidate redirect parameters were found but not tested: canary probes need an "
                            "authorised scan with the 'active' profile.")
            return data
        tested = data["tests"]
        for url, param in cands:
            canary = f"wcp-{rand_token(8)}"
            for variant, value in payloads(canary):
                self.ctx.check_cancelled()
                test_url = with_param(url, param, value)
                resp = safe_request(self.ctx, "GET", test_url, follow_redirects=False, max_body=65536)
                if resp is None:
                    continue
                hit = judge(test_url, resp.status, resp.headers, resp.text)
                loc = resp.headers.get("location")
                tested.append({"url": test_url, "param": param, "variant": variant, "status": resp.status,
                               "location": loc, "vulnerable": hit is not None,
                               "mechanism": hit[0] if hit else None})
                if hit:
                    path = urllib.parse.urlsplit(url).path
                    self.add(f"Open redirect via {path}?{param}=", Severity.MEDIUM,
                             f"The '{param}' parameter redirects to arbitrary external sites ({variant} URL "
                             f"accepted, via {hit[0]}). Attackers use this for convincing phishing links and to "
                             "bypass URL allow-lists (e.g. OAuth redirect_uri checks).",
                             evidence=f"GET {test_url} -> {resp.status} {hit[0]}: {hit[1][:300]}",
                             recommendation="Only redirect to relative paths or an allow-list of hosts; reject "
                                            "absolute, protocol-relative (//host) and backslash (/\\host) URLs.",
                             references=["https://cwe.mitre.org/data/definitions/601.html",
                                         "https://cheatsheetseries.owasp.org/cheatsheets/"
                                         "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"])
                    break  # one finding per endpoint
        return data
