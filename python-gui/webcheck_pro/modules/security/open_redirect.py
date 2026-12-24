"""Open redirect detection on links that carry redirect-like query parameters."""

from __future__ import annotations

import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import main_page_parsed, rand_token, resolve, safe_request, same_origin

REDIRECT_PARAMS = {"url", "next", "redirect", "redirect_uri", "redirect_url", "redirecturl", "return",
                   "returnto", "return_to", "returnurl", "continue", "dest", "destination", "goto", "r", "u",
                   "target", "out", "view", "to", "forward", "callback_url"}
MAX_ENDPOINTS = 5
CANARY_HOST = "example.org"


def find_candidates(page, base: str, limit: int = MAX_ENDPOINTS) -> list[tuple[str, str]]:
    """[(url, param)] for same-origin links with a redirect-like parameter (deduped by path+param)."""
    seen, out = set(), []
    for t in page.tags:
        if t.name not in ("a", "form", "area", "link"):
            continue
        ref = t.attrs.get("href") or t.attrs.get("action") or ""
        u = resolve(base, ref)
        if not u.startswith(("http://", "https://")) or not same_origin(u, base):
            continue
        p = urllib.parse.urlsplit(u)
        for k, _v in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
            if k.lower() in REDIRECT_PARAMS and (p.path, k) not in seen:
                seen.add((p.path, k))
                out.append((u, k))
        if len(out) >= limit:
            break
    return out[:limit]


def with_param(url: str, param: str, value: str) -> str:
    p = urllib.parse.urlsplit(url)
    q = [(k, value if k == param else v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)]
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(q), ""))


def redirects_to_host(request_url: str, location: str | None, host: str) -> bool:
    if not location:
        return False
    dest = resolve(request_url, location.strip())
    return (urllib.parse.urlsplit(dest).hostname or "").lower() == host


@register
class OpenRedirect(BaseModule):
    name = "open_redirect"
    label = "Open Redirect"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = "Replaces redirect-like parameters on linked endpoints with an external URL and checks Location."
    order = 110

    def run(self):
        r, page = main_page_parsed(self.ctx)
        cands = find_candidates(page, r.url)
        tested = []
        for url, param in cands:
            canary = f"wcp-{rand_token(8)}"
            for variant, value in (("absolute", f"https://{CANARY_HOST}/{canary}"),
                                   ("protocol-relative", f"//{CANARY_HOST}/{canary}")):
                self.ctx.check_cancelled()
                test_url = with_param(url, param, value)
                resp = safe_request(self.ctx, "GET", test_url, follow_redirects=False, max_body=16384)
                if resp is None:
                    continue
                loc = resp.headers.get("location")
                vuln = 300 <= resp.status < 400 and redirects_to_host(test_url, loc, CANARY_HOST)
                tested.append({"url": test_url, "param": param, "variant": variant, "status": resp.status,
                               "location": loc, "vulnerable": vuln})
                if vuln:
                    path = urllib.parse.urlsplit(url).path
                    self.add(f"Open redirect via {path}?{param}=", Severity.MEDIUM,
                             f"The '{param}' parameter redirects to arbitrary external sites ({variant} URL "
                             "accepted). Attackers use this for convincing phishing links and to bypass URL "
                             "allow-lists (e.g. OAuth redirect_uri checks).",
                             evidence=f"GET {test_url} -> {resp.status} Location: {loc}",
                             recommendation="Only redirect to relative paths or an allow-list of hosts; reject "
                                            "absolute and protocol-relative (//host) URLs.",
                             references=["https://cwe.mitre.org/data/definitions/601.html",
                                         "https://cheatsheetseries.owasp.org/cheatsheets/"
                                         "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"])
                    break  # one finding per endpoint
        return {"candidates": [{"url": u, "param": p} for u, p in cands], "tests": tested,
                "note": None if cands else "No links with redirect-like parameters found on the main page."}
