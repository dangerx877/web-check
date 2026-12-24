"""Cookie security flags (Secure, HttpOnly, SameSite, prefixes, scope, lifetime)."""

from __future__ import annotations

import email.utils
import re
import time
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

MDN_COOKIE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"
OWASP_SESSION = "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"

SESSION_RE = re.compile(
    r"(sess|login|sid$|^sid|token|auth|jwt|phpsessid|jsessionid|asp\.net_sessionid|aspxauth|connect\.sid|"
    r"laravel_session|_session$|remember)", re.IGNORECASE)
# CSRF tokens are meant to be readable by JavaScript (double-submit pattern) - never "session"
NOT_SESSION_RE = re.compile(r"(csrf|xsrf)", re.IGNORECASE)
ANTICSRF_RE = re.compile(r"(csrf|xsrf)", re.IGNORECASE)
ONE_YEAR = 365 * 86400
MAX_COOKIE_BYTES = 4096        # browsers drop cookies whose name + value exceed this (RFC 6265bis 5.6)


def is_session_cookie(name: str) -> bool:
    return bool(SESSION_RE.search(name or "")) and not NOT_SESSION_RE.search(name or "")


def parse_set_cookie(raw: str) -> dict[str, Any] | None:
    """Parse one Set-Cookie header value (RFC 6265bis 5.6). Returns None if it has no name=value pair.

    Attribute names are case-insensitive and the LAST occurrence of an attribute wins. Secure,
    HttpOnly and Partitioned are flags: they apply even when written with a value ("Secure=true")."""
    raw = (raw or "")[:8192]
    parts = [p.strip() for p in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    name = name.strip()
    if not name:
        return None
    attrs: dict[str, str] = {}
    flags: set[str] = set()
    for p in parts[1:]:
        if not p:
            continue
        k, eq, v = p.partition("=")
        k = k.strip().lower()
        if k in ("secure", "httponly", "partitioned"):
            flags.add(k)
        elif eq:
            attrs[k] = v.strip()
        else:
            flags.add(k)
    return {"name": name, "value": value.strip(), "attrs": attrs, "flags": sorted(flags), "raw": raw[:500]}


def cookie_lifetime(c: dict[str, Any], now: float | None = None) -> int | None:
    """Seconds until expiry (None = session cookie). Max-Age wins over Expires; an invalid
    Max-Age is ignored (falls back to Expires) like browsers do."""
    now = now or time.time()
    attrs = c["attrs"]
    ma = attrs.get("max-age", "")
    if re.fullmatch(r"-?\d{1,18}", ma):
        return int(ma)
    if "expires" in attrs:
        try:
            dt = email.utils.parsedate_to_datetime(attrs["expires"])
            return int(dt.timestamp() - now)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
    return None


def analyze_cookies(cookies: list[dict[str, Any]], https: bool, host: str = "") -> list[dict[str, Any]]:
    """Return one analysis dict per cookie with booleans and a list of issues."""
    out = []
    for c in cookies:
        flags, attrs = set(c["flags"]), c["attrs"]
        secure = "secure" in flags
        httponly = "httponly" in flags
        samesite = attrs.get("samesite", "").lower()
        if "samesite" in flags:                 # "SameSite" without a value
            samesite = "(empty)"
        issues: list[str] = []
        samesite_invalid = False
        if samesite and samesite not in ("strict", "lax", "none"):
            samesite_invalid = True
            issues.append(f"invalid SameSite value {attrs.get('samesite', '')!r} (browsers fall back to "
                          "their default)")
        elif samesite == "none" and not secure:
            samesite_invalid = True
            issues.append("SameSite=None without Secure (rejected by modern browsers)")
        name = c["name"]
        lname = name.lower()
        domain = attrs.get("domain", "").lstrip(".").lower()
        path = attrs.get("path", "")
        # RFC 6265bis: prefixes are matched case-insensitively
        if lname.startswith("__host-") and (not secure or path != "/" or "domain" in attrs):
            issues.append("__Host- prefix requires Secure, Path=/ and no Domain (browsers reject the cookie)")
        if lname.startswith("__secure-") and not secure:
            issues.append("__Secure- prefix requires Secure (browsers reject the cookie)")
        if lname.startswith(("__host-", "__secure-")) and not https:
            issues.append("prefixed cookies are only accepted from https:// pages")
        if secure and not https:
            issues.append("Secure cookie set by an http:// page (ignored by modern browsers)")
        if "partitioned" in flags and not secure:
            issues.append("Partitioned requires Secure (browsers reject the cookie)")
        if len(name) + len(c.get("value", "")) > MAX_COOKIE_BYTES:
            issues.append("name + value larger than 4096 bytes (browsers drop the cookie)")
        domain_mismatch = bool(domain and host and domain != host and not host.endswith("." + domain))
        if domain_mismatch:
            issues.append(f"Domain={domain} does not match the host {host} (browsers reject the cookie)")
        # Any Domain attribute (even the host itself) makes the cookie visible to every subdomain
        broad_domain = bool(domain and host and not domain_mismatch)
        if broad_domain:
            issues.append(f"Domain={domain} shares the cookie with every subdomain of {domain}")
        life = cookie_lifetime(c)
        deleted = life is not None and life <= 0
        long_lived = life is not None and life > ONE_YEAR
        sess = is_session_cookie(name)
        out.append({"name": name, "session": sess, "anticsrf": bool(ANTICSRF_RE.search(name)),
                    "secure": secure, "httponly": httponly,
                    "samesite": samesite, "samesite_invalid": samesite_invalid, "domain": domain or None,
                    "path": path or None, "lifetime_s": life, "long_lived": long_lived, "deleted": deleted,
                    "broad_domain": broad_domain, "issues": issues, "raw": c["raw"]})
    return out


@register
class Cookies(BaseModule):
    name = "cookies"
    label = "Cookie Security"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    description = "Checks Secure, HttpOnly, SameSite, cookie prefixes, domain scope and lifetime of cookies."
    order = 20

    def run(self):
        r = self.ctx.main_page()
        https = r.url.startswith("https://")
        parsed = [p for p in (parse_set_cookie(c) for c in r.cookies_raw) if p]
        if not parsed:
            return {"cookies": [], "count": 0, "note": "No cookies set by the main page."
                    + (" (only the final response of the redirect chain is inspected)" if r.history else "")}
        info = analyze_cookies(parsed, https, self.ctx.target.host)
        for c in info:
            if not c["deleted"]:       # a cookie being deleted (logout) is not a live cookie
                self._findings(c, https)
        return {"count": len(info), "https": https,
                "deleted": [c["name"] for c in info if c["deleted"]],
                "cookies": [{k: v for k, v in c.items() if k != "raw"} for c in info]}

    def _findings(self, c: dict[str, Any], https: bool):
        n = c["name"]
        ev = f"Set-Cookie: {_mask_value(c['raw'])}"
        if c["session"]:
            if not c["httponly"]:
                self.add(f"Session cookie '{n}' without HttpOnly", Severity.MEDIUM,
                         "The session cookie is readable from JavaScript, so any XSS can steal the session.",
                         evidence=ev, recommendation="Set the HttpOnly attribute on session cookies.",
                         references=[MDN_COOKIE, OWASP_SESSION, "https://cwe.mitre.org/data/definitions/1004.html"])
            if not c["secure"]:
                self.add(f"Session cookie '{n}' without Secure", Severity.MEDIUM if https else Severity.LOW,
                         "The cookie can be sent over unencrypted HTTP and intercepted."
                         + ("" if https else " The site itself is served over plain HTTP, so the whole session "
                                             "is exposed to network attackers."),
                         evidence=ev, recommendation="Serve the site over HTTPS only and set Secure on the cookie.",
                         references=[MDN_COOKIE, "https://cwe.mitre.org/data/definitions/614.html"])
        elif https and not c["secure"]:
            self.add(f"Cookie '{n}' without Secure", Severity.LOW,
                     "The cookie may be sent over unencrypted connections.", evidence=ev,
                     recommendation="Set the Secure attribute on all cookies of an HTTPS site.",
                     references=[MDN_COOKIE, "https://cwe.mitre.org/data/definitions/614.html"])
        if c["samesite_invalid"]:
            self.add(f"Cookie '{n}' has an invalid SameSite attribute", Severity.LOW,
                     "; ".join(i for i in c["issues"] if "SameSite" in i), evidence=ev,
                     recommendation="Use SameSite=Lax or Strict; SameSite=None requires Secure.",
                     references=[MDN_COOKIE + "#samesitesamesite-value"])
        elif not c["samesite"] and c["session"]:
            self.add(f"Session cookie '{n}' without SameSite", Severity.LOW,
                     "Without an explicit SameSite attribute the cookie relies on browser defaults (Lax in "
                     "Chromium, not in all browsers) for CSRF protection.", evidence=ev,
                     recommendation="Set SameSite=Lax (or Strict) explicitly.",
                     references=[MDN_COOKIE + "#samesitesamesite-value",
                                 "https://owasp.org/www-community/SameSite"])
        elif c["anticsrf"] and not c["samesite"]:
            self.add(f"Anti-CSRF cookie '{n}' without SameSite", Severity.LOW,
                     "Anti-CSRF tokens should carry an explicit SameSite attribute (Mozilla Observatory "
                     "cookies test).", evidence=ev,
                     recommendation="Set SameSite=Strict or Lax on the anti-CSRF cookie.",
                     references=[MDN_COOKIE + "#samesitesamesite-value",
                                 "https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring"])
        prefix_issues = [i for i in c["issues"] if "prefix" in i]
        if prefix_issues:
            self.add(f"Cookie '{n}' violates its name prefix rules", Severity.LOW, "; ".join(prefix_issues),
                     evidence=ev, recommendation="Fix the attributes so browsers accept the prefixed cookie.",
                     references=[MDN_COOKIE + "#cookie_prefixes"])
        rejected = [i for i in c["issues"] if "prefix" not in i and "SameSite" not in i and ("reject" in i or "drop" in i
                                                                    or "ignored by" in i)]
        if rejected:
            self.add(f"Cookie '{n}' will be rejected by browsers", Severity.INFO, "; ".join(rejected),
                     evidence=ev, recommendation="Fix the cookie attributes so browsers store the cookie.",
                     references=[MDN_COOKIE])
        if c["session"] and c["broad_domain"]:
            self.add(f"Session cookie '{n}' scoped to the parent domain", Severity.LOW,
                     f"Domain={c['domain']} sends the session cookie to every subdomain; a compromised or "
                     "taken-over subdomain can read it.", evidence=ev,
                     recommendation="Omit the Domain attribute (host-only cookie) or use the __Host- prefix.",
                     references=[MDN_COOKIE + "#domaindomain-value"])
        if c["session"] and c["long_lived"]:
            self.add(f"Session cookie '{n}' has a very long lifetime", Severity.LOW,
                     f"Expires in about {c['lifetime_s'] // 86400} days; stolen sessions remain valid for long.",
                     evidence=ev, recommendation="Keep session lifetimes short and rotate on login.",
                     references=[OWASP_SESSION])


def _mask_value(raw: str) -> str:
    name, eq, rest = raw.partition("=")
    if not eq:
        return raw
    value, sep, attrs = rest.partition(";")
    v = value.strip()
    masked = v[:4] + ("…" if len(v) > 4 else "")
    return f"{name}={masked}{sep}{attrs}"


__all__ = ["Cookies", "analyze_cookies", "is_session_cookie", "parse_set_cookie"]
