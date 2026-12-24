"""HTTP security headers graded like the Mozilla HTTP Observatory (see docs/RESEARCH.md).

Scoring follows the current MDN HTTP Observatory (github.com/mdn/mdn-http-observatory, algorithm
version 6): the same test names, results and score modifiers, re-implemented here (no code copied;
that project is MPL-2.0). Where Observatory's simplifications disagree with how browsers behave we
follow the browsers and say so in the result (``note``/``issues``):

* several CSP policies (several headers, comma-separated policies, <meta> tags) are ALL enforced, so
  a property is unsafe only if every policy allows it (Observatory merges them approximately);
* an unknown or malformed CSP directive is ignored by browsers, it does not invalidate the policy;
  a repeated directive is ignored (first wins) and reported, not graded invalid;
* 'strict-dynamic' disables 'unsafe-inline', 'self', host and scheme sources (CSP3 §8.2/8.3);
* X-Frame-Options is evaluated like the HTML standard (duplicate values collapse; conflicting
  values block framing); a permissive ``frame-ancestors`` is not counted as clickjacking protection;
* X-Content-Type-Options uses the first value of the combined header (Fetch "determine nosniff");
* HSTS uses the first header only (RFC 6797 §8.1) and is parsed strictly (a comma instead of ';',
  a repeated directive or a non-numeric max-age make the header invalid, as in Chromium).

Extra checks from Google's CSP Evaluator (Apache-2.0): script hosts known to serve JSONP endpoints
or AngularJS (allowlist bypasses, data in ``_csp_bypass_data``), short nonces, deprecated directives.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import OWASP_HEADERS, main_page_parsed, page_resources, safe_request
from ._csp_bypass_data import ANGULAR_URLS, JSONP_NEEDS_EVAL, JSONP_URLS
from ._headers_util import (
    MAX_HEADER_VALUE,
    header_values,
    same_site,
    split_list,
    valid_integrity,
)
from .cookies import analyze_cookies, parse_set_cookie

MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
OBSERVATORY = "https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring"
CSP_EVALUATOR = "https://csp-evaluator.withgoogle.com/"

FETCH_DIRECTIVES = {"default-src", "script-src", "script-src-elem", "script-src-attr", "style-src",
                    "style-src-elem", "style-src-attr", "img-src", "font-src", "connect-src", "media-src",
                    "object-src", "frame-src", "child-src", "worker-src", "manifest-src", "prefetch-src",
                    "fenced-frame-src"}
KNOWN_DIRECTIVES = FETCH_DIRECTIVES | {
    "base-uri", "form-action", "frame-ancestors", "sandbox", "report-uri", "report-to",
    "upgrade-insecure-requests", "block-all-mixed-content", "require-trusted-types-for", "trusted-types",
    "plugin-types", "navigate-to", "require-sri-for", "referrer", "reflected-xss", "disown-opener",
    "webrtc", "inline-speculation-rules"}
DEPRECATED_DIRECTIVES = {"block-all-mixed-content": "obsolete (mixed content is blocked or upgraded anyway)",
                         "plugin-types": "removed from browsers", "prefetch-src": "removed from the spec",
                         "referrer": "removed; use the Referrer-Policy header",
                         "reflected-xss": "removed; never widely supported",
                         "disown-opener": "never shipped", "navigate-to": "removed from the spec",
                         "require-sri-for": "never shipped in stable browsers"}
META_IGNORED_DIRECTIVES = ("frame-ancestors", "report-uri", "sandbox")   # not honoured in <meta> policies
PASSIVE_DIRECTIVES = ("img-src", "media-src")                            # as in Observatory
# Sources that allow (almost) any script host / scheme. data: is handled like 'unsafe-inline'.
DANGEROUSLY_BROAD = {"*", "http:", "https:", "ftp:", "http://*", "https://*", "http://*.*", "https://*.*"}
NONCE_HASH_PREFIXES = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")
_DIRECTIVE_NAME_RE = re.compile(r"[a-z0-9-]{1,64}")

GRADES = ((100, "A+"), (90, "A"), (85, "A-"), (80, "B+"), (70, "B"), (65, "B-"), (60, "C+"), (50, "C"),
          (45, "C-"), (40, "D+"), (30, "D"), (25, "D-"))
MIN_SCORE_FOR_EXTRA_CREDIT = 90


def grade_for(score: int) -> str:
    for limit, g in GRADES:
        if score >= limit:
            return g
    return "F"


# ------------------------------------------------------------------------------------ CSP --
def split_policies(values: list[str] | str | None) -> list[str]:
    """Split raw CSP header values into serialized policies (commas separate policies, CSP3 §2.2)."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    out = []
    for v in values:
        for part in (v or "")[:MAX_HEADER_VALUE].split(","):
            if part.strip():
                out.append(part.strip())
    return out


def parse_policy(text: str) -> tuple[dict[str, list[str]], list[str]]:
    """Parse ONE serialized policy like a browser (CSP3 "parse a serialized CSP").

    Returns ({directive: [sources]}, warnings). Directive names are lower-cased; a repeated
    directive is ignored (the first wins); names with characters outside [a-z0-9-] are ignored."""
    directives: dict[str, list[str]] = {}
    warnings: list[str] = []
    for part in (text or "")[:MAX_HEADER_VALUE].split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if not _DIRECTIVE_NAME_RE.fullmatch(name):
            warnings.append(f"Invalid directive name {tokens[0][:40]!r} ignored")
            continue
        if name in directives:
            warnings.append(f"Directive {name} repeated: browsers ignore every occurrence after the first")
            continue
        directives[name] = tokens[1:65]   # cap sources per directive for pathological headers
    return directives, warnings


def parse_csp(value: str) -> dict[str, list[str]]:
    """Directives of the first policy in ``value``. Raises ValueError if it has no directives."""
    policies = split_policies(value)
    directives = parse_policy(policies[0])[0] if policies else {}
    if not directives:
        raise ValueError("empty policy")
    return directives


def _lower(sources: list[str] | None) -> list[str] | None:
    return None if sources is None else [s.lower() for s in sources]


def _effective(policy: dict[str, list[str]], directive: str) -> list[str] | None:
    """Source list that governs ``directive`` (with the default-src fallback); None = unrestricted."""
    if directive in policy:
        return policy[directive] or ["'none'"]       # an empty source list means 'none'
    if directive in FETCH_DIRECTIVES and directive != "default-src":
        d = policy.get("default-src")
        return None if d is None else (d or ["'none'"])
    return None


def _has_nonce_or_hash(sources: list[str]) -> bool:
    return any(s.startswith(NONCE_HASH_PREFIXES) for s in sources)


def _evaluate_policy(policy: dict[str, list[str]], https: bool) -> dict[str, Any]:
    """Security properties of one enforced policy (each True = the policy permits the risky thing)."""
    script = _lower(_effective(policy, "script-src"))
    style = _lower(_effective(policy, "style-src"))
    obj = _lower(_effective(policy, "object-src"))
    p: dict[str, Any] = {"script_unrestricted": script is None, "strict_dynamic": False}
    script = script if script is not None else ["*"]
    style = style if style is not None else ["*"]
    obj = obj if obj is not None else ["*"]
    nonce_hash = _has_nonce_or_hash(script)
    strict_dynamic = "'strict-dynamic'" in script
    if strict_dynamic:
        # CSP3: host/scheme sources, 'self' and 'unsafe-inline' are ignored; only nonces/hashes count
        script = [s for s in script if s.startswith("'") and s not in ("'self'", "'unsafe-inline'")]
        p["strict_dynamic"] = True
    p["script_sources"] = script
    p["script_inline"] = ("'unsafe-inline'" in script and not nonce_hash) or "data:" in script
    p["script_broad"] = [s for s in script if s in DANGEROUSLY_BROAD]
    p["object_unsafe"] = any(s in DANGEROUSLY_BROAD for s in obj)
    p["script_eval"] = "'unsafe-eval'" in script
    active: list[str] = list(script)
    for d in FETCH_DIRECTIVES - {"script-src", "default-src", *PASSIVE_DIRECTIVES}:
        active += _lower(policy.get(d)) or []
    active += _lower(policy.get("default-src")) or []
    active += _lower(policy.get("form-action")) or []
    p["insecure_active"] = https and any(s.startswith(("http:", "ftp:")) for s in active)
    passive = [s for d in PASSIVE_DIRECTIVES for s in (_lower(_effective(policy, d)) or [])]
    p["insecure_passive"] = https and any(s.startswith(("http:", "ftp:")) for s in passive)
    style_inline = "'unsafe-inline'" in style and not _has_nonce_or_hash(style)
    p["style_unsafe"] = style_inline or "data:" in style or any(s in DANGEROUSLY_BROAD for s in style)
    p["default_none"] = _lower(policy.get("default-src")) in (["'none'"], [])
    base = _lower(policy.get("base-uri"))
    p["base_uri_open"] = base is None or any(s in DANGEROUSLY_BROAD or s in ("'unsafe-inline'", "data:")
                                             for s in base)
    form = _lower(policy.get("form-action"))
    p["form_action_open"] = form is None or any(s in DANGEROUSLY_BROAD for s in form)
    p["object_open"] = _effective(policy, "object-src") is None or p["object_unsafe"]
    p["nonces"] = [s[7:-1] for s in script if s.startswith("'nonce-") and s.endswith("'")]
    p["uses_nonce_or_hash"] = nonce_hash
    return p


def _parse_host_source(src: str) -> tuple[str | None, str, str | None, str] | None:
    m = re.fullmatch(r"(?:([a-z][a-z0-9+.\-]*)://)?(\*|(?:\*\.)?[a-z0-9\-]+(?:\.[a-z0-9\-]+)*)"
                     r"(?::(\d{1,5}|\*))?(/[^?#\s]*)?", src.lower()[:512])
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3), m.group(4) or ""


def source_allows_url(src: str, url: str) -> bool:
    """Simplified CSP3 host-source matching (§6.7.2.8) of one source expression against an https URL."""
    hs = _parse_host_source(src)
    if hs is None:
        return False
    scheme, host, port, path = hs
    u = urllib.parse.urlsplit(url)
    uhost = (u.hostname or "").lower()
    if scheme and not (scheme == u.scheme or (scheme == "http" and u.scheme == "https")):
        return False
    if host == "*":
        pass
    elif host.startswith("*."):
        if not uhost.endswith(host[1:]):
            return False
    elif host != uhost:
        return False
    if port and port != "*" and int(port) != (u.port or (443 if u.scheme == "https" else 80)):
        return False
    if path:
        upath = urllib.parse.unquote(u.path or "/")
        p = urllib.parse.unquote(path)
        if p.endswith("/"):
            return upath.startswith(p)
        return upath == p
    return True


def _policy_allows_script(p: dict[str, Any], url: str) -> bool:
    if p["script_unrestricted"]:
        return True
    return any(source_allows_url(s, url) for s in p["script_sources"] if not s.startswith("'"))


def find_allowlist_bypasses(evaluated: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Known JSONP / AngularJS URLs (CSP Evaluator data) that every enforced policy allows as script."""
    if not evaluated or any(p["script_unrestricted"] or p["script_broad"] for p in evaluated):
        return []          # already graded as unsafe; a bypass adds nothing
    eval_ok = all(p["script_eval"] for p in evaluated)
    out = []
    for kind, urls in (("JSONP endpoint", JSONP_URLS), ("AngularJS library", ANGULAR_URLS)):
        for ref in urls:
            url = "https:" + ref
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if kind == "JSONP endpoint" and host in JSONP_NEEDS_EVAL and not eval_ok:
                continue
            if all(_policy_allows_script(p, url) for p in evaluated):
                out.append({"kind": kind, "url": url, "host": host})
    seen, uniq = set(), []
    for b in out:                         # one entry per host is enough for the report
        if b["host"] not in seen:
            seen.add(b["host"])
            uniq.append(b)
    return uniq[:20]


def _broad_ancestors(sources: list[str]) -> list[str]:
    return [s for s in sources if s.lower() in DANGEROUSLY_BROAD]


def analyze_csp(value: str | list[str] | None, from_meta: bool = False, https: bool = True,
                meta_values: list[str] | None = None, report_only: bool = False) -> dict[str, Any]:
    """Grade the enforced CSP per Observatory rules.

    ``value``: header value(s) (or the <meta> value(s) when ``from_meta``); ``meta_values``: extra
    <meta> policies enforced together with the header. Returns {result, modifier, pass, issues[],
    missing[], policy, policies, frame_ancestors, bypasses, ...}."""
    out: dict[str, Any] = {"result": "", "modifier": 0, "pass": False, "issues": [], "missing": [],
                           "policy": {}, "policies": [], "frame_ancestors": None, "bypasses": [],
                           "source": "meta" if from_meta else "header"}
    header_texts = [] if from_meta else split_policies(value)
    meta_texts = split_policies(value) if from_meta else split_policies(meta_values)
    out["source"] = "header" if header_texts else ("meta" if meta_texts else out["source"])
    if not header_texts and not meta_texts:
        if report_only:
            out.update(result="csp-not-implemented-but-reporting-enabled", modifier=-25)
            out["issues"].append("Only Content-Security-Policy-Report-Only is set (not enforced)")
        else:
            out.update(result="csp-not-implemented", modifier=-25)
        return out
    policies: list[dict[str, list[str]]] = []
    for text in header_texts:
        d, warn = parse_policy(text)
        out["issues"].extend(warn)
        if d:
            policies.append(d)
            fa = d.get("frame-ancestors")
            if fa is not None:
                fa = fa or ["'none'"]
                prev = out["frame_ancestors"]
                # framing needs every policy's consent: keep the most restrictive (non-broad) list
                if prev is None or (_broad_ancestors(prev) and not _broad_ancestors(fa)):
                    out["frame_ancestors"] = fa
    for text in meta_texts:
        d, warn = parse_policy(text)
        out["issues"].extend(warn)
        for name in META_IGNORED_DIRECTIVES:
            if d.pop(name, None) is not None:
                out["issues"].append(f"{name} is ignored in <meta> policies")
        if d:
            policies.append(d)
    if not policies:
        if header_texts:
            out.update(result="csp-header-invalid", modifier=-25,
                       issues=out["issues"] + ["Invalid policy: no valid directives"])
        else:
            out.update(result="csp-not-implemented", modifier=-25)
        return out
    out["policy"] = policies[0]
    out["policies"] = policies
    if len(policies) > 1:
        out["issues"].append(f"{len(policies)} policies are enforced together (a source must be allowed by all)")
    unknown = sorted({d for pol in policies for d in pol if d not in KNOWN_DIRECTIVES})
    if unknown:
        out["issues"].append(f"Unknown directives ignored: {', '.join(unknown[:10])}")
    deprecated = sorted({d for pol in policies for d in pol if d in DEPRECATED_DIRECTIVES})
    for d in deprecated:
        out["issues"].append(f"Deprecated directive {d}: {DEPRECATED_DIRECTIVES[d]}")

    ev = [_evaluate_policy(pol, https) for pol in policies]
    every = lambda key: all(bool(p[key]) for p in ev)
    script_unrestricted = every("script_unrestricted")
    script_inline = every("script_inline")
    script_broad = every("script_broad")
    obj_unsafe = every("object_unsafe")
    out["strict_dynamic"] = any(p["strict_dynamic"] for p in ev)

    if script_unrestricted:
        out["issues"].append("No script-src / default-src: scripts are unrestricted")
    if script_unrestricted or script_inline or script_broad or obj_unsafe:
        out.update(result="csp-implemented-with-unsafe-inline", modifier=-20)
        if script_inline and not script_unrestricted:
            out["issues"].append("'unsafe-inline' (without nonce/hash) or data: allowed for scripts")
        if script_broad and not script_unrestricted:
            broad = sorted({s for p in ev for s in p["script_broad"]})
            out["issues"].append("Overly broad source in script-src: " + ", ".join(broad))
        if obj_unsafe:
            out["issues"].append("object-src (or its default-src fallback) allows any source")
    elif every("insecure_active"):
        out.update(result="csp-implemented-with-insecure-scheme", modifier=-20)
        out["issues"].append("http:/ftp: source allowed for active content on an HTTPS site")
    elif every("script_eval"):
        out.update(result="csp-implemented-with-unsafe-eval", modifier=-10)
        out["issues"].append("'unsafe-eval' allowed for scripts")
    elif every("insecure_passive"):
        out.update(result="csp-implemented-with-insecure-scheme-in-passive-content-only", modifier=-10)
        out["issues"].append("Insecure (http:) source for passive content (img/media)")
    elif every("style_unsafe"):
        out.update(result="csp-implemented-with-unsafe-inline-in-style-src-only", modifier=0, **{"pass": True})
    elif any(p["default_none"] for p in ev):
        out.update(result="csp-implemented-with-no-unsafe-default-src-none", modifier=10, **{"pass": True})
    else:
        out.update(result="csp-implemented-with-no-unsafe", modifier=5, **{"pass": True})

    # Directives that do not fall back to default-src, or are effectively unrestricted
    if every("object_open"):
        out["missing"].append("object-src")
    if every("base_uri_open"):
        out["missing"].append("base-uri")
    if out["frame_ancestors"] is None:
        out["missing"].append("frame-ancestors")
    if every("form_action_open"):
        out["missing"].append("form-action")
    out["nonce_based"] = any(p["uses_nonce_or_hash"] for p in ev)
    short = sorted({n for p in ev for n in p["nonces"] if len(n) < 8})
    if short:
        out["issues"].append("Nonce shorter than 8 characters (guessable): " + ", ".join(short[:3]))
        out["short_nonces"] = short
    out["bypasses"] = find_allowlist_bypasses(ev) if out["pass"] or out["modifier"] > -20 else []
    return out


# ------------------------------------------------------------------------------- headers --
SIX_MONTHS = 15_552_000
ONE_YEAR = 31_536_000


def parse_hsts(value: str) -> dict[str, Any]:
    """Strict RFC 6797 §6.1 parse. Raises ValueError for an invalid header."""
    directives: dict[str, str | None] = {}
    for part in (value or "")[:1024].split(";"):
        part = part.strip()
        if not part:
            continue
        name, eq, val = part.partition("=")
        name, val = name.strip().lower(), val.strip()
        if not re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]+", name):
            raise ValueError(f"invalid directive {name[:30]!r}")
        if name in directives:
            raise ValueError(f"directive {name} repeated")
        if len(val) >= 2 and val[0] == val[-1] == '"':
            val = val[1:-1]
        directives[name] = val if eq else None
    if "max-age" not in directives:
        raise ValueError("max-age missing")
    ma = directives["max-age"] or ""
    if not re.fullmatch(r"\d{1,20}", ma):
        raise ValueError(f"max-age is not a number: {ma[:30]!r}")
    return {"max_age": int(ma), "include_subdomains": "includesubdomains" in directives,
            "preload": "preload" in directives}


def analyze_hsts(value: str | list[str] | None, scheme: str) -> dict[str, Any]:
    if scheme != "https":
        return {"result": "hsts-not-applicable-http", "modifier": 0, "pass": True, "applicable": False,
                "note": "Target is plain HTTP; HSTS is only honoured over HTTPS (see redirection test)."}
    values = [value] if isinstance(value, str) else [v for v in (value or []) if v is not None]
    if not values:
        return {"result": "hsts-not-implemented", "modifier": -20, "pass": False, "applicable": True}
    issues = []
    if len(values) > 1:
        issues.append(f"Header sent {len(values)} times; browsers only process the first (RFC 6797 §8.1)")
    try:
        info: dict[str, Any] = parse_hsts(values[0])
    except ValueError as e:
        return {"result": "hsts-header-invalid", "modifier": -20, "pass": False, "applicable": True,
                "issues": issues + [f"Invalid header: {e}"]}
    info.update(applicable=True, issues=issues)
    if info["preload"] and (info["max_age"] < ONE_YEAR or not info["include_subdomains"]):
        issues.append("'preload' is set but hstspreload.org requires max-age >= 31536000 and includeSubDomains")
    if info["max_age"] == 0:
        issues.append("max-age=0 tells browsers to forget HSTS for this host")
    if info["max_age"] < SIX_MONTHS:
        return {"result": "hsts-implemented-max-age-less-than-six-months", "modifier": -10, "pass": False, **info}
    return {"result": "hsts-implemented-max-age-at-least-six-months", "modifier": 0, "pass": True,
            "note": "HSTS preload-list membership is not verified (needs a third-party lookup).", **info}


def analyze_xfo(value: str | None, csp: dict[str, Any]) -> dict[str, Any]:
    """X-Frame-Options per the HTML standard, superseded by an enforced CSP frame-ancestors."""
    fa = csp.get("frame_ancestors")
    if fa is None and csp.get("source") == "header":
        fa = (csp.get("policy") or {}).get("frame-ancestors")
    if fa is not None:
        broad = _broad_ancestors(fa or ["'none'"])
        if not broad:
            return {"result": "x-frame-options-implemented-via-csp", "modifier": 5, "pass": True}
        return {"result": "x-frame-options-implemented-via-csp-but-permissive", "modifier": 0, "pass": False,
                "note": f"frame-ancestors allows {', '.join(broad)}; browsers then ignore X-Frame-Options.",
                "permissive": True}
    if value is None:
        return {"result": "x-frame-options-not-implemented", "modifier": -20, "pass": False}
    tokens = {t.lower() for t in split_list(value)}
    if not tokens:
        return {"result": "x-frame-options-header-invalid", "modifier": -20, "pass": False}
    if len(tokens) > 1:
        if tokens & {"deny", "sameorigin", "allowall"}:
            return {"result": "x-frame-options-sameorigin-or-deny", "modifier": 0, "pass": True,
                    "note": "Conflicting values: browsers block all framing (HTML standard)."}
        return {"result": "x-frame-options-header-invalid", "modifier": -20, "pass": False}
    v = next(iter(tokens))
    if v in ("deny", "sameorigin"):
        return {"result": "x-frame-options-sameorigin-or-deny", "modifier": 5, "pass": True}
    if v.startswith("allow-from"):
        return {"result": "x-frame-options-allow-from-origin", "modifier": 0, "pass": False,
                "note": "ALLOW-FROM is ignored by all current browsers; the page can be framed by any site.",
                "allow_from": True}
    return {"result": "x-frame-options-header-invalid", "modifier": -20, "pass": False}


def analyze_xcto(value: str | None) -> dict[str, Any]:
    if value is None:
        return {"result": "x-content-type-options-not-implemented", "modifier": -5, "pass": False}
    first = (value[:256].split(",")[0]).strip().lower()
    if first == "nosniff":
        return {"result": "x-content-type-options-nosniff", "modifier": 0, "pass": True}
    return {"result": "x-content-type-options-header-invalid", "modifier": -5, "pass": False}


REFERRER_PRIVATE = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
REFERRER_UNSAFE = {"origin", "origin-when-cross-origin", "unsafe-url", "no-referrer-when-downgrade"}
REFERRER_VALID = REFERRER_PRIVATE | REFERRER_UNSAFE
# Legacy <meta name=referrer> keywords (HTML standard)
REFERRER_META_LEGACY = {"never": "no-referrer", "default": "strict-origin-when-cross-origin",
                        "always": "unsafe-url", "origin-when-crossorigin": "origin-when-cross-origin"}


def analyze_referrer(value: str | None, meta: str | None = None) -> dict[str, Any]:
    """Effective Referrer-Policy: last valid token of the header, overridden by a valid <meta referrer>."""
    tokens = [t.lower() for t in split_list(value)]
    m = (meta or "").strip().lower()
    m = REFERRER_META_LEGACY.get(m, m)
    if m:
        tokens.append(m)
    if not tokens:
        return {"result": "referrer-policy-not-implemented", "modifier": 0, "pass": True,
                "note": "Browsers default to strict-origin-when-cross-origin."}
    valid = [t for t in tokens if t in REFERRER_VALID]
    if not valid:
        return {"result": "referrer-policy-header-invalid", "modifier": -5, "pass": False}
    eff = valid[-1]
    via = "meta" if m and m == eff and m in REFERRER_VALID else "header"
    if eff in REFERRER_PRIVATE:
        return {"result": "referrer-policy-private", "modifier": 5, "pass": True, "effective": eff, "via": via}
    return {"result": "referrer-policy-unsafe", "modifier": -5, "pass": False, "effective": eff, "via": via}


def analyze_cookie_score(cookies: list[dict[str, Any]], hsts: bool) -> dict[str, Any]:
    cookies = [c for c in cookies if not c.get("deleted")]
    if not cookies:
        return {"result": "cookies-not-found", "modifier": 0, "pass": True}
    sess = [c for c in cookies if c["session"]]
    candidates = []
    if any(c["samesite_invalid"] for c in cookies):
        candidates.append(("cookies-samesite-flag-invalid", -20))
    if any(not c["secure"] for c in sess):
        candidates.append(("cookies-session-without-secure-flag-but-protected-by-hsts", -10) if hsts
                          else ("cookies-session-without-secure-flag", -40))
    if any(not c["httponly"] for c in sess):
        candidates.append(("cookies-session-without-httponly-flag", -30))
    if any(c.get("anticsrf") and not c["samesite"] for c in cookies):
        candidates.append(("cookies-anticsrf-without-samesite-flag", -20))
    if any(not c["secure"] for c in cookies if not c["session"]):
        candidates.append(("cookies-without-secure-flag-but-protected-by-hsts", -5) if hsts
                          else ("cookies-without-secure-flag", -20))
    if candidates:
        r, m = min(candidates, key=lambda x: x[1])
        return {"result": r, "modifier": m, "pass": False}
    if all(c["samesite"] for c in cookies):
        return {"result": "cookies-secure-with-httponly-sessions-and-samesite", "modifier": 5, "pass": True}
    return {"result": "cookies-secure-with-httponly-sessions", "modifier": 0, "pass": True}


def analyze_sri(resources: list[dict[str, Any]], base: str) -> dict[str, Any]:
    """Observatory SRI test: scripts on another registrable domain need integrity and https."""
    scripts = [r for r in resources if r["kind"] == "script" and r["url"].startswith(("http://", "https://"))]
    if not scripts:
        return {"result": "sri-not-implemented-but-no-scripts-loaded", "modifier": 0, "pass": True}
    external = [r for r in scripts if not same_site(r["url"], base)]
    if not external:
        return {"result": "sri-not-implemented-but-all-scripts-loaded-from-secure-origin", "modifier": 0,
                "pass": True}
    insecure = [r for r in external if r["url"].startswith("http://")]
    with_sri = [r for r in external if valid_integrity(r["integrity"])]
    missing = [r["url"] for r in external if not valid_integrity(r["integrity"])]
    if insecure:
        if len(with_sri) == len(external):
            return {"result": "sri-implemented-but-external-scripts-not-loaded-securely", "modifier": -20,
                    "pass": False, "missing": missing}
        return {"result": "sri-not-implemented-and-external-scripts-not-loaded-securely", "modifier": -50,
                "pass": False, "missing": missing}
    if not missing:
        return {"result": "sri-implemented-and-external-scripts-loaded-securely", "modifier": 5, "pass": True}
    return {"result": "sri-not-implemented-but-external-scripts-loaded-securely", "modifier": -5,
            "pass": False, "missing": missing}


def analyze_cors_header(acao: str | None, acac: str | None, probe_origin: str | None = None) -> dict[str, Any]:
    creds = (acac or "").strip().lower() == "true"
    acao_v = (acao or "").strip()
    if acao_v and probe_origin and acao_v == probe_origin and creds:
        return {"result": "cross-origin-resource-sharing-implemented-with-universal-access", "modifier": -50,
                "pass": False}
    if acao_v == "*":
        return {"result": "cross-origin-resource-sharing-implemented-with-public-access", "modifier": 0,
                "pass": True}
    if acao_v:
        return {"result": "cross-origin-resource-sharing-implemented-with-restricted-access", "modifier": 0,
                "pass": True}
    return {"result": "cross-origin-resource-sharing-not-implemented", "modifier": 0, "pass": True}


# ----------------------------------------------------------------- COOP / COEP / CORP --
_SF_TOKEN_RE = re.compile(r"[A-Za-z*][A-Za-z0-9:/!#$%&'*+\-.^_`|~]*")


def sf_token(value: str) -> str | None:
    """Bare token of an RFC 8941 item (parameters after ';' ignored); None if not a token."""
    item = (value or "")[:1024].split(";", 1)[0].strip()
    return item if _SF_TOKEN_RE.fullmatch(item) else None


_COOP = {"same-origin": ("cross-origin-opener-policy-implemented-with-same-origin", 10),
         "same-origin-allow-popups": ("cross-origin-opener-policy-implemented-with-same-origin-allow-popups", 10),
         "noopener-allow-popups": ("cross-origin-opener-policy-implemented-with-noopener-allow-popups", 10),
         "unsafe-none": ("cross-origin-opener-policy-implemented-with-unsafe-none", 0)}
_COEP = {"require-corp": ("cross-origin-embedder-policy-implemented-with-require-corp", 10),
         "credentialless": ("cross-origin-embedder-policy-implemented-with-credentialless", 10),
         "unsafe-none": ("cross-origin-embedder-policy-implemented-with-unsafe-none", 0)}
_CORP = {"same-origin": ("cross-origin-resource-policy-implemented-with-same-origin", 10),
         "same-site": ("cross-origin-resource-policy-implemented-with-same-site", 10),
         "cross-origin": ("cross-origin-resource-policy-implemented-with-cross-origin", 0)}


def _token_header_test(prefix: str, values: list[str], table: dict[str, tuple[str, int]]) -> dict[str, Any]:
    if not values:
        return {"result": f"{prefix}-not-implemented", "modifier": 0, "pass": True}
    if len(values) > 1:
        return {"result": f"{prefix}-header-invalid", "modifier": -5, "pass": False,
                "note": "Header sent more than once; browsers ignore it.", "value": ", ".join(values)[:200]}
    tok = sf_token(values[0])
    if tok in table:
        r, m = table[tok]
        return {"result": r, "modifier": m, "pass": True, "value": tok}
    return {"result": f"{prefix}-header-invalid", "modifier": -5, "pass": False,
            "note": "Unrecognised value (values are case-sensitive tokens); browsers ignore it.",
            "value": values[0][:200]}


def analyze_coop(values: list[str]) -> dict[str, Any]:
    return _token_header_test("cross-origin-opener-policy", values, _COOP)


def analyze_coep(values: list[str]) -> dict[str, Any]:
    return _token_header_test("cross-origin-embedder-policy", values, _COEP)


def analyze_corp(values: list[str]) -> dict[str, Any]:
    if len(values) > 1:
        values = [", ".join(values)]   # Fetch combines the values, which never matches a keyword
    return _token_header_test("cross-origin-resource-policy", values, _CORP)


# ----------------------------------------------------------------- Permissions-Policy --
_PP_KEY_RE = re.compile(r"[a-z*][a-z0-9_\-.*]*")
_PP_ITEM_RE = re.compile(r"self|src|\*|\"[^\"\\]*\"")


def parse_permissions_policy(value: str) -> dict[str, list[str]]:
    """Parse a Permissions-Policy (RFC 8941 dictionary). Raises ValueError when malformed, in which
    case browsers ignore the WHOLE header."""
    out: dict[str, list[str]] = {}
    text = (value or "")[:MAX_HEADER_VALUE]
    if "'" in text:
        raise ValueError("uses Feature-Policy syntax (quoted 'self'/'none'); Permissions-Policy uses "
                         "feature=(self \"https://origin\")")
    for member in _split_outside_parens(text):
        member = member.strip()
        if not member:
            raise ValueError("empty member")
        key, eq, val = member.partition("=")
        key, val = key.strip(), val.strip()
        if not _PP_KEY_RE.fullmatch(key):
            raise ValueError(f"invalid feature name {key[:40]!r}")
        val = val.split(";", 1)[0].strip() if eq else "?1"
        if val.startswith("("):
            if not val.endswith(")"):
                raise ValueError(f"unterminated list for {key}")
            items = val[1:-1].split()
            if any(not _PP_ITEM_RE.fullmatch(i) for i in items):
                raise ValueError(f"invalid allowlist for {key}: {val[:60]}")
            out[key] = items
        elif val in ("*", "self", "?1") or val.startswith('"') and _PP_ITEM_RE.fullmatch(val):
            out[key] = [val]
        else:
            raise ValueError(f"invalid allowlist for {key}: {val[:60]}")
    if text.strip() and not out:
        raise ValueError("no features")
    return out


def _split_outside_parens(text: str) -> list[str]:
    parts, depth, cur, quoted = [], 0, [], False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        elif not quoted and ch == "(":
            depth += 1
        elif not quoted and ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0 and not quoted:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur or parts:
        parts.append("".join(cur))
    return parts


def analyze_permissions_policy(value: str | None) -> dict[str, Any]:
    if value is None or not value.strip():
        return {"implemented": False}
    try:
        pol = parse_permissions_policy(value)
    except ValueError as e:
        return {"implemented": True, "valid": False, "error": str(e), "value": value[:300]}
    powerful = ("camera", "microphone", "geolocation", "usb", "payment", "display-capture", "serial", "hid")
    open_all = sorted(k for k, v in pol.items() if "*" in v and k in powerful)
    return {"implemented": True, "valid": True, "features": pol, "allow_all_origins": open_all}


def total_score(tests: dict[str, dict[str, Any]]) -> int:
    """Baseline 100; penalties first; bonuses only if the score is still >= 90 (no upper cap)."""
    penalties = sum(t["modifier"] for t in tests.values() if t["modifier"] < 0)
    bonuses = sum(t["modifier"] for t in tests.values() if t["modifier"] > 0)
    score = 100 + penalties
    if score >= MIN_SCORE_FOR_EXTRA_CREDIT:
        score += bonuses
    return max(0, score)


def _history_hops(history: list[str]) -> list[tuple[str, str]]:
    """Parse ctx history entries '301 http://a/ -> https://b/' into (from, to) pairs."""
    hops = []
    for entry in history or []:
        left, sep, right = str(entry).partition(" -> ")
        if not sep:
            continue
        src = left.split(" ", 1)[1] if " " in left else left
        hops.append((src.strip(), right.strip()))
    return hops


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def classify_redirection(start_url: str, final_url: str, history: list[str]) -> dict[str, Any]:
    """Observatory redirection result for a request that started at plain-http ``start_url``."""
    hops = _history_hops(history)
    if not final_url.startswith("https://"):
        return {"result": "redirection-not-to-https", "modifier": -20, "pass": False, "chain": history}
    if hops:
        first_to = hops[0][1]
        if not first_to.startswith("https://"):
            return {"result": "redirection-not-to-https-on-initial-redirection", "modifier": -10, "pass": False,
                    "chain": history}
        if _host(first_to) != _host(start_url):
            return {"result": "redirection-off-host-from-http", "modifier": -5, "pass": False, "chain": history}
    return {"result": "redirection-to-https", "modifier": 0, "pass": True, "chain": history}


@register
class SecurityHeaders(BaseModule):
    name = "security_headers"
    label = "Security Headers (Observatory grade)"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    description = ("Grades CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, cookies, CORS, "
                   "SRI, COOP/COEP/CORP using the Mozilla HTTP Observatory scoring model, plus CSP Evaluator "
                   "and Permissions-Policy checks.")
    order = 10

    def run(self):
        ctx = self.ctx
        r, page = main_page_parsed(ctx)
        h = r.headers
        final_scheme = r.url.split(":", 1)[0].lower()
        https = final_scheme == "https"
        tests: dict[str, dict[str, Any]] = {}

        csp_headers = header_values(h, "content-security-policy")
        meta_csp = page.meta_http_equiv("content-security-policy")
        report_only = bool(header_values(h, "content-security-policy-report-only"))
        if csp_headers:
            csp = analyze_csp(csp_headers, https=https, meta_values=meta_csp, report_only=report_only)
        else:
            csp = analyze_csp(meta_csp or None, from_meta=bool(meta_csp), https=https, report_only=report_only)
        tests["content-security-policy"] = csp

        hsts = analyze_hsts(header_values(h, "strict-transport-security"), final_scheme)
        tests["strict-transport-security"] = hsts
        tests["x-frame-options"] = analyze_xfo(h.get("x-frame-options"), csp)
        tests["x-content-type-options"] = analyze_xcto(h.get("x-content-type-options"))
        tests["referrer-policy"] = analyze_referrer(h.get("referrer-policy"), (page.meta("referrer") or [None])[-1])

        cookies = [parse_set_cookie(c) for c in r.cookies_raw]
        cookie_info = analyze_cookies([c for c in cookies if c], https)
        hsts_on = bool(hsts.get("pass") and hsts.get("applicable"))
        tests["cookies"] = analyze_cookie_score(cookie_info, hsts_on)
        tests["cookies"]["see"] = "cookies module for per-cookie findings"

        # CORS: passive header view, plus (when the profile allows SAFE probes) one Origin-probe
        probe_origin, probe = None, None
        if ctx.config.max_level >= Intrusiveness.SAFE:
            from ._common import cors_probe
            probe_origin = "https://wcp-observatory.example"
            probe = cors_probe(ctx, probe_origin)
        src = probe.headers if probe is not None else h
        tests["cross-origin-resource-sharing"] = analyze_cors_header(
            src.get("access-control-allow-origin"), src.get("access-control-allow-credentials"),
            probe_origin if probe is not None else None)
        tests["cross-origin-resource-sharing"]["see"] = "cors module for findings"

        tests["subresource-integrity"] = analyze_sri(page_resources(page, r.url), r.url)
        tests["subresource-integrity"]["see"] = "mixed_content_sri module for findings"
        tests["redirection"] = self._redirection(r)
        tests["cross-origin-opener-policy"] = analyze_coop(header_values(h, "cross-origin-opener-policy"))
        tests["cross-origin-embedder-policy"] = analyze_coep(header_values(h, "cross-origin-embedder-policy"))
        tests["cross-origin-resource-policy"] = analyze_corp(header_values(h, "cross-origin-resource-policy"))

        score = total_score(tests)
        grade = grade_for(score)
        pp = analyze_permissions_policy(h.get("permissions-policy"))
        self._findings(tests, h, hsts_on, pp)

        optional = {k: h.get(k) for k in ("permissions-policy", "cross-origin-opener-policy",
                                          "cross-origin-resource-policy", "cross-origin-embedder-policy")}
        missing_optional = [k for k, v in optional.items() if not v]
        return {
            "score": score, "grade": grade,
            "tests": {k: dict(v) for k, v in tests.items()},
            "csp_missing_directives": csp.get("missing", []),
            "csp_bypasses": csp.get("bypasses", []),
            "permissions_policy": pp,
            "optional_headers": optional,
            "optional_headers_missing": missing_optional,
            "deprecated_headers": {k: h.get(k) for k in ("x-xss-protection", "expect-ct", "public-key-pins",
                                                         "feature-policy") if h.get(k)},
            "headers_present": {k: h.get(k) for k in (
                "content-security-policy", "strict-transport-security", "x-frame-options",
                "x-content-type-options", "referrer-policy") if h.get(k)},
        }

    # ------------------------------------------------------------------------- redirection --
    def _redirection(self, r) -> dict[str, Any]:
        t = self.ctx.target
        if t.scheme == "http":
            if not r.url.startswith("https://") and t.is_private:
                return {"result": "redirection-not-applicable-private-target", "modifier": 0, "pass": True,
                        "note": "Local/private HTTP target; HTTPS redirect not evaluated."}
            return classify_redirection(t.url, r.url, r.history)
        # https target: check how plain http behaves (only when SAFE probes are allowed)
        if self.ctx.config.max_level < Intrusiveness.SAFE:
            return {"result": "redirection-not-tested", "modifier": 0, "pass": True,
                    "note": "Plain-HTTP redirect check needs the 'standard' profile."}
        if t.port != 443:
            return {"result": "redirection-not-tested-custom-port", "modifier": 0, "pass": True}
        http_url = "http://" + t.url.split("://", 1)[1]
        resp = self.ctx.memo("sec:http-redirect", lambda: safe_request(self.ctx, "GET", http_url, max_body=4096))
        if resp is None:
            return {"result": "redirection-not-needed-no-http", "modifier": 0, "pass": True}
        return classify_redirection(http_url, resp.url, resp.history)

    # ---------------------------------------------------------------------------- findings --
    def _findings(self, tests, h, hsts_on, pp):
        csp = tests["content-security-policy"]
        csp_ev = (h.get("content-security-policy") or "(meta)")[:500]
        if csp["result"] in ("csp-not-implemented", "csp-not-implemented-but-reporting-enabled"):
            self.add("Content-Security-Policy not implemented", Severity.MEDIUM,
                     "No enforced CSP header (or <meta> policy) was found. A CSP is the main defence-in-depth "
                     "control against cross-site scripting and data injection.",
                     evidence="Content-Security-Policy: (absent)"
                     + ("; Report-Only present" if h.get("content-security-policy-report-only") else ""),
                     recommendation="Deploy a policy such as \"default-src 'self'; object-src 'none'; base-uri "
                                    "'none'; frame-ancestors 'none'\" and tighten it with nonces/hashes.",
                     references=[MDN + "Content-Security-Policy", "https://cwe.mitre.org/data/definitions/693.html",
                                 OBSERVATORY])
        elif csp["result"] == "csp-header-invalid":
            self.add("Content-Security-Policy is invalid", Severity.MEDIUM, "; ".join(csp["issues"]),
                     evidence=f"Content-Security-Policy: {csp_ev}",
                     recommendation="Fix the policy syntax (directive names, separators).",
                     references=[MDN + "Content-Security-Policy"])
        elif csp["modifier"] < 0:
            sev = Severity.MEDIUM if csp["modifier"] <= -20 or "eval" in csp["result"] else Severity.LOW
            self.add("Unsafe Content-Security-Policy", sev,
                     "The CSP allows constructs that weaken its XSS protection: " + "; ".join(csp["issues"]),
                     evidence=f"Content-Security-Policy: {csp_ev}",
                     recommendation="Remove 'unsafe-inline'/'unsafe-eval', http: and broad sources (*, http:, "
                                    "https:, data:) from script-src/object-src; use nonces or hashes "
                                    "(+ 'strict-dynamic').",
                     references=[MDN + "Content-Security-Policy/script-src",
                                 "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"])
        if csp.get("bypasses"):
            b = csp["bypasses"]
            self.add("CSP script-src allows hosts that serve JSONP / AngularJS (CSP bypass)", Severity.MEDIUM,
                     "The policy trusts script hosts that are known to serve JSONP endpoints or AngularJS "
                     "libraries. An attacker who can inject HTML can load them to run arbitrary JavaScript "
                     "despite the CSP.",
                     evidence="\n".join(f"{x['kind']}: {x['url']}" for x in b[:10]),
                     recommendation="Use a nonce- or hash-based policy with 'strict-dynamic' instead of host "
                                    "allowlists, or allow only the exact script paths you need.",
                     references=[CSP_EVALUATOR, "https://web.dev/articles/strict-csp"])
        miss = [d for d in csp.get("missing", []) if d in ("object-src", "base-uri")]
        if csp.get("policy") and miss:
            self.add("CSP missing recommended directives", Severity.LOW,
                     "These directives do not fall back to default-src (or are effectively unrestricted): "
                     + ", ".join(miss) + ". Missing base-uri allows <base> tag injection (which redirects "
                     "relative and nonce-protected script URLs); unrestricted object-src allows plugin content.",
                     evidence=f"Missing: {', '.join(miss)}",
                     recommendation="Add \"object-src 'none'; base-uri 'none'\" (and form-action) to the policy.",
                     references=[MDN + "Content-Security-Policy/base-uri", MDN + "Content-Security-Policy/object-src"])
        if csp.get("short_nonces"):
            self.add("CSP nonce is too short", Severity.LOW,
                     "Nonces must be unguessable: use at least 128 bits of randomness, freshly generated for "
                     "every response.",
                     evidence=f"Content-Security-Policy: {csp_ev}",
                     recommendation="Generate a new base64 nonce of at least 16 random bytes per response.",
                     references=[MDN + "Content-Security-Policy/script-src", CSP_EVALUATOR])

        hsts = tests["strict-transport-security"]
        if hsts.get("applicable"):
            hsts_ev = f"Strict-Transport-Security: {h.get('strict-transport-security') or '(absent)'}"
            if hsts["result"] in ("hsts-not-implemented", "hsts-header-invalid"):
                self.add("Strict-Transport-Security " + ("missing" if hsts["result"].endswith("implemented")
                                                         else "invalid"),
                         Severity.MEDIUM,
                         "Without a valid HSTS header, a network attacker can downgrade the first visit (or a "
                         "typed http:// link) to plain HTTP and strip TLS (SSL-stripping)."
                         + (" " + "; ".join(hsts.get("issues", [])) if hsts.get("issues") else ""),
                         evidence=hsts_ev,
                         recommendation="Send \"Strict-Transport-Security: max-age=63072000; includeSubDomains; "
                                        "preload\" (directives separated by ';') on all HTTPS responses.",
                         references=[MDN + "Strict-Transport-Security",
                                     "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"])
            elif not hsts["pass"]:
                self.add("HSTS max-age shorter than six months", Severity.LOW,
                         "A short max-age lets the protection lapse between visits.",
                         evidence=hsts_ev,
                         recommendation="Use max-age of at least 15552000 (6 months); 2 years is recommended.",
                         references=[MDN + "Strict-Transport-Security"])

        xfo = tests["x-frame-options"]
        if not xfo["pass"]:
            if xfo.get("permissive") or xfo.get("allow_from"):
                self.add("Clickjacking protection ineffective (" + ("frame-ancestors allows any site"
                                                                    if xfo.get("permissive") else
                                                                    "X-Frame-Options ALLOW-FROM") + ")",
                         Severity.LOW, xfo["note"] + " If the page is not meant to be embedded by third parties, "
                         "this enables clickjacking.",
                         evidence=f"X-Frame-Options: {h.get('x-frame-options') or '(absent)'}; "
                                  f"CSP frame-ancestors: {' '.join(csp.get('frame_ancestors') or []) or '(absent)'}",
                         recommendation="Use \"frame-ancestors 'self'\" (or the exact embedding origins) instead.",
                         references=[MDN + "Content-Security-Policy/frame-ancestors", MDN + "X-Frame-Options"])
            else:
                self.add("Clickjacking protection missing (X-Frame-Options / frame-ancestors)", Severity.MEDIUM,
                         "The page can be framed by any site, enabling clickjacking / UI-redress attacks.",
                         evidence=f"X-Frame-Options: {h.get('x-frame-options') or '(absent)'}; "
                                  "CSP frame-ancestors: absent",
                         recommendation="Add \"Content-Security-Policy: frame-ancestors 'none'\" (or 'self') and "
                                        "\"X-Frame-Options: DENY\" for older browsers.",
                         references=[MDN + "X-Frame-Options", "https://owasp.org/www-community/attacks/Clickjacking",
                                     "https://cwe.mitre.org/data/definitions/1021.html"])
        if not tests["x-content-type-options"]["pass"]:
            self.add("X-Content-Type-Options not set to nosniff", Severity.LOW,
                     "Browsers may MIME-sniff responses, which can turn uploaded or reflected content into "
                     "executable script/style.",
                     evidence=f"X-Content-Type-Options: {h.get('x-content-type-options') or '(absent)'}",
                     recommendation="Send \"X-Content-Type-Options: nosniff\" on all responses.",
                     references=[MDN + "X-Content-Type-Options", OWASP_HEADERS])
        refp = tests["referrer-policy"]
        if not refp["pass"]:
            self.add("Unsafe or invalid Referrer-Policy", Severity.LOW,
                     "The policy leaks full URLs (including paths/query strings) to other origins, or is not "
                     "recognised.",
                     evidence=f"Referrer-Policy: {h.get('referrer-policy') or '(absent)'}"
                              + (f"; effective: {refp['effective']} (via {refp['via']})" if refp.get("effective")
                                 else ""),
                     recommendation="Use strict-origin-when-cross-origin, same-origin or no-referrer.",
                     references=[MDN + "Referrer-Policy"])
        red = tests["redirection"]
        if not red["pass"]:
            m = red["modifier"]
            title = {-20: "No redirect from HTTP to HTTPS", -10: "First HTTP redirect is not to HTTPS",
                     -5: "HTTP redirects off-host first"}.get(m, "HTTP to HTTPS redirect problem")
            desc = {-20: "Visitors arriving over plain HTTP are not moved to HTTPS, so traffic can be read or "
                         "modified in transit.",
                    -10: "The first redirect stays on plain HTTP (e.g. to another http:// host) before reaching "
                         "HTTPS, which gives a network attacker an extra unprotected hop.",
                    -5: "The first HTTP redirect goes to a different host, which prevents HSTS being set for "
                        "this host."}.get(m, "")
            self.add(title, Severity.MEDIUM if m <= -20 else Severity.LOW, desc,
                     evidence="; ".join(red.get("chain") or []) or "No redirect observed",
                     recommendation="Redirect all HTTP requests (301) to https:// on the same host, then enable HSTS.",
                     references=[OBSERVATORY, "https://cwe.mitre.org/data/definitions/319.html"])

        for key, label in (("cross-origin-opener-policy", "Cross-Origin-Opener-Policy"),
                           ("cross-origin-embedder-policy", "Cross-Origin-Embedder-Policy"),
                           ("cross-origin-resource-policy", "Cross-Origin-Resource-Policy")):
            t = tests[key]
            if not t["pass"]:
                self.add(f"{label} header is invalid", Severity.LOW,
                         t.get("note", "Browsers ignore an invalid value."),
                         evidence=f"{label}: {t.get('value', '')}",
                         recommendation=f"Send one {label} header with a valid lower-case value.",
                         references=[MDN + label, OBSERVATORY])
        if pp.get("implemented") and not pp.get("valid"):
            self.add("Permissions-Policy header is malformed", Severity.LOW,
                     f"Browsers ignore the whole header when it does not parse: {pp['error']}.",
                     evidence=f"Permissions-Policy: {pp.get('value', '')}",
                     recommendation="Use the structured-header syntax, e.g. \"Permissions-Policy: camera=(), "
                                    "geolocation=(self), microphone=()\".",
                     references=[MDN + "Permissions-Policy", OWASP_HEADERS])
        xxp = (h.get("x-xss-protection") or "").strip()
        if xxp and not xxp.startswith("0"):
            self.add("Legacy X-XSS-Protection filter enabled", Severity.INFO,
                     "The XSS auditor has been removed from all current browsers; in old browsers enabling it "
                     "could itself introduce cross-site information leaks. OWASP recommends disabling it.",
                     evidence=f"X-XSS-Protection: {xxp[:100]}",
                     recommendation="Send \"X-XSS-Protection: 0\" (or omit it) and rely on a strong CSP.",
                     references=[MDN + "X-XSS-Protection", OWASP_HEADERS])
